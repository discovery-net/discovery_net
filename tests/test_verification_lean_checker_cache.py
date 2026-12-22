"""Unit and security tests for the persistent compiled Lean checker cache."""

import hashlib
import json
import os
import stat
import sys
from pathlib import Path

import pytest

from discovery_net.verification.budget import Budget, Limits
from discovery_net.verification.checking.backends import CheckedBundle, CheckRequest
from discovery_net.verification.lean import LeanArtifactChecker, LeanCheckerConfig
from discovery_net.verification.lean._checker_cache import (
    _MANIFEST_NAME,
    CheckerCacheKeyInput,
    compute_checker_cache_key,
    load_cached_checker,
    prepare_checker_cache_root,
    write_checker_manifest,
)
from discovery_net.verification.lean._runner import (
    _HostCommandSpec,
    _ProcessExited,
    _ProcessOutcome,
)
from discovery_net.verification.lean._toolchain import (
    _CHECKER_RUNNER_SOURCE,
    _NATIVE_MAIN_SUFFIX,
    _DiscoveredLean,
    _ToolchainManager,
)
from discovery_net.verification.lean._workspace import set_tree_writable
from discovery_net.verification.models import Definition, Ref, Source


def _budget(seconds: float = 60.0) -> Budget:
    return Budget(Limits.default(seconds=seconds))


class _FakeBuildRunner:
    def __init__(self, *, fail_native: bool = False) -> None:
        self.fail_native = fail_native
        self.calls: list[tuple[str, ...]] = []

    def run(self, spec: _HostCommandSpec, *, budget: Budget) -> _ProcessOutcome:
        budget.charge(1)
        self.calls.append(spec.args)
        if spec.args[0].endswith("leanc"):
            if self.fail_native:
                return _ProcessExited(1, b"", b"link failed", 0)
            out_path = Path(spec.args[spec.args.index("-o") + 1])
            out_path.write_bytes(b"#!/bin/sh\nexit 0\n")
            out_path.chmod(0o700)
            return _ProcessExited(0, b"", b"", 0)
        if "-c" in spec.args:
            if self.fail_native:
                return _ProcessExited(1, b"", b"c failed", 0)
            Path(spec.args[spec.args.index("-c") + 1]).write_bytes(b"/* c */")
            return _ProcessExited(0, b"", b"", 0)
        if "-o" in spec.args:
            Path(spec.args[spec.args.index("-o") + 1]).write_bytes(b"olean" + b"\x00" * 32)
            return _ProcessExited(0, b"", b"", 0)
        return _ProcessExited(0, b"", b"", 0)


def _setup_fake_lean(tmp_path: Path) -> _DiscoveredLean:
    sysroot = tmp_path / "sysroot"
    bindir = sysroot / "bin"
    libdir = sysroot / "lib" / "lean"
    bindir.mkdir(parents=True)
    libdir.mkdir(parents=True)
    (bindir / "leanc").write_bytes(b"")
    lean_exe = bindir / "lean"
    lean_exe.write_bytes(b"lean-bin")
    return _DiscoveredLean("4.36.0", sysroot, libdir, str(lean_exe))


def test_checker_cache_hit_skips_rebuild_and_survives_close(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    lean = _setup_fake_lean(tmp_path)
    cache_dir = tmp_path / "checker_cache"
    cfg = LeanCheckerConfig(
        lean_binary=lean.lean_exe, allow_unsandboxed=True, checker_cache_dir=cache_dir
    )
    runner1 = _FakeBuildRunner()
    mgr1 = _ToolchainManager(cfg, checker_source=b"-- src\n", workspace_base=tmp_path)
    monkeypatch.setattr(mgr1, "_runner", runner1)
    mgr1._discovered = lean
    info1 = mgr1.ensure(_budget())
    assert info1.checker_executable is not None
    assert info1.checker_dir.is_relative_to(cache_dir.resolve())
    assert stat.S_IMODE(info1.checker_dir.stat().st_mode) == 0o555
    assert len(runner1.calls) == 3  # lean -c, leanc -o, smoke run
    mgr1.close()
    assert info1.checker_dir.exists()
    assert info1.checker_executable.exists()

    runner2 = _FakeBuildRunner()
    mgr2 = _ToolchainManager(cfg, checker_source=b"-- src\n", workspace_base=tmp_path)
    monkeypatch.setattr(mgr2, "_runner", runner2)
    mgr2._discovered = lean
    info2 = mgr2.ensure(_budget())
    assert info2.checker_dir == info1.checker_dir
    assert info2.checker_executable == info1.checker_executable
    assert runner2.calls == []
    mgr2.close()
    assert info2.checker_dir.exists()


def test_checker_cache_key_invalidates_on_source_or_toolchain_change(tmp_path: Path) -> None:
    lean = _setup_fake_lean(tmp_path)
    base_dir, base_key = compute_checker_cache_key(
        CheckerCacheKeyInput(
            lean.version,
            lean.sysroot,
            lean.libdir,
            lean.lean_exe,
            b"v1",
            _CHECKER_RUNNER_SOURCE,
            _NATIVE_MAIN_SUFFIX,
        )
    )
    src_dir, src_key = compute_checker_cache_key(
        CheckerCacheKeyInput(
            lean.version,
            lean.sysroot,
            lean.libdir,
            lean.lean_exe,
            b"v2",
            _CHECKER_RUNNER_SOURCE,
            _NATIVE_MAIN_SUFFIX,
        )
    )
    ver_dir, ver_key = compute_checker_cache_key(
        CheckerCacheKeyInput(
            "4.37.0",
            lean.sysroot,
            lean.libdir,
            lean.lean_exe,
            b"v1",
            _CHECKER_RUNNER_SOURCE,
            _NATIVE_MAIN_SUFFIX,
        )
    )
    assert base_key != src_key and base_dir != src_dir
    assert base_key != ver_key and base_dir != ver_dir


def test_checker_cache_rejects_tampered_binary_and_falls_back_ephemeral(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    lean = _setup_fake_lean(tmp_path)
    cache_dir = tmp_path / "cache"
    cfg = LeanCheckerConfig(
        lean_binary=lean.lean_exe, allow_unsandboxed=True, checker_cache_dir=cache_dir
    )
    mgr1 = _ToolchainManager(cfg, checker_source=b"-- src\n", workspace_base=tmp_path)
    monkeypatch.setattr(mgr1, "_runner", _FakeBuildRunner())
    mgr1._discovered = lean
    info1 = mgr1.ensure(_budget())
    mgr1.close()

    # Tamper with cached executable after restoring owner write bits.
    set_tree_writable(info1.checker_dir)
    assert info1.checker_executable is not None
    info1.checker_executable.write_bytes(b"#!/bin/sh\necho PWNED\n")
    info1.checker_executable.chmod(0o555)
    os.chmod(info1.checker_dir, 0o555)

    runner2 = _FakeBuildRunner()
    mgr2 = _ToolchainManager(cfg, checker_source=b"-- src\n", workspace_base=tmp_path)
    monkeypatch.setattr(mgr2, "_runner", runner2)
    mgr2._discovered = lean
    with caplog.at_level("WARNING"):
        info2 = mgr2.ensure(_budget())
    assert info2.checker_dir != info1.checker_dir
    assert not info2.checker_dir.is_relative_to(cache_dir.resolve())
    assert len(runner2.calls) == 3
    assert any("invalid cached checker entry" in r.message for r in caplog.records)
    mgr2.close()
    assert not info2.checker_dir.exists()


def test_checker_cache_rejects_symlink_and_world_writable_roots(
    tmp_path: Path,
) -> None:
    real = tmp_path / "real"
    real.mkdir(mode=0o700)
    link = tmp_path / "link"
    link.symlink_to(real)
    assert prepare_checker_cache_root(link) is None

    shared = tmp_path / "shared"
    shared.mkdir(mode=0o700)
    os.chmod(shared, 0o777)
    try:
        if (shared.stat().st_mode & 0o022) != 0:
            assert prepare_checker_cache_root(shared) is None
    finally:
        os.chmod(shared, 0o700)


def test_checker_cache_interpreted_fallback_and_manifest_validation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    lean = _setup_fake_lean(tmp_path)
    cache_dir = tmp_path / "interp_cache"
    cfg = LeanCheckerConfig(
        lean_binary=lean.lean_exe, allow_unsandboxed=True, checker_cache_dir=cache_dir
    )
    runner1 = _FakeBuildRunner(fail_native=True)
    mgr1 = _ToolchainManager(cfg, checker_source=b"-- interp\n", workspace_base=tmp_path)
    monkeypatch.setattr(mgr1, "_runner", runner1)
    mgr1._discovered = lean
    info1 = mgr1.ensure(_budget())
    assert info1.checker_executable is None
    assert (info1.checker_dir / "DiscoveryVerify" / "Checker.olean").is_file()
    mgr1.close()

    runner2 = _FakeBuildRunner(fail_native=True)
    mgr2 = _ToolchainManager(cfg, checker_source=b"-- interp\n", workspace_base=tmp_path)
    monkeypatch.setattr(mgr2, "_runner", runner2)
    mgr2._discovered = lean
    info2 = mgr2.ensure(_budget())
    assert info2.checker_dir == info1.checker_dir and info2.checker_executable is None
    assert runner2.calls == []
    mgr2.close()

    entry = tmp_path / "entry"
    (entry / "DiscoveryVerify").mkdir(parents=True)
    (entry / "DiscoveryVerify" / "Checker.lean").write_bytes(b"a")
    (entry / "RunChecker.lean").write_bytes(b"b")
    (entry / "DiscoveryVerify" / "Checker.olean").write_bytes(b"c")
    assert write_checker_manifest(entry, "0" * 64, mode="interpreted")
    manifest_path = entry / _MANIFEST_NAME
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["schema"] == 1 and manifest["mode"] == "interpreted"
    assert load_cached_checker(entry, "1" * 64, is_noexec_mount=lambda _p: False) is None
    assert load_cached_checker(entry, "0" * 64, is_noexec_mount=lambda _p: False) is not None


def test_checker_cache_rejects_noexec_and_symlinked_manifest(tmp_path: Path) -> None:
    entry = tmp_path / "entry"
    (entry / "DiscoveryVerify").mkdir(parents=True)
    (entry / "DiscoveryVerify" / "Checker.lean").write_bytes(b"a")
    (entry / "RunChecker.lean").write_bytes(b"b")
    exe = entry / "discovery_verify_checker"
    exe.write_bytes(b"#!/bin/sh\n")
    exe.chmod(0o700)
    assert write_checker_manifest(entry, "2" * 64, mode="native")
    assert load_cached_checker(entry, "2" * 64, is_noexec_mount=lambda _p: True) is None
    assert load_cached_checker(entry, "2" * 64, is_noexec_mount=lambda _p: False) is not None

    manifest_path = entry / _MANIFEST_NAME
    backup = entry / "manifest.bak"
    manifest_path.rename(backup)
    manifest_path.symlink_to(backup)
    assert load_cached_checker(entry, "2" * 64, is_noexec_mount=lambda _p: False) is None


def test_checker_cache_dir_does_not_affect_policy_fingerprint(tmp_path: Path) -> None:
    c1 = LeanCheckerConfig(checker_cache_dir=None)
    c2 = LeanCheckerConfig(checker_cache_dir=tmp_path / "cache")
    assert LeanArtifactChecker(c1).policy_fingerprint == LeanArtifactChecker(c2).policy_fingerprint
    with pytest.raises(ValueError, match="checker_cache_dir"):
        LeanCheckerConfig(checker_cache_dir=Path("   "))
    with pytest.raises(ValueError, match="checker_cache_dir"):
        LeanCheckerConfig(checker_cache_dir=Path(f"a{os.pathsep}b"))


def test_checker_cache_manifest_corrupt_sha_and_permissions(tmp_path: Path) -> None:
    entry = tmp_path / "entry2"
    (entry / "DiscoveryVerify").mkdir(parents=True)
    (entry / "DiscoveryVerify" / "Checker.lean").write_bytes(b"a")
    (entry / "RunChecker.lean").write_bytes(b"b")
    (entry / "DiscoveryVerify" / "Checker.olean").write_bytes(b"c")
    assert write_checker_manifest(entry, "3" * 64, mode="interpreted")
    manifest_path = entry / _MANIFEST_NAME
    payload = json.loads(manifest_path.read_text(encoding="utf-8"))
    payload["files"]["RunChecker.lean"]["sha256"] = hashlib.sha256(b"wrong").hexdigest()
    manifest_path.write_text(json.dumps(payload), encoding="utf-8")
    assert load_cached_checker(entry, "3" * 64, is_noexec_mount=lambda _p: False) is None
    assert stat.S_IMODE(manifest_path.stat().st_mode) & 0o022 == 0


def test_live_cached_checker_verifies_under_sandbox(tmp_path: Path) -> None:
    lean_bin = Path.home() / ".elan/toolchains/leanprover--lean4---v4.36.0/bin/lean"
    if sys.platform != "darwin" or not lean_bin.is_file():
        pytest.skip("macOS live Lean 4.36.0 not available")
    cache_dir = tmp_path / "live_cache"
    cfg = LeanCheckerConfig(
        lean_binary=str(lean_bin), timeout_seconds=30.0, checker_cache_dir=cache_dir
    )
    src = Source("CacheCheck.lean", b"def cachedVal : Nat := 42\n")
    req = CheckRequest(
        Definition(ref=Ref("d"), toolchain="v4.36.0", entrypoint="CacheCheck.lean", sources=(src,)),
        (src,),
        (),
    )
    with LeanArtifactChecker(cfg) as first:
        assert first.warm_up(budget=_budget(120.0)) is None
        info1 = first._toolchain._info
        assert info1 is not None and info1.checker_dir.is_relative_to(cache_dir.resolve())
        res1 = first.compile_and_check(req, budget=_budget(60.0))
        assert isinstance(res1, CheckedBundle)
    with LeanArtifactChecker(cfg) as second:
        assert second.warm_up(budget=_budget(30.0)) is None
        info2 = second._toolchain._info
        assert info2 is not None and info2.checker_dir == info1.checker_dir
        res2 = second.compile_and_check(req, budget=_budget(60.0))
        assert isinstance(res2, CheckedBundle)
        assert second.replay(req, res2.bundle, budget=_budget(60.0)) == res2.checked
