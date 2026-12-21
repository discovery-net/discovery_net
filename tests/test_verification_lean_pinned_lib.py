"""Unit, mock, and live pinned-Mathlib tests for ``verification.lean``."""

import json
import logging
import os
import shutil
import subprocess
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

from discovery_net.verification.budget import Budget, BudgetExceeded, Limits
from discovery_net.verification.checking.backends import (
    Binding,
    Bundle,
    CheckedBundle,
    CheckRequest,
    CompileResult,
    ReplayResult,
)
from discovery_net.verification.evaluation import AssessmentResult, AssessmentStatus
from discovery_net.verification.lean import (
    LeanArtifactChecker,
    LeanCheckerConfig,
)
from discovery_net.verification.lean._bundle import (
    BundleFileInput,
    BundleMetadata,
    encode_bundle,
)
from discovery_net.verification.lean._closure import (
    _ClosureBuilder,
    _ClosureError,
    _ClosurePolicy,
)
from discovery_net.verification.lean._exec import execute_bounded_process
from discovery_net.verification.lean._mathlib import (
    MATHLIB_SPECS,
    MathlibInstallation,
    PinnedMathlibSpec,
    _MathlibError,
    check_mathlib_availability,
    extract_mathlib_imports,
    load_mathlib,
    missing_cached_mathlib_in_reason,
)
from discovery_net.verification.lean._paths import (
    MAX_MANIFEST_BYTES,
    OLEAN_MAGIC,
    ArtifactRole,
    compute_instance_digest,
    has_valid_module_segments,
    is_valid_module_name,
)
from discovery_net.verification.lean._protocol import (
    _CheckerAccepted,
    _CheckerRejected,
    parse_checker_response,
)
from discovery_net.verification.lean._runner import (
    _HostCommandSpec,
    _ProcessExited,
    _ProcessOutcome,
    _ProcessSandboxUnavailable,
    _ProcessSpec,
    _ProcessTimedOut,
)
from discovery_net.verification.lean._toolchain import (
    _DiscoveredLean,
    _ToolchainError,
    _ToolchainInfo,
    _ToolchainManager,
    compute_policy_fingerprint,
    load_checker_source,
)
from discovery_net.verification.lean._workspace import _Workspace
from discovery_net.verification.models import (
    Checked,
    Claim,
    Definition,
    Incomplete,
    Proof,
    Ref,
    Refutation,
    Rejected,
    Source,
    VerificationContext,
    VerificationRequest,
)
from discovery_net.verification.runtime import LocalEngine
from discovery_net.verification.storage import MemoryCheckStore

_TOOLCHAIN = "v4.36.0"
_FAKE_OLEAN = OLEAN_MAGIC + b"\x00" * 27
_FAKE_SEALED = OLEAN_MAGIC + b"\x01" * 27
_GIT_ENV_COMMIT = {
    "GIT_AUTHOR_NAME": "Test",
    "GIT_AUTHOR_EMAIL": "test@example.com",
    "GIT_COMMITTER_NAME": "Test",
    "GIT_COMMITTER_EMAIL": "test@example.com",
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_CONFIG_GLOBAL": "/dev/null",
}


def _budget(work: int = 100_000, seconds: float = 60.0) -> Budget:
    return Budget(Limits(work=work, transient_bytes=128 * 1024 * 1024, seconds=seconds))


def _find_lean_436() -> str | None:
    """Elan-safe pinned Lean 4.36.0 detector (never invokes ~/.elan/bin/lean)."""
    candidates: list[Path] = []
    env_bin = os.environ.get("DISCOVERY_NET_LEAN_436")
    if env_bin:
        candidates.append(Path(env_bin))
    candidates.append(
        Path.home() / ".elan" / "toolchains" / "leanprover--lean4---v4.36.0" / "bin" / "lean"
    )
    which_bin = shutil.which("lean")
    if which_bin and ".elan/bin" not in which_bin and Path(which_bin).resolve().name != "elan":
        candidates.append(Path(which_bin))
    for cand in candidates:
        if not cand.is_file():
            continue
        res = subprocess.run([str(cand), "--version"], capture_output=True, text=True, check=False)
        if res.returncode == 0 and "4.36.0" in res.stdout:
            return str(cand)
    return None


def _find_test_mathlib() -> Path | None:
    raw = os.environ.get("DISCOVERY_NET_TEST_MATHLIB", "").strip()
    if not raw:
        return None
    path = Path(raw)
    return path if path.is_dir() else None


_LEAN_436_BIN = _find_lean_436()
_TEST_MATHLIB_ROOT = _find_test_mathlib()
requires_lean_436 = pytest.mark.skipif(
    _LEAN_436_BIN is None, reason="Pinned Lean 4.36.0 toolchain not installed"
)
requires_live_mathlib = pytest.mark.skipif(
    _LEAN_436_BIN is None or _TEST_MATHLIB_ROOT is None,
    reason="Pinned Lean 4.36.0 or DISCOVERY_NET_TEST_MATHLIB not available",
)


def _git_cmd(repo: Path, *args: str) -> str:
    env = {**os.environ, **_GIT_ENV_COMMIT}
    res = subprocess.run(
        ["git", *args], cwd=repo, env=env, capture_output=True, text=True, check=True
    )
    return res.stdout.strip()


def _init_git_repo(repo: Path, files: dict[str, str]) -> str:
    repo.mkdir(parents=True, exist_ok=True)
    _git_cmd(repo, "init", "-q")
    for rel, content in files.items():
        target = repo / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    _git_cmd(repo, "add", ".")
    _git_cmd(repo, "commit", "-q", "-m", "init")
    return _git_cmd(repo, "rev-parse", "HEAD")


def _build_synthetic_mathlib(
    base: Path, *, populate_batteries: bool = True
) -> tuple[Path, str, str]:
    root = base / "mathlib4"
    pkg_dir = root / ".lake" / "packages" / "batteries"
    bat_rev = _init_git_repo(pkg_dir, {"Batteries.lean": "-- bat\n"})
    if populate_batteries:
        bat_lib = pkg_dir / ".lake" / "build" / "lib" / "lean"
        (bat_lib / "Batteries").mkdir(parents=True, exist_ok=True)
        (bat_lib / "Batteries.olean").write_bytes(_FAKE_OLEAN)
    manifest = {
        "version": "1.1.0",
        "packagesDir": ".lake/packages",
        "packages": [
            {"name": "batteries", "rev": bat_rev},
            {"name": "aesop", "rev": "a" * 40},
        ],
    }
    root_rev = _init_git_repo(
        root,
        {
            "lake-manifest.json": json.dumps(manifest),
            "Mathlib.lean": "-- root\n",
            "Mathlib/Data/Nat/Prime/Basic.lean": "-- cached\n",
            "Mathlib/Algebra/Ring/Basic.lean": "-- uncached\n",
        },
    )
    mlib = root / ".lake" / "build" / "lib" / "lean" / "Mathlib" / "Data" / "Nat" / "Prime"
    mlib.mkdir(parents=True, exist_ok=True)
    (mlib / "Basic.olean").write_bytes(_FAKE_OLEAN)
    return root.resolve(), root_rev, bat_rev


def _spec_for(rev: str, version: str = "4.36.0") -> dict[str, PinnedMathlibSpec]:
    return {
        version: PinnedMathlibSpec(
            revision=rev,
            reserved_roots=MATHLIB_SPECS["4.36.0"].reserved_roots,
        )
    }


def _mock_toolchain(tmp_path: Path, mathlib: MathlibInstallation | None = None) -> _ToolchainInfo:
    cdir = tmp_path / "mock_checker"
    cdir.mkdir(exist_ok=True)
    exe = cdir / "checker"
    exe.write_bytes(b"")
    return _ToolchainInfo(
        _DiscoveredLean("4.36.0", tmp_path / "sys", tmp_path / "lib", "/mock/lean"),
        cdir,
        cdir / "Run.lean",
        exe,
        mathlib=mathlib,
    )


def _defn_req(path: str, code: str, ref: str = "d") -> CheckRequest:
    src = Source(path, code.encode("utf-8"))
    art = Definition(ref=Ref(ref), toolchain=_TOOLCHAIN, entrypoint=path, sources=(src,))
    return CheckRequest(art, (src,), ())


def _proof_req(path: str, code: str, decl: str = "t", ref: str = "p") -> CheckRequest:
    src = Source(path, code.encode("utf-8"))
    art = Proof(
        ref=Ref(ref), toolchain=_TOOLCHAIN, entrypoint=path, sources=(src,), declaration=decl
    )
    return CheckRequest(art, (src,), ())


def _claim(ref: str, path: str, code: str, decl: str) -> Claim:
    return Claim(
        ref=Ref(ref),
        toolchain=_TOOLCHAIN,
        entrypoint=path,
        sources=(Source(path, code.encode("utf-8")),),
        declaration=decl,
    )


def _proof(ref: str, path: str, code: str, decl: str, target: str) -> Proof:
    return Proof(
        ref=Ref(ref),
        toolchain=_TOOLCHAIN,
        entrypoint=path,
        sources=(Source(path, code.encode("utf-8")),),
        declaration=decl,
        target=Ref(target),
    )


def _refutation(ref: str, path: str, code: str, decl: str, target: str) -> Refutation:
    return Refutation(
        ref=Ref(ref),
        toolchain=_TOOLCHAIN,
        entrypoint=path,
        sources=(Source(path, code.encode("utf-8")),),
        declaration=decl,
        target=Ref(target),
    )


def _encode_single_bundle(
    fp: bytes, module: str, role: ArtifactRole = "definition", decl: str | None = None
) -> Bundle:
    files = [BundleFileInput("self_olean", module, _FAKE_OLEAN)]
    if role in {"claim", "axiom"}:
        files.append(BundleFileInput("sealed_olean", module, _FAKE_SEALED))
    meta = BundleMetadata(
        policy_fingerprint_hex=fp.hex(),
        role=role,
        declaration=decl,
        has_target=False,
        toolchain=_TOOLCHAIN,
        entrypoint_module=module,
        self_order=(module,),
        dep_instances=(),
        assumption_instances=(),
    )
    return encode_bundle(
        meta,
        tuple(files),
        max_bundle_bytes=1024 * 1024,
        max_olean_bytes=512 * 1024,
        budget=_budget(),
    )


class _SpyHostRunner:
    def __init__(self, *, fail_timeout: bool = False) -> None:
        self.specs: list[_HostCommandSpec] = []
        self.fail_timeout = fail_timeout

    def run(self, spec: _HostCommandSpec, *, budget: Budget) -> _ProcessOutcome:
        self.specs.append(spec)
        if self.fail_timeout:
            budget.charge(1)
            return _ProcessTimedOut(1.0)
        return execute_bounded_process(spec, budget=budget)


class _SpyProcessRunner:
    def __init__(
        self,
        *,
        compile_rc: int = 0,
        compile_stderr: bytes = b"",
        checker_response: dict[str, object] | None = None,
    ) -> None:
        self.specs: list[_ProcessSpec] = []
        self.checker_requests: list[dict[str, object]] = []
        self.compile_rc = compile_rc
        self.compile_stderr = compile_stderr
        self.checker_response = checker_response

    @property
    def policy_tag(self) -> bytes:
        return b"spy-v1"

    def probe(self, *, budget: Budget) -> _ProcessSandboxUnavailable | None:
        budget.check()
        return None

    def run(self, spec: _ProcessSpec, *, budget: Budget) -> _ProcessOutcome:
        budget.charge(1)
        self.specs.append(spec)
        if "-o" in spec.args:
            if self.compile_rc != 0:
                return _ProcessExited(
                    self.compile_rc, b"", self.compile_stderr, len(self.compile_stderr)
                )
            Path(spec.args[spec.args.index("-o") + 1]).write_bytes(_FAKE_OLEAN)
            return _ProcessExited(0, b"", b"", 0)
        req = json.loads(Path(spec.args[-1]).read_text(encoding="utf-8"))
        self.checker_requests.append(req)
        if "sealed_out_path" in req:
            Path(req["sealed_out_path"]).write_bytes(_FAKE_SEALED)
        Path(req["type_repr_out_path"]).write_bytes(b"u=0;r=0\nconst(True,[])")
        resp = self.checker_response or {"ok": True, "axioms": []}
        Path(req["response_path"]).write_text(json.dumps(resp) + "\n", encoding="utf-8")
        return _ProcessExited(0, b"", b"", 0)


class _ForbidCompileChecker:
    def __init__(self, inner: LeanArtifactChecker) -> None:
        self._inner = inner
        self.replay_calls = 0

    @property
    def policy_fingerprint(self) -> bytes:
        return self._inner.policy_fingerprint

    def compile_and_check(self, request: CheckRequest, *, budget: Budget) -> CompileResult:
        raise AssertionError(f"unexpected compile_and_check({request.artifact.ref}, {budget})")

    def replay(self, request: CheckRequest, bundle: Bundle, *, budget: Budget) -> ReplayResult:
        self.replay_calls += 1
        return self._inner.replay(request, bundle, budget=budget)


def _symlink_target(target: Path, decoy: Path, name: str, ret: Path) -> Path:
    moved = decoy / name
    shutil.move(str(target), str(moved))
    target.symlink_to(moved)
    return ret


def _remove_dir(target: Path, ret: Path) -> Path:
    shutil.rmtree(target)
    return ret


def _link_root(root: Path, decoy: Path) -> Path:
    linked = decoy / "linked"
    linked.symlink_to(root)
    return linked


def _corrupt_symlink_case(root: Path, decoy: Path, case: str) -> Path:
    actions: dict[str, Callable[[], Path]] = {
        "missing_git": lambda: _remove_dir(root / ".git", root),
        "symlink_git": lambda: _symlink_target(root / ".git", decoy, "git", root),
        "symlink_root": lambda: _link_root(root, decoy),
        "symlink_build_lib": lambda: _symlink_target(
            root / ".lake/build/lib/lean", decoy, "lean", root
        ),
        "symlink_mathlib_dir": lambda: _symlink_target(
            root / ".lake/build/lib/lean/Mathlib", decoy, "Mathlib", root
        ),
        "symlink_pkg_checkout": lambda: _symlink_target(
            root / ".lake/packages/batteries", decoy, "bat", root
        ),
        "symlink_pkg_lib": lambda: _symlink_target(
            root / ".lake/packages/batteries/.lake/build/lib/lean", decoy, "bat_lean", root
        ),
        "missing_mathlib_dir": lambda: _remove_dir(root / ".lake/build/lib/lean/Mathlib", root),
        "symlink_manifest": lambda: _symlink_target(
            root / "lake-manifest.json", decoy, "manifest.json", root
        ),
    }
    return actions[case]()


# ---------------------------------------------------------------------------
# Group 1: Offline unit & mock tests (run in fast CI `unit` job!)
# ---------------------------------------------------------------------------


def test_pinned_library_policy_fingerprint_static_and_path_independent(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _forbid_spawn(*_args: object, **_kwargs: object) -> object:
        raise AssertionError("policy_fingerprint must not spawn subprocesses")

    monkeypatch.setattr(subprocess, "Popen", _forbid_spawn)
    src = load_checker_source()
    cfg_none = LeanCheckerConfig(allow_unsandboxed=True, mathlib_root=None)
    cfg_a = LeanCheckerConfig(allow_unsandboxed=True, mathlib_root=Path("/nonexistent/a"))
    cfg_b = LeanCheckerConfig(
        allow_unsandboxed=True, mathlib_root=Path("/nonexistent/b"), mathlib_version="v4.36.0"
    )
    c_none = LeanArtifactChecker(cfg_none)
    c_a = LeanArtifactChecker(cfg_a)
    c_b = LeanArtifactChecker(cfg_b)
    assert len(c_a.policy_fingerprint) == 32
    assert c_a.policy_fingerprint == c_b.policy_fingerprint
    assert c_a.policy_fingerprint != c_none.policy_fingerprint
    alt_specs = _spec_for("0" * 40)
    fp_alt_enabled = compute_policy_fingerprint(
        cfg_a, checker_source=src, runner_policy_tag=b"unsandboxed-v1", mathlib_specs=alt_specs
    )
    fp_alt_disabled = compute_policy_fingerprint(
        cfg_none, checker_source=src, runner_policy_tag=b"unsandboxed-v1", mathlib_specs=alt_specs
    )
    assert fp_alt_enabled != c_a.policy_fingerprint
    assert fp_alt_disabled == c_none.policy_fingerprint


def test_pinned_library_policy_fingerprint_version_and_reserved_roots_isolation() -> None:
    src = load_checker_source()
    cfg_a = LeanCheckerConfig(allow_unsandboxed=True, mathlib_root=Path("/nonexistent/a"))
    base_fp = LeanArtifactChecker(cfg_a).policy_fingerprint
    extended = {**MATHLIB_SPECS, "4.37.0": PinnedMathlibSpec("1" * 40, frozenset({"mathlib"}))}
    assert (
        compute_policy_fingerprint(
            cfg_a, checker_source=src, runner_policy_tag=b"unsandboxed-v1", mathlib_specs=extended
        )
        == base_fp
    )
    alt_roots = {
        "4.36.0": PinnedMathlibSpec(
            MATHLIB_SPECS["4.36.0"].revision, MATHLIB_SPECS["4.36.0"].reserved_roots | {"extra"}
        )
    }
    assert (
        compute_policy_fingerprint(
            cfg_a, checker_source=src, runner_policy_tag=b"unsandboxed-v1", mathlib_specs=alt_roots
        )
        != base_fp
    )


def test_pinned_library_version_config_and_mismatch_fails_closed(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="mathlib_version"):
        LeanCheckerConfig(mathlib_version="   ")
    with pytest.raises(ValueError, match="mathlib_version"):
        LeanCheckerConfig(mathlib_version="4.36.0\n")
    with pytest.raises(ValueError, match="unsupported mathlib_version"):
        LeanArtifactChecker(
            LeanCheckerConfig(
                allow_unsandboxed=True, mathlib_root=tmp_path, mathlib_version="9.9.9"
            )
        )
    cfg = LeanCheckerConfig(allow_unsandboxed=True, mathlib_root=tmp_path, mathlib_version="4.36.0")
    mgr = _ToolchainManager(cfg, checker_source=b"", workspace_base=tmp_path)
    mgr._discovered = _DiscoveredLean("4.37.0", tmp_path, tmp_path, "/mock/lean")
    with pytest.raises(_ToolchainError, match="mathlib_unavailable"):
        mgr.ensure(_budget())
    assert not mgr._mathlib_unavailable


@pytest.mark.parametrize(
    "bad_path",
    ["   ", "\t\n", "/a\x00b", "/a\ud800b", f"/a{os.pathsep}/b"],
)
def test_pinned_library_config_rejects_invalid_mathlib_root(bad_path: str) -> None:
    with pytest.raises(ValueError, match="mathlib_root"):
        LeanCheckerConfig(mathlib_root=Path(bad_path))


def test_pinned_library_git_checkout_valid_and_hardened_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root, root_rev, _bat_rev = _build_synthetic_mathlib(tmp_path)
    monkeypatch.setenv("GIT_DIR", "/evil/git")
    monkeypatch.setenv("DN_HOST_SECRET", "do-not-leak")
    spy = _SpyHostRunner()
    inst = load_mathlib(root, "4.36.0", budget=_budget(), runner=spy, specs=_spec_for(root_rev))
    assert inst.root == root
    assert inst.libraries == (
        root / ".lake/build/lib/lean",
        root / ".lake/packages/batteries/.lake/build/lib/lean",
    )
    assert {"mathlib", "batteries", "aesop"} <= inst.reserved_roots
    assert len(spy.specs) == 4
    for spec in spy.specs:
        assert Path(spec.args[0]).is_absolute()
        assert "--no-optional-locks" in spec.args
        assert "core.fsmonitor=false" in spec.args
        assert "diff.external=" in spec.args
        assert "core.pager=cat" in spec.args
        assert spec.env["GIT_CONFIG_NOSYSTEM"] == "1"
        assert spec.env["GIT_CONFIG_GLOBAL"] == "/dev/null"
        assert spec.env["GIT_TERMINAL_PROMPT"] == "0"
        assert "GIT_DIR" not in spec.env and "DN_HOST_SECRET" not in spec.env


def test_pinned_library_git_checkout_rejects_wrong_rev_and_dirty_trees(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root, root_rev, _ = _build_synthetic_mathlib(tmp_path / "r1")
    with pytest.raises(_MathlibError, match="mathlib_unavailable"):
        load_mathlib(root, "0.0.0", budget=_budget(), specs=_spec_for(root_rev))
    with pytest.raises(_MathlibError, match="mathlib_unavailable"):
        load_mathlib(root, "4.36.0", budget=_budget(), specs=_spec_for("0" * 40))
    (root / "Mathlib.lean").write_text("-- dirty unstaged\n", encoding="utf-8")
    with pytest.raises(_MathlibError, match="mathlib_unavailable"):
        load_mathlib(root, "4.36.0", budget=_budget(), specs=_spec_for(root_rev))
    _git_cmd(root, "add", "Mathlib.lean")
    with pytest.raises(_MathlibError, match="mathlib_unavailable"):
        load_mathlib(root, "4.36.0", budget=_budget(), specs=_spec_for(root_rev))
    root2, root2_rev, _ = _build_synthetic_mathlib(tmp_path / "r2")
    (root2 / ".lake/packages/batteries/Batteries.lean").write_text("-- dirty\n", encoding="utf-8")
    with pytest.raises(_MathlibError, match="mathlib_unavailable"):
        load_mathlib(root2, "4.36.0", budget=_budget(), specs=_spec_for(root2_rev))
    root3, root3_rev, _ = _build_synthetic_mathlib(tmp_path / "r3")
    monkeypatch.setattr(shutil, "which", lambda _name: None)
    with pytest.raises(_MathlibError, match="mathlib_unavailable"):
        load_mathlib(root3, "4.36.0", budget=_budget(), specs=_spec_for(root3_rev))


@pytest.mark.parametrize(
    "case",
    [
        "missing_git",
        "symlink_git",
        "symlink_root",
        "symlink_build_lib",
        "symlink_mathlib_dir",
        "symlink_pkg_checkout",
        "symlink_pkg_lib",
        "missing_mathlib_dir",
        "symlink_manifest",
    ],
)
def test_pinned_library_rejects_missing_and_symlinked_paths(tmp_path: Path, case: str) -> None:
    root, root_rev, _ = _build_synthetic_mathlib(tmp_path / case)
    decoy = tmp_path / f"decoy_{case}"
    decoy.mkdir()
    target_root = _corrupt_symlink_case(root, decoy, case)
    with pytest.raises(_MathlibError, match="mathlib_unavailable"):
        load_mathlib(target_root, "4.36.0", budget=_budget(), specs=_spec_for(root_rev))


@pytest.mark.parametrize(
    "manifest_text",
    [
        "{bad json",
        "[]",
        json.dumps({"packagesDir": "../evil", "packages": []}),
        json.dumps({"packages": "not-a-list"}),
        json.dumps({"packages": ["not-a-dict"]}),
        json.dumps({"packages": [{"name": "../evil", "rev": "a" * 40}]}),
        json.dumps({"packages": [{"name": "a/b", "rev": "a" * 40}]}),
        json.dumps({"packages": [{"name": "a\\b", "rev": "a" * 40}]}),
        json.dumps({"packages": [{"name": "..", "rev": "a" * 40}]}),
        json.dumps({"packages": [{"name": f"a{os.pathsep}b", "rev": "a" * 40}]}),
        json.dumps({"packages": [{"name": "bat", "rev": "A" * 40}]}),
        json.dumps({"packages": [{"name": "bat", "rev": "a" * 39}]}),
    ],
)
def test_pinned_library_rejects_malformed_and_traversal_lake_manifest(
    tmp_path: Path, manifest_text: str
) -> None:
    root = tmp_path / "repo"
    rev = _init_git_repo(root, {"lake-manifest.json": manifest_text})
    (root / ".lake/build/lib/lean/Mathlib").mkdir(parents=True)
    with pytest.raises(_MathlibError, match="mathlib_unavailable"):
        load_mathlib(root, "4.36.0", budget=_budget(), specs=_spec_for(rev))


def test_pinned_library_rejects_oversized_lake_manifest(tmp_path: Path) -> None:
    root = tmp_path / "big"
    pad = " " * (MAX_MANIFEST_BYTES + 128)
    rev = _init_git_repo(root, {"lake-manifest.json": f'{{"packages":[]}}{pad}'})
    (root / ".lake/build/lib/lean/Mathlib").mkdir(parents=True)
    with pytest.raises(_MathlibError, match="mathlib_unavailable"):
        load_mathlib(root, "4.36.0", budget=_budget(), specs=_spec_for(rev))


def test_pinned_library_toolchain_timeout_and_budget_not_negatively_cached(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root, root_rev, _ = _build_synthetic_mathlib(tmp_path)
    monkeypatch.setitem(
        MATHLIB_SPECS,
        "4.36.0",
        PinnedMathlibSpec(root_rev, MATHLIB_SPECS["4.36.0"].reserved_roots),
    )
    cfg = LeanCheckerConfig(allow_unsandboxed=True, mathlib_root=root)
    mgr = _ToolchainManager(cfg, checker_source=b"", workspace_base=tmp_path)
    mgr._discovered = _DiscoveredLean("4.36.0", tmp_path, tmp_path, "/mock/lean")
    build_calls: list[int] = []

    def _fake_build(
        _self: _ToolchainManager, _lean: _DiscoveredLean, _budget: Budget
    ) -> tuple[Path, Path, Path | None]:
        build_calls.append(1)
        return tmp_path, tmp_path / "Run.lean", None

    monkeypatch.setattr(_ToolchainManager, "_build_checker_dir", _fake_build)
    monkeypatch.setattr(mgr, "_runner", _SpyHostRunner(fail_timeout=True))
    with pytest.raises(_ToolchainError, match="timeout"):
        mgr.ensure(_budget())
    assert not mgr._mathlib_unavailable and build_calls == []
    monkeypatch.setattr(mgr, "_runner", _SpyHostRunner(fail_timeout=False))
    with pytest.raises(BudgetExceeded):
        mgr.ensure(_budget(work=1))
    assert not mgr._mathlib_unavailable and build_calls == []
    info = mgr.ensure(_budget())
    assert info.mathlib is not None and info.mathlib.root == root and len(build_calls) == 1


def test_pinned_library_toolchain_permanent_failure_negatively_cached_before_build(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = LeanCheckerConfig(allow_unsandboxed=True, mathlib_root=tmp_path / "missing_mathlib")
    mgr = _ToolchainManager(cfg, checker_source=b"", workspace_base=tmp_path)
    mgr._discovered = _DiscoveredLean("4.36.0", tmp_path, tmp_path, "/mock/lean")
    build_calls: list[int] = []

    def _fake_build(
        _self: _ToolchainManager, _lean: _DiscoveredLean, _b: Budget
    ) -> tuple[Path, Path, Path | None]:
        build_calls.append(1)
        return tmp_path, tmp_path / "Run.lean", None

    monkeypatch.setattr(_ToolchainManager, "_build_checker_dir", _fake_build)
    spy = _SpyHostRunner()
    monkeypatch.setattr(mgr, "_runner", spy)
    with pytest.raises(_ToolchainError, match="mathlib_unavailable"):
        mgr.ensure(_budget())
    assert mgr._mathlib_unavailable and build_calls == []
    with pytest.raises(_ToolchainError, match="mathlib_unavailable"):
        mgr.ensure(_budget())
    assert spy.specs == [] and build_calls == []


def test_pinned_library_header_scanner_and_partial_cache_detection(tmp_path: Path) -> None:
    root, root_rev, _ = _build_synthetic_mathlib(tmp_path)
    inst = load_mathlib(root, "4.36.0", budget=_budget(), specs=_spec_for(root_rev))
    src_ok = Source(
        "A.lean",
        (
            "\ufeff-- import Mathlib.InLineComment\n"
            "/- import Mathlib.InBlock /- nested -/ -/\n"
            "module\nprelude\n"
            "public meta import all Mathlib.Data.Nat.Prime.Basic\n"
            "private import Mathlib.Algebra.Ring.Basic\n"
            "import MathlibExtra\n"
            "import Init.Core\n"
            "private theorem foo : True := trivial\n"
        ).encode("utf-8"),
    )
    assert extract_mathlib_imports((src_ok,), budget=_budget()) == (
        "Mathlib.Data.Nat.Prime.Basic",
        "Mathlib.Algebra.Ring.Basic",
    )
    for bad in (
        b"import Mathlib.Data.Nat.Prime.Basic\nimport\n",
        b"import Mathlib.Data.Nat.Prime.Basic\nimport all\n",
        b"import Mathlib.Data.Nat.Prime.Basic\n/- unclosed",
        b"\xff\xfeimport Mathlib.Data.Nat.Prime.Basic\n",
        b"import Mathlib.Data.Nat.Prime.Basic\x00\n",
        "import «Mathlib»\n".encode(),
    ):
        assert extract_mathlib_imports((Source("Bad.lean", bad),), budget=_budget()) == ()
    with pytest.raises(BudgetExceeded):
        bomb = Source("Bomb.lean", ("/- " * 200 + "-/ " * 200).encode("ascii"))
        extract_mathlib_imports((bomb,), budget=_budget(work=2))
    assert inst.has_source_without_olean("Mathlib.Algebra.Ring.Basic")
    assert inst.has_source_without_olean("Mathlib")
    assert not inst.has_source_without_olean("Mathlib.Data.Nat.Prime.Basic")
    assert not inst.has_source_without_olean("Mathlib.DoesNotExist")
    assert not inst.has_source_without_olean("Mathlib.algebra.ring.basic")
    assert not inst.has_source_without_olean("Init.Core")
    assert not inst.has_source_without_olean("Mathlib/../evil")


def test_pinned_library_partial_cache_reason_and_unspoofable_stderr(tmp_path: Path) -> None:
    root, root_rev, _ = _build_synthetic_mathlib(tmp_path)
    inst = load_mathlib(root, "4.36.0", budget=_budget(), specs=_spec_for(root_rev))
    reason_uncached = (
        "failed to import trusted modules: object file '/x/Basic.olean' "
        "of module Mathlib.Algebra.Ring.Basic does not exist"
    )
    reason_fake = "failed to import trusted modules: of module Mathlib.DoesNotExist does not exist"
    assert missing_cached_mathlib_in_reason(reason_uncached, inst)
    assert not missing_cached_mathlib_in_reason(reason_fake, inst)
    assert not missing_cached_mathlib_in_reason(
        "failed to import trusted modules: unknown module prefix 'MathlibExtra'", inst
    )
    assert not missing_cached_mathlib_in_reason("other of module Mathlib.Algebra.Ring.Basic", inst)
    assert not missing_cached_mathlib_in_reason(reason_uncached, None)
    assert check_mathlib_availability(
        (Source("U.lean", b"import Mathlib.Algebra.Ring.Basic\n"),), inst, budget=_budget()
    ) == Incomplete("mathlib_unavailable")
    assert (
        check_mathlib_availability(
            (Source("C.lean", b"import Mathlib.Data.Nat.Prime.Basic\n"),), inst, budget=_budget()
        )
        is None
    )
    spy = _SpyProcessRunner(compile_rc=1, compile_stderr=b"unknown module prefix 'Mathlib'\n")
    chk = LeanArtifactChecker(
        LeanCheckerConfig(allow_unsandboxed=True, mathlib_root=None),
        _runner=spy,
        _workspace_base=tmp_path,
        _toolchain_info=_mock_toolchain(tmp_path, mathlib=None),
    )
    assert chk.compile_and_check(
        _defn_req("Use.lean", "import Mathlib.Data.Nat.Prime.Basic\n"), budget=_budget()
    ) == Incomplete("mathlib_unavailable")
    assert spy.specs == []
    assert chk.compile_and_check(
        _defn_req("Spoof.lean", "#eval throwError \"unknown module prefix 'Mathlib'\"\n"),
        budget=_budget(),
    ) == Rejected("compile_failed")
    assert len(spy.specs) == 1


def test_pinned_library_lean_path_and_sandbox_mounts(tmp_path: Path) -> None:
    root, root_rev, _ = _build_synthetic_mathlib(tmp_path)
    inst = load_mathlib(root, "4.36.0", budget=_budget(), specs=_spec_for(root_rev))
    spy = _SpyProcessRunner()
    tc = _mock_toolchain(tmp_path, mathlib=inst)
    chk = LeanArtifactChecker(
        LeanCheckerConfig(allow_unsandboxed=True, mathlib_root=root),
        _runner=spy,
        _workspace_base=tmp_path,
        _toolchain_info=tc,
    )
    req = _defn_req("Cached.lean", "import Mathlib.Data.Nat.Prime.Basic\ndef x := 1\n")
    assert isinstance(chk.compile_and_check(req, budget=_budget()), CheckedBundle)
    comp_spec, check_spec = spy.specs
    comp_parts = comp_spec.env["LEAN_PATH"].split(os.pathsep)
    assert comp_parts[: 1 + len(inst.libraries)] == [
        str(tc.lean.libdir),
        *(str(p) for p in inst.libraries),
    ]
    assert check_spec.env["LEAN_PATH"].split(os.pathsep) == [
        str(tc.lean.libdir),
        str(tc.checker_dir),
        *(str(p) for p in inst.libraries),
    ]
    for spec in (comp_spec, check_spec):
        assert set(inst.libraries) <= set(spec.mounts.ro_paths)
        assert root not in spec.mounts.ro_paths
        assert (root / ".git") not in spec.mounts.ro_paths
    assert spy.checker_requests[0]["mathlib"] is True


def test_pinned_library_replay_partial_cache_direct_and_transitive(tmp_path: Path) -> None:
    root, root_rev, _ = _build_synthetic_mathlib(tmp_path)
    inst = load_mathlib(root, "4.36.0", budget=_budget(), specs=_spec_for(root_rev))
    tc = _mock_toolchain(tmp_path, mathlib=inst)
    chk = LeanArtifactChecker(
        LeanCheckerConfig(allow_unsandboxed=True, mathlib_root=root),
        _runner=_SpyProcessRunner(),
        _workspace_base=tmp_path,
        _toolchain_info=tc,
    )
    req = _defn_req("Cached.lean", "import Mathlib.Data.Nat.Prime.Basic\ndef x := 1\n")
    compiled = chk.compile_and_check(req, budget=_budget())
    assert isinstance(compiled, CheckedBundle)
    assert chk.compile_and_check(
        _defn_req("Uncached.lean", "import Mathlib.Algebra.Ring.Basic\n"), budget=_budget()
    ) == Incomplete("mathlib_unavailable")
    assert chk.replay(
        _defn_req("Cached.lean", "import Mathlib.Algebra.Ring.Basic\n"),
        compiled.bundle,
        budget=_budget(),
    ) == Incomplete("mathlib_unavailable")
    spy_miss = _SpyProcessRunner(
        checker_response={
            "ok": False,
            "code": "invalid_module",
            "reason": (
                "failed to import trusted modules: object file '/x/Basic.olean' "
                "of module Mathlib.Algebra.Ring.Basic does not exist"
            ),
        }
    )
    chk_miss = LeanArtifactChecker(
        LeanCheckerConfig(allow_unsandboxed=True, mathlib_root=root),
        _runner=spy_miss,
        _workspace_base=tmp_path,
        _toolchain_info=tc,
    )
    assert chk_miss.replay(req, compiled.bundle, budget=_budget()) == Incomplete(
        "mathlib_unavailable"
    )


def test_pinned_library_reserved_roots_partial_full_determinism_and_discovery_verify(
    tmp_path: Path,
) -> None:
    root_full, rev_full, _ = _build_synthetic_mathlib(tmp_path / "full", populate_batteries=True)
    root_part, rev_part, _ = _build_synthetic_mathlib(tmp_path / "part", populate_batteries=False)
    for extra_dir in ("Cache", "Archive", "ExtraRandom"):
        (root_full / ".lake/build/lib/lean" / extra_dir).mkdir(parents=True)
    (root_full / ".lake/build/lib/lean/Bogus.olean").write_bytes(_FAKE_OLEAN)
    inst_full = load_mathlib(root_full, "4.36.0", budget=_budget(), specs=_spec_for(rev_full))
    inst_part = load_mathlib(root_part, "4.36.0", budget=_budget(), specs=_spec_for(rev_part))
    assert inst_full.reserved_roots == inst_part.reserved_roots
    assert {
        "archive",
        "cache",
        "mathlibtest",
        "importgraphlake",
        "quote4",
    } <= inst_part.reserved_roots
    assert "extrarandom" not in inst_full.reserved_roots and "bogus" not in inst_full.reserved_roots
    assert not is_valid_module_name("DiscoveryVerify")
    assert not is_valid_module_name("discoveryverify.Checker")
    chk = LeanArtifactChecker(
        LeanCheckerConfig(allow_unsandboxed=True, mathlib_root=root_part),
        _runner=_SpyProcessRunner(),
        _workspace_base=tmp_path,
        _toolchain_info=_mock_toolchain(tmp_path, mathlib=inst_part),
    )
    assert chk.compile_and_check(
        _defn_req("DiscoveryVerify.lean", ""), budget=_budget()
    ) == Rejected("invalid_artifact")
    assert chk.compile_and_check(_defn_req("Batteries.lean", ""), budget=_budget()) == Rejected(
        "reserved_module_shadow"
    )
    assert chk.compile_and_check(_defn_req("Archive.lean", ""), budget=_budget()) == Rejected(
        "reserved_module_shadow"
    )
    assert chk.compile_and_check(_defn_req("Aesop/Helper.lean", ""), budget=_budget()) == Rejected(
        "reserved_module_shadow"
    )


def _build_transitive_partial_mathlib(tmp_path: Path) -> MathlibInstallation:
    root, _rev, _bat_rev = _build_synthetic_mathlib(tmp_path / "part", populate_batteries=False)
    for rel, code in (
        ("Mathlib/CachedA.lean", "import Mathlib.Algebra.Ring.Basic\n"),
        ("Mathlib/CachedLeaf.lean", "import Mathlib.Data.Nat.Prime.Basic\n"),
        ("Mathlib/UsesBat.lean", "import Batteries\n"),
        ("Mathlib/UsesAesop.lean", "import Aesop\n"),
    ):
        (root / rel).write_text(code, encoding="utf-8")
    _git_cmd(root, "add", ".")
    _git_cmd(root, "commit", "-q", "-m", "add transitive")
    new_rev = _git_cmd(root, "rev-parse", "HEAD")
    mlib = root / ".lake/build/lib/lean/Mathlib"
    for name in ("CachedA.olean", "CachedLeaf.olean", "UsesBat.olean", "UsesAesop.olean"):
        (mlib / name).write_bytes(_FAKE_OLEAN)
    return load_mathlib(root, "4.36.0", budget=_budget(), specs=_spec_for(new_rev))


def test_pinned_library_transitive_mathlib_and_lake_package_partial_cache(tmp_path: Path) -> None:
    inst = _build_transitive_partial_mathlib(tmp_path)
    for code in (
        b"import Mathlib.CachedA\n",
        b"import Mathlib.UsesBat\n",
        b"import Mathlib.UsesAesop\n",
    ):
        assert check_mathlib_availability((Source("U.lean", code),), inst, budget=_budget()) == (
            Incomplete("mathlib_unavailable")
        )
    assert (
        check_mathlib_availability(
            (Source("Ok.lean", b"import Mathlib.CachedLeaf\n"),), inst, budget=_budget()
        )
        is None
    )
    assert inst._memo.get("Mathlib.CachedLeaf") == ("Mathlib.Data.Nat.Prime.Basic",)
    assert (
        check_mathlib_availability((Source("A.lean", b"import Aesop\n"),), inst, budget=_budget())
        is None
    )
    assert (
        check_mathlib_availability(
            (Source("N.lean", b"import Mathlib.DoesNotExist\n"),), inst, budget=_budget()
        )
        is None
    )
    assert missing_cached_mathlib_in_reason(
        "failed to import trusted modules: unknown module prefix 'Batteries'", inst
    )
    aesop_msg = (
        "failed to import trusted modules: object file '/x/Aesop.olean' "
        "of module Aesop does not exist"
    )
    assert missing_cached_mathlib_in_reason(aesop_msg, inst)
    assert not missing_cached_mathlib_in_reason(
        "failed to import trusted modules: of module Batteries.DoesNotExist does not exist", inst
    )


def test_pinned_library_compile_failed_dep_probe_fallback(tmp_path: Path) -> None:
    root, root_rev, _ = _build_synthetic_mathlib(tmp_path)
    inst = load_mathlib(root, "4.36.0", budget=_budget(), specs=_spec_for(root_rev))
    tc = _mock_toolchain(tmp_path, mathlib=inst)
    cfg = LeanCheckerConfig(allow_unsandboxed=True, mathlib_root=root)
    miss_resp: dict[str, object] = {
        "ok": False,
        "code": "invalid_module",
        "reason": (
            "failed to import trusted modules: object file '/x/Basic.olean' "
            "of module Mathlib.Algebra.Ring.Basic does not exist"
        ),
    }
    spy_miss = _SpyProcessRunner(compile_rc=1, checker_response=miss_resp)
    chk_miss = LeanArtifactChecker(
        cfg, _runner=spy_miss, _workspace_base=tmp_path, _toolchain_info=tc
    )
    dep_bundle = _encode_single_bundle(chk_miss.policy_fingerprint, "DepMod")
    dep_inst = compute_instance_digest(chk_miss.policy_fingerprint, dep_bundle, budget=_budget())
    usr_src = Source("UsrMod.lean", b"import DepMod\ndef y := 1\n")
    usr_art = Definition(
        ref=Ref("usr"),
        toolchain=_TOOLCHAIN,
        entrypoint="UsrMod.lean",
        sources=(usr_src,),
        dependencies=(Ref("dep"),),
    )
    req = CheckRequest(
        usr_art,
        (usr_src,),
        (Binding(Ref("dep"), "dependency", Checked(dep_inst, b"\x01" * 32), dep_bundle),),
    )
    assert chk_miss.compile_and_check(req, budget=_budget()) == Incomplete("mathlib_unavailable")
    assert spy_miss.checker_requests[0]["command"] == "verify_context"
    assert spy_miss.checker_requests[0]["self_oleans"] == []
    assert spy_miss.checker_requests[0]["mathlib"] is True
    spy_ok = _SpyProcessRunner(compile_rc=1, checker_response={"ok": True, "axioms": []})
    chk_ok = LeanArtifactChecker(cfg, _runner=spy_ok, _workspace_base=tmp_path, _toolchain_info=tc)
    assert chk_ok.compile_and_check(req, budget=_budget()) == Rejected("compile_failed")


def test_pinned_library_dep_probe_tight_budget_preserves_compile_failed(tmp_path: Path) -> None:
    root, root_rev, _ = _build_synthetic_mathlib(tmp_path)
    inst = load_mathlib(root, "4.36.0", budget=_budget(), specs=_spec_for(root_rev))
    tc = _mock_toolchain(tmp_path, mathlib=inst)
    cfg = LeanCheckerConfig(allow_unsandboxed=True, mathlib_root=root)

    class _BudgetExhaustingProbeRunner(_SpyProcessRunner):
        def run(self, spec: _ProcessSpec, *, budget: Budget) -> _ProcessOutcome:
            if "-o" in spec.args:
                budget.charge(1)
                return _ProcessExited(1, b"", b"syntax error", 12)
            budget.charge(1_000_000)
            return _ProcessExited(0, b"", b"", 0)

    chk = LeanArtifactChecker(
        cfg, _runner=_BudgetExhaustingProbeRunner(), _workspace_base=tmp_path, _toolchain_info=tc
    )
    dep_bundle = _encode_single_bundle(chk.policy_fingerprint, "DepMod")
    dep_inst = compute_instance_digest(chk.policy_fingerprint, dep_bundle, budget=_budget())
    usr_src = Source("UsrMod.lean", b"import DepMod\nbad\n")
    usr_art = Definition(
        ref=Ref("usr"),
        toolchain=_TOOLCHAIN,
        entrypoint="UsrMod.lean",
        sources=(usr_src,),
        dependencies=(Ref("dep"),),
    )
    req = CheckRequest(
        usr_art,
        (usr_src,),
        (Binding(Ref("dep"), "dependency", Checked(dep_inst, b"\x01" * 32), dep_bundle),),
    )
    assert chk.compile_and_check(req, budget=_budget()) == Rejected("compile_failed")


def test_pinned_library_protocol_is_pure_codec(tmp_path: Path) -> None:
    proto_path = (
        Path(__file__).resolve().parents[1] / "src/discovery_net/verification/lean/_protocol.py"
    )
    assert "_mathlib" not in proto_path.read_text(encoding="utf-8")
    resp = tmp_path / "rej.json"
    resp.write_text(
        json.dumps({"ok": False, "code": "invalid_module", "reason": "missing olean"}),
        encoding="utf-8",
    )
    assert parse_checker_response(resp, root_dir=tmp_path, budget=_budget()) == _CheckerRejected(
        code="invalid_module", reason="missing olean"
    )


def test_pinned_library_closure_and_replay_reserved_module_shadow(tmp_path: Path) -> None:
    root_part, rev_part, _ = _build_synthetic_mathlib(tmp_path / "part", populate_batteries=False)
    inst_part = load_mathlib(root_part, "4.36.0", budget=_budget(), specs=_spec_for(rev_part))
    chk = LeanArtifactChecker(
        LeanCheckerConfig(allow_unsandboxed=True, mathlib_root=root_part),
        _runner=_SpyProcessRunner(),
        _workspace_base=tmp_path,
        _toolchain_info=_mock_toolchain(tmp_path, mathlib=inst_part),
    )
    fp = chk.policy_fingerprint
    bat_bundle = _encode_single_bundle(fp, "Batteries")
    assert chk.replay(_defn_req("Batteries.lean", ""), bat_bundle, budget=_budget()) == Rejected(
        "reserved_module_shadow"
    )
    bat_inst = compute_instance_digest(fp, bat_bundle, budget=_budget())
    use_src = Source("UseBat.lean", b"def y := 1\n")
    dep_art = Definition(
        ref=Ref("u"),
        toolchain=_TOOLCHAIN,
        entrypoint="UseBat.lean",
        sources=(use_src,),
        dependencies=(Ref("bat"),),
    )
    dep_bind = Binding(Ref("bat"), "dependency", Checked(bat_inst, b"\x01" * 32), bat_bundle)
    dep_req = CheckRequest(dep_art, (use_src,), (dep_bind,))
    tgt_bundle = _encode_single_bundle(fp, "Aesop", role="claim", decl="c")
    tgt_inst = compute_instance_digest(fp, tgt_bundle, budget=_budget())
    prf = _proof("p", "Prf.lean", "theorem p : True := trivial\n", "p", "tgt")
    tgt_bind = Binding(Ref("tgt"), "target", Checked(tgt_inst, b"\x02" * 32), tgt_bundle)
    tgt_req = CheckRequest(prf, prf.sources, (tgt_bind,))
    policy = _ClosurePolicy(fp, _TOOLCHAIN, 1024 * 1024, 512 * 1024, inst_part.reserved_roots)
    for req, self_ord in ((dep_req, ("UseBat",)), (tgt_req, ("Prf",))):
        with _Workspace(tmp_path) as ws, pytest.raises(_ClosureError) as exc_info:
            _ClosureBuilder(policy, ws, _budget()).build(req, self_ord)
        assert exc_info.value.outcome == Rejected("reserved_module_shadow")


def test_pinned_library_local_engine_missing_mathlib_is_unverifiable_including_refutation(
    tmp_path: Path,
) -> None:
    chk = LeanArtifactChecker(
        LeanCheckerConfig(allow_unsandboxed=True, mathlib_root=None),
        _runner=_SpyProcessRunner(),
        _workspace_base=tmp_path,
        _toolchain_info=_mock_toolchain(tmp_path, mathlib=None),
    )
    m_claim = _claim(
        "mc", "MC.lean", "import Mathlib.Data.Nat.Prime.Basic\ntheorem c : True := by sorry\n", "c"
    )
    plain = _claim("pc", "PC.lean", "theorem pc : True := by sorry\n", "pc")
    m_refute = _refutation(
        "mr",
        "MR.lean",
        "import Mathlib.Data.Nat.Prime.Basic\ntheorem r : True -> False := by sorry\n",
        "r",
        "pc",
    )
    limits = Limits(work=100_000, transient_bytes=128 * 1024 * 1024, seconds=60.0)
    eng = LocalEngine(
        checker=chk,
        limits=limits,
        store=MemoryCheckStore(max_bytes=16 * 1024 * 1024, max_entries=64),
    )
    with eng.operation() as verifier:
        r1 = verifier.verify(
            VerificationRequest(context=VerificationContext((m_claim,)), root=Ref("mc"))
        )
        r2 = verifier.verify(
            VerificationRequest(context=VerificationContext((plain, m_refute)), root=Ref("pc"))
        )
    assert r1 == AssessmentResult(AssessmentStatus.UNVERIFIABLE, (), ())
    assert r2 == AssessmentResult(AssessmentStatus.UNVERIFIABLE, (), ())


def test_pinned_library_mathlib_unavailable_logs_actionable_warning(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    chk = LeanArtifactChecker(
        LeanCheckerConfig(allow_unsandboxed=True, mathlib_root=None),
        _runner=_SpyProcessRunner(),
        _workspace_base=tmp_path,
        _toolchain_info=_mock_toolchain(tmp_path, mathlib=None),
    )
    with caplog.at_level(logging.WARNING):
        res = chk.compile_and_check(
            _defn_req("NeedMathlib.lean", "import Mathlib.Data.Nat.Prime.Basic\ndef x := 1\n"),
            budget=_budget(),
        )
    assert res == Incomplete("mathlib_unavailable")
    assert any(
        "mathlib_unavailable" in r.message and "mathlib_root" in r.message for r in caplog.records
    )


# ---------------------------------------------------------------------------
# Group 2: Live Lean 4.36.0 strict Bool test & live pinned Mathlib E2E tests
# ---------------------------------------------------------------------------


def _invoke_checker_json(
    tc: _ToolchainInfo, payload: dict[str, object], work_dir: Path, idx: int
) -> _CheckerAccepted | _CheckerRejected | Incomplete:
    resp_path = work_dir / f"resp_{idx}.json"
    req_path = work_dir / f"req_{idx}.json"
    req_path.write_text(json.dumps({**payload, "response_path": str(resp_path)}), encoding="utf-8")
    args = (
        (str(tc.checker_executable), str(req_path))
        if tc.checker_executable is not None
        else (tc.lean.lean_exe, "--threads=1", "--run", str(tc.checker_runner), str(req_path))
    )
    spec = _HostCommandSpec(
        args=args,
        cwd=tc.checker_dir,
        env={
            "LEAN_PATH": f"{tc.lean.libdir}{os.pathsep}{tc.checker_dir}",
            "PATH": "/usr/bin:/bin",
            "DYLD_LIBRARY_PATH": str(tc.lean.libdir),
            "LD_LIBRARY_PATH": str(tc.lean.libdir),
        },
        timeout_seconds=15.0,
        max_output_bytes=1024 * 1024,
    )
    out = execute_bounded_process(spec, budget=_budget())
    assert isinstance(out, _ProcessExited) and out.returncode == 0
    return parse_checker_response(resp_path, root_dir=work_dir, budget=_budget())


@requires_lean_436
def test_live_lean_strict_mathlib_bool_parse(tmp_path: Path) -> None:
    assert _LEAN_436_BIN is not None
    cfg = LeanCheckerConfig(lean_binary=_LEAN_436_BIN, allow_unsandboxed=True)
    with LeanArtifactChecker(cfg, _workspace_base=tmp_path) as chk:
        tc = chk._toolchain.ensure(_budget())
        base: dict[str, object] = {
            "command": "verify_context",
            "sysroot": str(tc.lean.sysroot),
            "dep_oleans": [],
            "self_oleans": [],
            "allowed_assumptions": [],
            "type_repr_out_path": str(tmp_path / "type_repr.txt"),
            "max_heartbeats": cfg.max_heartbeats,
            "max_rec_depth": cfg.max_rec_depth,
        }
        cases: list[tuple[dict[str, object], bool]] = [
            ({}, True),
            ({"mathlib": False}, True),
            ({"mathlib": True}, True),
            ({"mathlib": "true"}, False),
            ({"mathlib": 1}, False),
            ({"mathlib": None}, False),
            ({"mathlib": []}, False),
        ]
        for idx, (extra, expect_ok) in enumerate(cases):
            parsed = _invoke_checker_json(tc, {**base, **extra}, tmp_path, idx)
            assert (
                isinstance(parsed, _CheckerAccepted)
                if expect_ok
                else (parsed == Incomplete("checker_protocol_error"))
            )


def test_live_mathlib_ci_must_have_mathlib() -> None:
    if os.environ.get("DISCOVERY_NET_CI_LEAN_JOB") != "1":
        return
    assert _LEAN_436_BIN is not None, "CI lean job must provide DISCOVERY_NET_LEAN_436"
    assert _TEST_MATHLIB_ROOT is not None, "CI lean job must provide DISCOVERY_NET_TEST_MATHLIB"
    assert (_TEST_MATHLIB_ROOT / ".lake/build/lib/lean/Mathlib").is_dir()


@pytest.fixture(scope="module")
def live_mathlib_checker() -> Iterator[LeanArtifactChecker]:
    if _LEAN_436_BIN is None or _TEST_MATHLIB_ROOT is None:
        pytest.skip("Pinned Lean 4.36.0 or DISCOVERY_NET_TEST_MATHLIB not available")
    cfg = LeanCheckerConfig(
        lean_binary=_LEAN_436_BIN, mathlib_root=_TEST_MATHLIB_ROOT, timeout_seconds=120.0
    )
    with LeanArtifactChecker(cfg) as checker:
        assert checker.warm_up(budget=_budget(seconds=180.0)) is None
        yield checker


@requires_live_mathlib
def test_live_mathlib_local_engine_e2e_reuse_and_zero_compile_replay(
    live_mathlib_checker: LeanArtifactChecker,
) -> None:
    claim = _claim(
        "c17",
        "Primes/Claim17.lean",
        "import Mathlib.Data.Nat.Prime.Basic\ntheorem c17 : Nat.Prime 17 := by sorry\n",
        "c17",
    )
    proof = _proof(
        "p17",
        "Primes/Proof17.lean",
        "import Mathlib.Tactic.NormNum.Prime\ntheorem p17 : Nat.Prime 17 := by norm_num\n",
        "p17",
        "c17",
    )
    req = VerificationRequest(context=VerificationContext((claim, proof)), root=Ref("c17"))
    store = MemoryCheckStore(max_bytes=128 * 1024 * 1024, max_entries=64)
    limits = Limits(work=100_000, transient_bytes=256 * 1024 * 1024, seconds=180.0)
    eng = LocalEngine(checker=live_mathlib_checker, limits=limits, store=store)
    with eng.operation(limits=limits) as verifier:
        assert verifier.verify(req, mode="reuse") == AssessmentResult(
            AssessmentStatus.VERIFIED, (), ()
        )
    replay_only = _ForbidCompileChecker(live_mathlib_checker)
    replay_eng = LocalEngine(checker=replay_only, limits=limits, store=store)
    with replay_eng.operation(limits=limits) as verifier:
        assert verifier.verify(req, mode="replay") == AssessmentResult(
            AssessmentStatus.VERIFIED, (), ()
        )
    assert replay_only.replay_calls == 2


@requires_live_mathlib
def test_live_mathlib_none_yields_unverifiable_including_refutation() -> None:
    assert _LEAN_436_BIN is not None
    cfg = LeanCheckerConfig(lean_binary=_LEAN_436_BIN, mathlib_root=None, timeout_seconds=60.0)
    limits = Limits(work=100_000, transient_bytes=128 * 1024 * 1024, seconds=120.0)
    m_claim = _claim(
        "mc",
        "MC.lean",
        "import Mathlib.Data.Nat.Prime.Basic\ntheorem c : Nat.Prime 17 := by sorry\n",
        "c",
    )
    plain = _claim("pc", "PC.lean", "theorem pc : True := by sorry\n", "pc")
    m_refute = _refutation(
        "mr",
        "MR.lean",
        "import Mathlib.Data.Nat.Prime.Basic\ntheorem r : True -> False := by sorry\n",
        "r",
        "pc",
    )
    with LeanArtifactChecker(cfg) as chk:
        assert chk.warm_up(budget=_budget(seconds=120.0)) is None
        store = MemoryCheckStore(max_bytes=32 * 1024 * 1024, max_entries=32)
        eng = LocalEngine(checker=chk, limits=limits, store=store)
        with eng.operation(limits=limits) as verifier:
            assert verifier.verify(
                VerificationRequest(context=VerificationContext((m_claim,)), root=Ref("mc"))
            ) == AssessmentResult(AssessmentStatus.UNVERIFIABLE, (), ())
            assert verifier.verify(
                VerificationRequest(context=VerificationContext((plain, m_refute)), root=Ref("pc"))
            ) == AssessmentResult(AssessmentStatus.UNVERIFIABLE, (), ())
        spoof = _defn_req(
            "Spoof.lean",
            "#eval (throw (IO.userError \"unknown module prefix 'Mathlib'\") : IO Unit)\n",
        )
        assert chk.compile_and_check(spoof, budget=_budget()) == Rejected("compile_failed")


def _find_uncached_mathlib_module(mathlib_root: Path) -> str | None:
    src_base = mathlib_root / "Mathlib"
    olean_base = mathlib_root / ".lake/build/lib/lean/Mathlib"
    for lean_file in sorted(src_base.rglob("*.lean")):
        rel = lean_file.relative_to(src_base)
        mod = "Mathlib." + ".".join(rel.with_suffix("").parts)
        if (
            has_valid_module_segments(mod)
            and not (olean_base / rel.with_suffix(".olean")).is_file()
        ):
            return mod
    return None


@requires_live_mathlib
def test_live_mathlib_trust_boundary_partial_cache_and_sandbox_hides_git(
    live_mathlib_checker: LeanArtifactChecker,
) -> None:
    assert _TEST_MATHLIB_ROOT is not None
    b = _budget(seconds=120.0)
    assert live_mathlib_checker.compile_and_check(
        _defn_req("Batteries.lean", "def x := 1\n"), budget=b
    ) == Rejected("reserved_module_shadow")
    assert live_mathlib_checker.compile_and_check(
        _defn_req("DiscoveryVerify.lean", "def x := 1\n"), budget=b
    ) == Rejected("invalid_artifact")
    assert live_mathlib_checker.compile_and_check(
        _proof_req("UseAesop.lean", "import Aesop\ntheorem t : True := trivial\n", ref="a"),
        budget=b,
    ) == Rejected("disallowed_import")
    assert live_mathlib_checker.compile_and_check(
        _proof_req(
            "SorryPrime.lean",
            "import Mathlib.Data.Nat.Prime.Basic\ntheorem t : True := by sorry\n",
            ref="s",
        ),
        budget=b,
    ) == Rejected("sorry_detected")
    assert live_mathlib_checker.compile_and_check(
        _defn_req("NoMod.lean", "import Mathlib.DoesNotExist\n"), budget=b
    ) == Rejected("compile_failed")
    uncached = _find_uncached_mathlib_module(_TEST_MATHLIB_ROOT.resolve())
    if os.environ.get("DISCOVERY_NET_CI_LEAN_JOB") == "1":
        assert uncached is not None
    if uncached is not None:
        assert live_mathlib_checker.compile_and_check(
            _defn_req("Uncached.lean", f"import {uncached}\n"), budget=b
        ) == Incomplete("mathlib_unavailable")
    git_head = _TEST_MATHLIB_ROOT.resolve() / ".git" / "HEAD"
    read_git = _defn_req("ReadGit.lean", f'#eval IO.FS.readFile "{git_head}"\ndef x := 1\n')
    assert live_mathlib_checker.compile_and_check(read_git, budget=b) == Rejected("compile_failed")
