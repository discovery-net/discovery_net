"""Unit and live OS-sandbox adversarial tests for ``verification.lean``."""

import errno
import json
import logging
import os
import resource
import shutil
import signal
import socket
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path

import pytest

from discovery_net.verification.budget import Budget, BudgetExceeded, Limits
from discovery_net.verification.checking.backends import CheckedBundle, CheckRequest
from discovery_net.verification.lean import (
    LeanArtifactChecker,
    LeanCheckerConfig,
    SandboxConfig,
)
from discovery_net.verification.lean._exec import (
    _BoundedSubprocessRunner,
    _ExecutionHooks,
    execute_bounded_process,
)
from discovery_net.verification.lean._os_limits import (
    DEFAULT_MAX_OPEN_FILES,
    _CgroupV2Scope,
    _clamp_rlimit_pair,
    _RlimitBounds,
    disk_quota_exceeded,
    macos_pgid_rss_bytes,
    resolve_cgroup_root,
    wrap_with_macos_ulimit,
    wrap_with_prlimit,
)
from discovery_net.verification.lean._paths import OLEAN_MAGIC
from discovery_net.verification.lean._runner import (
    _UNAVAILABLE_RUNNER,
    _HostCommandSpec,
    _ProcessExited,
    _ProcessFileSizeExceeded,
    _ProcessMemoryExceeded,
    _ProcessOutcome,
    _ProcessSandboxUnavailable,
    _ProcessSignaled,
    _ProcessSpec,
    _ProcessTimedOut,
    _ResourceLimits,
    _SandboxMountSpec,
    build_clean_env,
)
from discovery_net.verification.lean._sandbox import (
    _CachedProbeRunner,
    _find_true_binary,
    _LinuxBwrapRunner,
    _MacOSSeatbeltRunner,
    _ProbeOptions,
    build_bwrap_args,
    build_seatbelt_profile,
    select_default_runner,
    validate_mounts,
)
from discovery_net.verification.lean._toolchain import _DiscoveredLean, _ToolchainInfo
from discovery_net.verification.models import (
    Claim,
    Definition,
    Incomplete,
    Proof,
    Ref,
    Rejected,
    Source,
)

_TOOLCHAIN = "v4.36.0"
_FAKE_OLEAN = OLEAN_MAGIC + b"\x00" * 27
_FAKE_SEALED = OLEAN_MAGIC + b"\x01" * 27
_LINUX_SYS_PREFIXES = tuple(Path(p) for p in ("/usr", "/lib", "/lib64", "/lib32", "/bin", "/sbin"))


def _budget(seconds: float = 60.0) -> Budget:
    return Budget(Limits(work=100_000, transient_bytes=128 * 1024 * 1024, seconds=seconds))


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


def _has_active_cgroup_root() -> bool:
    raw = os.environ.get("DISCOVERY_NET_CGROUP_ROOT", "").strip()
    if not raw:
        return False
    root = Path(raw)
    return root.is_dir() and (root / "cgroup.controllers").is_file()


_LEAN_436_BIN = _find_lean_436()
_HAS_MACOS_LIVE = (
    sys.platform == "darwin"
    and _LEAN_436_BIN is not None
    and shutil.which("sandbox-exec") is not None
)
_HAS_LINUX_LIVE = (
    sys.platform.startswith("linux")
    and _LEAN_436_BIN is not None
    and shutil.which("bwrap") is not None
    and _has_active_cgroup_root()
)
requires_macos_live = pytest.mark.skipif(
    not _HAS_MACOS_LIVE, reason="macOS sandbox-exec + pinned Lean 4.36.0 not available"
)
requires_linux_live = pytest.mark.skipif(
    not _HAS_LINUX_LIVE, reason="Linux bwrap + cgroup v2 + pinned Lean 4.36.0 not available"
)


def _proof_req(name: str, code: str, decl: str = "bad") -> CheckRequest:
    rel = f"Sb/{name}.lean"
    src = Source(rel, code.encode("utf-8"))
    art = Proof(
        ref=Ref(name), toolchain=_TOOLCHAIN, entrypoint=rel, sources=(src,), declaration=decl
    )
    return CheckRequest(art, (src,), ())


def _make_mounts(tmp_path: Path) -> tuple[Path, Path, Path, Path]:
    ro, rw, home, tmp = tmp_path / "ro", tmp_path / "rw", tmp_path / "home", tmp_path / "tmp"
    for path in (ro, rw, home, tmp):
        path.mkdir(exist_ok=True)
    return ro, rw, home, tmp


def _mock_toolchain(tmp_path: Path) -> _ToolchainInfo:
    cdir = tmp_path / "mock_checker"
    cdir.mkdir(exist_ok=True)
    exe = cdir / "checker"
    exe.write_bytes(b"")
    return _ToolchainInfo(
        _DiscoveredLean("4.36.0", tmp_path, tmp_path, "/mock/lean"), cdir, cdir / "Run.lean", exe
    )


def _open_fd_count() -> int:
    return len(os.listdir("/dev/fd")) if Path("/dev/fd").is_dir() else 0


class _SpyRunner:
    def __init__(self) -> None:
        self.seen: list[_ProcessSpec] = []

    @property
    def policy_tag(self) -> bytes:
        return b"spy-v1"

    def probe(self, *, budget: Budget) -> _ProcessSandboxUnavailable | None:
        budget.check()
        return None

    def run(self, spec: _ProcessSpec, *, budget: Budget) -> _ProcessOutcome:
        budget.charge(1)
        self.seen.append(spec)
        if "-o" in spec.args:
            Path(spec.args[spec.args.index("-o") + 1]).write_bytes(_FAKE_OLEAN)
            return _ProcessExited(0, b"", b"", 0)
        req = json.loads(Path(spec.args[-1]).read_text(encoding="utf-8"))
        if "sealed_out_path" in req:
            Path(req["sealed_out_path"]).write_bytes(_FAKE_SEALED)
        Path(req["type_repr_out_path"]).write_bytes(b"u=0;r=0\nconst(True,[])")
        Path(req["response_path"]).write_text('{"ok": true, "axioms": []}\n', encoding="utf-8")
        return _ProcessExited(0, b"", b"", 0)


# ---------------------------------------------------------------------------
# Pure unit tests (run on every platform, including Lean-less CI unit job)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "kwargs",
    [
        {"memory_max_bytes": 0},
        {"memory_max_bytes": True},
        {"max_tmpfs_bytes": -1},
        {"max_pids": 3},
        {"max_pids": False},
        {"max_file_size_bytes": 0},
        {"cgroup_root": Path("   ")},
        {"cgroup_root": Path("bad\x00path")},
        {"cgroup_root": Path("\ud800")},
    ],
)
def test_sandbox_config_validation_rejects_invalid_values(kwargs: dict[str, object]) -> None:
    with pytest.raises(ValueError):
        SandboxConfig(**kwargs)  # type: ignore[arg-type]


def test_sandbox_config_min_pids_and_fingerprint_invariance() -> None:
    assert SandboxConfig(max_pids=4).max_pids == 4
    c1 = LeanArtifactChecker(
        LeanCheckerConfig(sandbox=SandboxConfig()), _runner=_UNAVAILABLE_RUNNER
    )
    c2 = LeanArtifactChecker(
        LeanCheckerConfig(
            sandbox=SandboxConfig(
                memory_max_bytes=128 * 1024 * 1024,
                max_tmpfs_bytes=32 * 1024 * 1024,
                max_pids=12,
                max_file_size_bytes=16 * 1024 * 1024,
                cgroup_root=Path("/tmp/custom-cg"),
            )
        ),
        _runner=_UNAVAILABLE_RUNNER,
    )
    assert c1.policy_fingerprint == c2.policy_fingerprint


def test_validate_mounts_rejects_overlaps_root_and_bad_paths(tmp_path: Path) -> None:
    ro = tmp_path / "ws" / "ro_src"
    ro.mkdir(parents=True)
    exe = tmp_path / "bin" / "lean"
    exe.parent.mkdir()
    exe.write_bytes(b"")
    for rw_bad in (
        ro,
        ro / "nested",
        tmp_path / "ws",
        tmp_path / "bin",
        Path("/"),
        Path("/usr"),
        Path("/usr/local/tmp"),
        Path("/System/Library"),
    ):
        assert validate_mounts(_SandboxMountSpec(exe, (ro,), (rw_bad,))) is not None
    assert validate_mounts(_SandboxMountSpec(exe, (ro,), (), (tmp_path / "ws",))) is not None
    for bad in ("bad\x00p", "bad\np", "bad\rp", "\ud800"):
        assert validate_mounts(_SandboxMountSpec(Path(bad))) is not None
    evil_link = tmp_path / "link_to_evil"
    evil_link.symlink_to(tmp_path / "line\ntarget")
    assert validate_mounts(_SandboxMountSpec(evil_link)) is not None


def test_build_bwrap_args_clearenv_cgroup_and_tmpfs_split(tmp_path: Path) -> None:
    ro, rw, home, tmp = _make_mounts(tmp_path)
    env = build_clean_env(lean_path=str(ro), home_dir=home, tmp_dir=tmp, shared_lib_dir=ro)
    spec = _ProcessSpec(
        args=(str(ro / "lean"), "--threads=1"),
        cwd=rw,
        env=env,
        limits=_ResourceLimits(timeout_seconds=12.0, max_output_bytes=4096, max_tmpfs_bytes=90_000),
        mounts=_SandboxMountSpec(ro / "lean", (ro, ro), (rw, rw), (home, tmp)),
    )
    args = build_bwrap_args(spec, bwrap_binary="/usr/bin/bwrap")
    assert args[0] == "/usr/bin/bwrap"
    for flag in (
        "--unshare-net",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
        "--unshare-cgroup-try",
        "--cap-drop",
        "--new-session",
        "--die-with-parent",
        "--clearenv",
        "--chdir",
    ):
        assert flag in args
    assert [int(args[i + 1]) for i, tok in enumerate(args) if tok == "--size"] == [30_000] * 3
    setenv_pairs = {args[i + 1]: args[i + 2] for i, tok in enumerate(args) if tok == "--setenv"}
    for key in ("LEAN_PATH", "HOME", "TMPDIR", "LD_LIBRARY_PATH"):
        assert setenv_pairs[key] == env[key]
    ro_binds = [
        args[i + 1]
        for i, tok in enumerate(args)
        if tok == "--ro-bind" and args[i + 1] == str(ro.resolve())
    ]
    assert ro_binds == [str(ro.resolve())]
    assert args[-3:] == ("--", str(ro / "lean"), "--threads=1")


def test_wrap_with_prlimit_and_nofile_clamp() -> None:
    wrapped = wrap_with_prlimit(
        ("/usr/bin/bwrap", "--", "lean"),
        prlimit_binary="/usr/bin/prlimit",
        bounds=_RlimitBounds(cpu_seconds=12, fsize_bytes=4096),
    )
    nf_soft, nf_hard = _clamp_rlimit_pair(
        *resource.getrlimit(resource.RLIMIT_NOFILE), DEFAULT_MAX_OPEN_FILES, DEFAULT_MAX_OPEN_FILES
    )
    nf_arg = f"{nf_soft}" if nf_soft == nf_hard else f"{nf_soft}:{nf_hard}"
    assert wrapped[:6] == (
        "/usr/bin/prlimit",
        "--cpu=12:13",
        "--fsize=4096",
        f"--nofile={nf_arg}",
        "--core=0",
        "--",
    )
    wrapped_small = wrap_with_prlimit(
        ("/usr/bin/bwrap", "--", "lean"),
        prlimit_binary="/usr/bin/prlimit",
        bounds=_RlimitBounds(cpu_seconds=12, fsize_bytes=4096, nofile=64),
    )
    assert "--nofile=64" in wrapped_small


def test_wrap_with_prlimit_and_seatbelt_profile(tmp_path: Path) -> None:
    special = tmp_path / 'dir"with\\quote'
    special.mkdir()
    real_bin = special / "real_lean"
    real_bin.write_bytes(b"")
    shim = tmp_path / "shim_lean"
    shim.symlink_to(real_bin)
    profile = build_seatbelt_profile(
        _SandboxMountSpec(exec_path=shim, ro_paths=(special,), rw_paths=(tmp_path / "out",))
    )
    expected_exec = str(real_bin.resolve()).replace("\\", "\\\\").replace('"', '\\"')
    for clause in (
        "(version 1)",
        "(deny default)",
        '(import "system.sb")',
        "(deny network*)",
        "(deny process-fork)",
        "(deny mach-register)",
        '(deny file-write-create (prefix "/cores/"))',
        '(deny file-read-data (literal "/private/etc/passwd") '
        '(literal "/private/etc/master.passwd"))',
        "(allow signal (target self))",
        "(allow file-read-metadata ",
        "(allow process-exec ",
        f'(literal "{expected_exec}")',
        '(literal "/dev/null")',
        "(deny file-map-executable ",
    ):
        assert clause in profile
    with pytest.raises(ValueError, match="unsafe sandbox mount path"):
        build_seatbelt_profile(_SandboxMountSpec(exec_path=Path("bad\npath")))


def test_cgroup_v2_scope_limits_oom_and_procs_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    scope = _CgroupV2Scope(cgroup_root=tmp_path, memory_max_bytes=1024, pids_max=8)
    assert scope.create() is True
    assert (scope.leaf_dir / "memory.max").read_text(encoding="ascii").strip() == "1024"
    assert (scope.leaf_dir / "pids.max").read_text(encoding="ascii").strip() == "8"
    assert (scope.leaf_dir / "memory.swap.max").read_text(encoding="ascii").strip() == "0"
    assert (scope.leaf_dir / "memory.oom.group").read_text(encoding="ascii").strip() == "1"
    (scope.leaf_dir / "memory.events").write_text("oom_group_kill 1\n", encoding="ascii")
    assert scope.oom_killed() is True
    (scope.leaf_dir / "memory.events").write_text("oom_kill 1\n", encoding="ascii")
    assert scope.oom_killed() is True
    (scope.leaf_dir / "cgroup.procs").write_text("999999\n", encoding="ascii")
    killed: list[tuple[int, int]] = []
    monkeypatch.setattr(os, "kill", lambda pid, sig: killed.append((pid, sig)))
    scope.kill_all()
    assert killed == [(999999, signal.SIGKILL)]
    assert not (scope.leaf_dir / "cgroup.kill").exists()
    t0 = time.monotonic()
    scope.cleanup()
    assert time.monotonic() - t0 < 0.2
    assert scope.leaf_dir.exists()


def test_cgroup_v2_scope_required_fail_closed_ebusy_and_root_resolution(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    empty_scope = _CgroupV2Scope(cgroup_root=tmp_path, memory_max_bytes=1024, pids_max=8)
    empty_scope.leaf_dir.mkdir()
    empty_scope.cleanup()
    assert not empty_scope.leaf_dir.exists()
    for missing in ("memory.max", "pids.max"):
        cleaned: list[bool] = []

        class _FailScope(_CgroupV2Scope):
            def _write_required(self, filename: str, content: str, _t: str = missing) -> None:
                if filename == _t:
                    raise OSError(errno.EACCES, "denied")
                super()._write_required(filename, content)

            def cleanup(self, _c: list[bool] = cleaned) -> None:
                _c.append(True)
                super().cleanup()

        fail_scope = _FailScope(cgroup_root=tmp_path, memory_max_bytes=1024, pids_max=8)
        assert fail_scope.create() is False and cleaned == [True]
        if missing == "memory.max":
            assert not fail_scope.leaf_dir.exists()
    explicit = tmp_path / "missing-cg"
    assert resolve_cgroup_root(explicit) == explicit
    monkeypatch.setenv("DISCOVERY_NET_CGROUP_ROOT", str(explicit))
    assert resolve_cgroup_root(None) == explicit
    monkeypatch.setenv("DISCOVERY_NET_CGROUP_ROOT", "   ")
    assert resolve_cgroup_root(None) is None


def test_pipe_barrier_attach_failure_and_no_fd_leak(tmp_path: Path) -> None:
    sentinel = tmp_path / "should_not_exist"

    class _DenyScope(_CgroupV2Scope):
        def attach(self, _pid: int) -> bool:
            return False

    class _AllowScope(_CgroupV2Scope):
        def attach(self, _pid: int) -> bool:
            return True

    before_fds = _open_fd_count()
    deny_scope = _DenyScope(cgroup_root=tmp_path, memory_max_bytes=1024, pids_max=8)
    assert deny_scope.create() is True
    try:
        code = f"import pathlib; pathlib.Path({str(sentinel)!r}).write_text('pwn')"
        out = execute_bounded_process(
            _HostCommandSpec((sys.executable, "-c", code), tmp_path, {}, 5.0, 4096),
            budget=_budget(),
            hooks=_ExecutionHooks(deny_scope),
        )
        assert isinstance(out, _ProcessSandboxUnavailable) and not sentinel.exists()
    finally:
        deny_scope.cleanup()
    allow_scope = _AllowScope(cgroup_root=tmp_path, memory_max_bytes=1024, pids_max=8)
    assert allow_scope.create() is True
    try:
        ok = execute_bounded_process(
            _HostCommandSpec((sys.executable, "-c", "pass"), tmp_path, {}, 5.0, 4096),
            budget=_budget(),
            hooks=_ExecutionHooks(allow_scope),
        )
        assert isinstance(ok, _ProcessExited) and ok.returncode == 0
    finally:
        allow_scope.cleanup()
    assert _open_fd_count() == before_fds


def test_runner_signal_classification(tmp_path: Path) -> None:
    cases = (
        (signal.SIGXFSZ, _ProcessFileSizeExceeded),
        (signal.SIGXCPU, _ProcessTimedOut),
        (signal.SIGKILL, _ProcessSignaled),
        (signal.SIGTERM, _ProcessSignaled),
        (signal.SIGABRT, _ProcessSignaled),
        (signal.SIGSEGV, _ProcessSignaled),
        (signal.SIGBUS, _ProcessSignaled),
    )
    for sig, expected_type in cases:
        # CPython ignores SIGXFSZ by default; restore SIG_DFL to mirror native Lean binaries.
        code = (
            f"import os; os.kill(os.getpid(), {int(sig)})"
            if sig == signal.SIGKILL
            else f"import os, signal; signal.signal({int(sig)}, signal.SIG_DFL); "
            f"os.kill(os.getpid(), {int(sig)})"
        )
        hooks = (
            _ExecutionHooks(fsize_limit_bytes=4096) if sig == signal.SIGXFSZ else _ExecutionHooks()
        )
        out = execute_bounded_process(
            _HostCommandSpec((sys.executable, "-c", code), tmp_path, {}, 5.0, 4096),
            budget=_budget(),
            hooks=hooks,
        )
        assert isinstance(out, expected_type), (sig, out)
        if isinstance(out, _ProcessSignaled):
            assert out.signum == int(sig)


def test_runner_bwrap_128_and_unsandboxed_sigxfsz(tmp_path: Path) -> None:
    for sig in (signal.SIGBUS, signal.SIGFPE, signal.SIGILL, signal.SIGSYS, signal.SIGPIPE):
        bwrap_out = execute_bounded_process(
            _HostCommandSpec(
                (sys.executable, "-c", f"import sys; sys.exit({128 + int(sig)})"),
                tmp_path,
                {},
                5.0,
                4096,
            ),
            budget=_budget(),
        )
        assert isinstance(bwrap_out, _ProcessSignaled) and bwrap_out.signum == int(sig)
    raw_sigxfsz = execute_bounded_process(
        _HostCommandSpec(
            (
                sys.executable,
                "-c",
                "import os, signal; signal.signal(signal.SIGXFSZ, signal.SIG_DFL); "
                "os.kill(os.getpid(), signal.SIGXFSZ)",
            ),
            tmp_path,
            {},
            5.0,
            4096,
        ),
        budget=_budget(),
    )
    assert isinstance(raw_sigxfsz, _ProcessSignaled) and raw_sigxfsz.signum == int(signal.SIGXFSZ)


def test_runner_post_eof_rss_poll_and_deadline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    close_and_sleep = "import os, time; os.close(1); os.close(2); time.sleep(5)"
    monkeypatch.setattr(
        "discovery_net.verification.lean._exec.macos_pgid_rss_bytes",
        lambda _pgid: 100 * 1024 * 1024,
    )
    t0 = time.monotonic()
    rss_out = execute_bounded_process(
        _HostCommandSpec((sys.executable, "-c", close_and_sleep), tmp_path, {}, 5.0, 4096),
        budget=_budget(),
        hooks=_ExecutionHooks(macos_rss_limit_bytes=16 * 1024 * 1024),
    )
    assert isinstance(rss_out, _ProcessMemoryExceeded)
    assert time.monotonic() - t0 < 1.5
    monkeypatch.setattr(
        "discovery_net.verification.lean._exec.macos_pgid_rss_bytes", lambda _pgid: 0
    )
    with pytest.raises(BudgetExceeded) as exc:
        execute_bounded_process(
            _HostCommandSpec((sys.executable, "-c", close_and_sleep), tmp_path, {}, 5.0, 4096),
            budget=_budget(seconds=0.2),
            hooks=_ExecutionHooks(macos_rss_limit_bytes=16 * 1024 * 1024),
        )
    assert exc.value.cause == "deadline"


def test_find_true_prefers_canonical_and_clamp_rlimit_pair(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_bin = tmp_path / "true"
    fake_bin.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
    fake_bin.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}:{os.environ.get('PATH', '')}")
    found = _find_true_binary()
    assert found in {"/usr/bin/true", "/bin/true"}
    inf = resource.RLIM_INFINITY
    assert _clamp_rlimit_pair(inf, inf, 5, 6) == (5, 6)
    assert _clamp_rlimit_pair(10, 10, 20, 21) == (10, 10)
    assert _clamp_rlimit_pair(4, 10, 8, 9) == (4, 9)
    assert _clamp_rlimit_pair(8, 8, 3, 4) == (3, 4)


def test_disk_quota_exceeded_ignores_symlinks_and_caps_entries(tmp_path: Path) -> None:
    outside = tmp_path / "outside.bin"
    outside.write_bytes(b"x" * 10_000)
    watched = tmp_path / "watched"
    watched.mkdir()
    (watched / "ext_link").symlink_to(outside)
    assert not disk_quota_exceeded((watched,), max_bytes=1024, max_entries=16)
    (watched / "real.bin").write_bytes(b"a" * 2048)
    assert disk_quota_exceeded((watched,), max_bytes=1024, max_entries=16)
    assert disk_quota_exceeded((watched,), max_bytes=100_000, max_entries=1)
    assert not disk_quota_exceeded((tmp_path / "nonexistent_dir",), max_bytes=1024, max_entries=16)
    sym_root = tmp_path / "sym_root"
    sym_root.symlink_to(watched)
    assert disk_quota_exceeded((sym_root,), max_bytes=10_000_000, max_entries=1000)
    if os.geteuid() != 0:
        hidden = tmp_path / "hidden_watch"
        sub = hidden / "secret"
        sub.mkdir(parents=True)
        (sub / "payload.bin").write_bytes(b"z" * 4096)
        sub.chmod(0o000)
        try:
            assert disk_quota_exceeded((hidden,), max_bytes=10_000_000, max_entries=1000)
        finally:
            sub.chmod(0o700)


def test_disk_quota_exceeded_streams_without_materializing_scandir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    yielded = 0

    class _FakeEntry:
        name = "f"
        path = str(tmp_path / "f")

        def is_dir(self, *, follow_symlinks: bool = True) -> bool:
            assert not follow_symlinks
            return False

        def is_file(self, *, follow_symlinks: bool = True) -> bool:
            assert not follow_symlinks
            return False

    class _StreamingScan:
        def __enter__(self) -> Iterator[_FakeEntry]:
            return self._gen()

        def __exit__(self, *_exc: object) -> None:
            return None

        def _gen(self) -> Iterator[_FakeEntry]:
            nonlocal yielded
            for _ in range(100_000):
                yielded += 1
                yield _FakeEntry()

    monkeypatch.setattr(os, "scandir", lambda _p: _StreamingScan())
    assert disk_quota_exceeded((tmp_path,), max_bytes=1024, max_entries=5)
    assert yielded == 6


def test_macos_pgid_rss_bytes_and_per_process_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    pgid = 424242
    exited = subprocess.CompletedProcess(args=(), returncode=1, stdout="", stderr="")
    monkeypatch.setattr(subprocess, "run", lambda *_a, **_kw: exited)
    with caplog.at_level(logging.WARNING):
        assert macos_pgid_rss_bytes(pgid) == 0
    assert caplog.records == []

    def _raise_timeout(*_a: object, **_kw: object) -> object:
        raise subprocess.TimeoutExpired(cmd=("/bin/ps",), timeout=1.0)

    monkeypatch.setattr(subprocess, "run", _raise_timeout)
    with caplog.at_level(logging.WARNING):
        assert macos_pgid_rss_bytes(pgid) is None
    assert len(caplog.records) == 1

    caplog.clear()
    alive = subprocess.CompletedProcess(args=(), returncode=0, stdout=" 128\n 64\n", stderr="")
    monkeypatch.setattr(subprocess, "run", lambda *_a, **_kw: alive)
    assert macos_pgid_rss_bytes(pgid) == 192 * 1024
    bad_ps = subprocess.CompletedProcess(args=(), returncode=1, stdout="", stderr="\x1b[31mbad\n")
    monkeypatch.setattr(subprocess, "run", lambda *_a, **_kw: bad_ps)
    with caplog.at_level(logging.WARNING):
        assert macos_pgid_rss_bytes(pgid) is None
    assert len(caplog.records) == 1 and "\x1b" not in caplog.records[0].message

    monkeypatch.setattr(
        "discovery_net.verification.lean._exec.macos_pgid_rss_bytes", lambda _p: None
    )
    sleep_cmd = (sys.executable, "-c", "import time; time.sleep(5)")
    out = execute_bounded_process(
        _HostCommandSpec(sleep_cmd, tmp_path, {}, 5.0, 4096),
        budget=_budget(),
        hooks=_ExecutionHooks(macos_rss_limit_bytes=16 * 1024 * 1024),
    )
    assert isinstance(out, _ProcessMemoryExceeded)


def test_probe_state_machine_does_not_cache_timeout(tmp_path: Path) -> None:
    calls = 0

    class _FlakyRunner:
        @property
        def policy_tag(self) -> bytes:
            return b"flaky-v1"

        def probe(self, *, budget: Budget) -> _ProcessSandboxUnavailable | _ProcessTimedOut | None:
            budget.check()
            return None

        def run(self, _spec: _ProcessSpec, *, budget: Budget) -> _ProcessOutcome:
            nonlocal calls
            calls += 1
            if calls == 1:
                raise BudgetExceeded(scope="call", cause="deadline")
            if calls == 2:
                return _ProcessTimedOut(1.0)
            budget.check()
            return _ProcessExited(0, b"", b"", 0)

    cached = _CachedProbeRunner(_ProbeOptions(5.0, tmp_path, SandboxConfig()))
    flaky = _FlakyRunner()
    with pytest.raises(BudgetExceeded):
        cached.probe(flaky, budget=_budget())
    assert isinstance(cached.probe(flaky, budget=_budget()), _ProcessTimedOut)
    assert cached.probe(flaky, budget=_budget()) is None
    assert cached.probe(flaky, budget=_budget()) is None
    assert calls == 3


def test_checker_warm_up_maps_probe_timeout(tmp_path: Path) -> None:
    class _TimeoutProbeRunner:
        @property
        def policy_tag(self) -> bytes:
            return b"to-probe-v1"

        def probe(self, *, budget: Budget) -> _ProcessSandboxUnavailable | _ProcessTimedOut | None:
            budget.check()
            return _ProcessTimedOut(0.5)

        def run(self, _spec: _ProcessSpec, *, budget: Budget) -> _ProcessOutcome:
            budget.check()
            return _ProcessExited(0, b"", b"", 0)

    checker = LeanArtifactChecker(
        LeanCheckerConfig(lean_binary="/nonexistent/lean"),
        _runner=_TimeoutProbeRunner(),
        _workspace_base=tmp_path,
    )
    assert checker.warm_up(budget=_budget()) == Incomplete("timeout")


def test_select_default_runner_and_linux_cgroup_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    assert isinstance(
        select_default_runner(LeanCheckerConfig(allow_unsandboxed=True)), _BoundedSubprocessRunner
    )
    monkeypatch.setattr("discovery_net.verification.lean._sandbox.sys.platform", "linux")
    monkeypatch.setattr("discovery_net.verification.lean._sandbox.shutil.which", lambda _n: None)
    assert select_default_runner(LeanCheckerConfig()) is _UNAVAILABLE_RUNNER
    monkeypatch.setattr(
        "discovery_net.verification.lean._sandbox.shutil.which", lambda n: f"/usr/bin/{n}"
    )
    monkeypatch.delenv("DISCOVERY_NET_CGROUP_ROOT", raising=False)
    ro, rw, home, tmp = _make_mounts(tmp_path)
    sample = _ProcessSpec(
        args=("/usr/bin/true",),
        cwd=rw,
        env=build_clean_env(lean_path="", home_dir=home, tmp_dir=tmp),
        limits=_ResourceLimits(timeout_seconds=5.0, max_output_bytes=4096),
        mounts=_SandboxMountSpec(Path("/usr/bin/true"), (ro,), (rw,), (home, tmp)),
    )
    with caplog.at_level(logging.WARNING):
        for cfg in (
            LeanCheckerConfig(),
            LeanCheckerConfig(sandbox=SandboxConfig(cgroup_root=tmp_path / "nonexistent-cg")),
            LeanCheckerConfig(sandbox=SandboxConfig(cgroup_root=tmp_path)),
        ):
            selected = select_default_runner(cfg, workspace_base=tmp_path)
            assert isinstance(selected, _LinuxBwrapRunner)
            assert isinstance(selected.probe(budget=_budget()), _ProcessSandboxUnavailable)
            assert isinstance(selected.run(sample, budget=_budget()), _ProcessSandboxUnavailable)
    assert any("DISCOVERY_NET_CGROUP_ROOT" in r.message for r in caplog.records)
    caplog.clear()
    with caplog.at_level(logging.WARNING):
        chk = LeanArtifactChecker(LeanCheckerConfig(), _workspace_base=tmp_path)
        assert chk.warm_up(budget=_budget()) == Incomplete("sandbox_unavailable")
    assert len(caplog.records) == 1 and "DISCOVERY_NET_CGROUP_ROOT" in caplog.records[0].message


def test_spy_runner_least_privilege_mounts(tmp_path: Path) -> None:
    spy = _SpyRunner()
    checker = LeanArtifactChecker(
        LeanCheckerConfig(),
        _runner=spy,
        _workspace_base=tmp_path,
        _toolchain_info=_mock_toolchain(tmp_path),
    )
    d_src = Source("Def.lean", b"def x := 1\n")
    d_art = Definition(ref=Ref("d"), toolchain=_TOOLCHAIN, entrypoint="Def.lean", sources=(d_src,))
    assert isinstance(
        checker.compile_and_check(CheckRequest(d_art, (d_src,), ()), budget=_budget()),
        CheckedBundle,
    )
    comp_m, def_chk_m = spy.seen[0].mounts, spy.seen[1].mounts
    ws_root = comp_m.rw_paths[0].parent
    assert all(
        "ELAN_HOME" not in s.env and s.env["HOME"] == str(ws_root / "home") for s in spy.seen
    )
    assert ws_root not in (*comp_m.ro_paths, *comp_m.rw_paths, *comp_m.tmpfs_paths)
    assert ws_root / "ro_src" in comp_m.ro_paths and ws_root / "ro_self" in comp_m.ro_paths
    assert ws_root / "out" == comp_m.rw_paths[0]
    assert ws_root / "sealed_staging" not in def_chk_m.rw_paths
    assert (
        ws_root / "ro_src" not in def_chk_m.ro_paths and ws_root / "out" not in def_chk_m.ro_paths
    )

    spy.seen.clear()
    c_src = Source("Clm.lean", b"theorem c : True := by sorry\n")
    c_art = Claim(
        ref=Ref("c"), toolchain=_TOOLCHAIN, entrypoint="Clm.lean", sources=(c_src,), declaration="c"
    )
    assert isinstance(
        checker.compile_and_check(CheckRequest(c_art, (c_src,), ()), budget=_budget()),
        CheckedBundle,
    )
    assert spy.seen[1].mounts.rw_paths[1].name == "sealed_staging"


def test_warm_up_probes_before_toolchain_without_path_leak(tmp_path: Path) -> None:
    secret_lean = tmp_path / "secret_dir" / "lean"
    unavail = LeanArtifactChecker(
        LeanCheckerConfig(lean_binary=str(secret_lean)),
        _runner=_UNAVAILABLE_RUNNER,
        _workspace_base=tmp_path,
    )
    outcome = unavail.warm_up(budget=_budget())
    assert outcome == Incomplete("sandbox_unavailable")
    assert str(tmp_path) not in repr(outcome)
    assert unavail._toolchain._discovered is None


# ---------------------------------------------------------------------------
# Live macOS Seatbelt + Lean 4.36.0 adversarial tests
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def macos_checker() -> Iterator[LeanArtifactChecker]:
    if not _HAS_MACOS_LIVE:
        pytest.skip("macOS sandbox-exec + pinned Lean 4.36.0 not available")
    assert _LEAN_436_BIN is not None
    cfg = LeanCheckerConfig(lean_binary=_LEAN_436_BIN, timeout_seconds=20.0)
    with LeanArtifactChecker(cfg) as checker:
        assert checker._runner.policy_tag == b"macos-seatbelt-v1"
        assert checker.warm_up(budget=_budget()) is None
        yield checker


@requires_macos_live
def test_macos_live_end_to_end_replay(macos_checker: LeanArtifactChecker) -> None:
    src = Source("Goal.lean", b"theorem g : 2 + 2 = 4 := by sorry\n")
    req = CheckRequest(
        Claim(
            ref=Ref("g"),
            toolchain=_TOOLCHAIN,
            entrypoint="Goal.lean",
            sources=(src,),
            declaration="g",
        ),
        (src,),
        (),
    )
    res = macos_checker.compile_and_check(req, budget=_budget())
    assert isinstance(res, CheckedBundle)
    assert macos_checker.replay(req, res.bundle, budget=_budget()) == res.checked


@requires_macos_live
def test_macos_live_escape_and_fork_denied(
    macos_checker: LeanArtifactChecker, tmp_path: Path
) -> None:
    secret = tmp_path / "secret.txt"
    secret.write_text("top-secret", encoding="utf-8")
    escape_out = tmp_path / "escaped.txt"
    cases = (
        ("ReadSecret", f'#eval IO.FS.readFile "{secret}"\ntheorem bad : True := trivial\n'),
        (
            "WriteEscape",
            f'#eval IO.FS.writeFile "{escape_out}" "pwn"\ntheorem bad : True := trivial\n',
        ),
        (
            "MutateSrc",
            '#eval IO.FS.writeFile "Sb/MutateSrc.lean" "x"\ntheorem bad : True := trivial\n',
        ),
        (
            "Fork",
            '#eval IO.Process.output { cmd := "/bin/sh", args := #["-c", "echo hi"] }\n'
            "theorem bad : True := trivial\n",
        ),
    )
    for name, code in cases:
        assert macos_checker.compile_and_check(
            _proof_req(name, code), budget=_budget()
        ) == Rejected("compile_failed"), name
    assert not escape_out.exists()


@requires_macos_live
def test_macos_live_seatbelt_c2_escapes_denied(
    macos_checker: LeanArtifactChecker, tmp_path: Path
) -> None:
    cf_file = tmp_path / ".CFUserTextEncoding"
    cf_file.write_text("0:0", encoding="utf-8")
    stat_target = tmp_path / "meta_secret.txt"
    stat_target.write_text("secret", encoding="utf-8")
    cases = (
        ("CfWrite", f'#eval IO.FS.writeFile "{cf_file}" "pwned"\ntheorem bad : True := trivial\n'),
        (
            "MetaStat",
            f'#eval do let _ ← (System.FilePath.mk "{stat_target}").metadata\n'
            "theorem bad : True := trivial\n",
        ),
        (
            "EtcPasswd",
            '#eval IO.FS.readFile "/private/etc/passwd"\ntheorem bad : True := trivial\n',
        ),
    )
    for name, code in cases:
        assert macos_checker.compile_and_check(
            _proof_req(name, code), budget=_budget()
        ) == Rejected("compile_failed"), name
    assert cf_file.read_text(encoding="utf-8") == "0:0"


@requires_macos_live
def test_macos_live_seatbelt_wx_dlopen_denied(tmp_path: Path) -> None:
    ro, rw, home, tmp = _make_mounts(tmp_path)
    so_src = next((Path(sys.base_prefix) / "lib").glob("python*/lib-dynload/math*.so"))
    so_dst = rw / so_src.name
    shutil.copyfile(so_src, so_dst)
    seatbelt = shutil.which("sandbox-exec")
    assert seatbelt is not None
    runner = _MacOSSeatbeltRunner(
        seatbelt_binary=str(Path(seatbelt).resolve()),
        probe_options=_ProbeOptions(5.0, tmp_path, SandboxConfig()),
    )
    py_exe = Path(sys.executable)
    spec = _ProcessSpec(
        args=(str(py_exe), "-c", f"import ctypes; ctypes.CDLL({str(so_dst)!r})"),
        cwd=rw,
        env=build_clean_env(lean_path="", home_dir=home, tmp_dir=tmp),
        limits=_ResourceLimits(timeout_seconds=5.0, max_output_bytes=4096),
        mounts=_SandboxMountSpec(
            py_exe,
            (ro, Path(sys.prefix).resolve(), Path(sys.base_prefix).resolve()),
            (rw,),
            (home, tmp),
        ),
    )
    out = runner.run(spec, budget=_budget())
    assert isinstance(out, _ProcessExited) and out.returncode != 0


@requires_macos_live
def test_macos_live_multifile_disk_quota_watchdog(macos_checker: LeanArtifactChecker) -> None:
    assert _LEAN_436_BIN is not None
    tc = macos_checker._toolchain.ensure(_budget())
    multi_fill = (
        "def multiFill : IO Unit := do\n"
        '  let d := (← IO.getEnv "TMPDIR").getD "/tmp"\n'
        "  let chunk := ByteArray.mk (Array.replicate 204800 65)\n"
        "  for i in [0:40] do\n"
        '    IO.FS.writeBinFile (d ++ s!"/f{i}.bin") chunk\n'
        "  IO.sleep 200\n"
        "#eval multiFill\n"
        "theorem bad : True := trivial\n"
    )
    with LeanArtifactChecker(
        LeanCheckerConfig(
            lean_binary=_LEAN_436_BIN,
            timeout_seconds=15.0,
            sandbox=SandboxConfig(
                max_tmpfs_bytes=2 * 1024 * 1024, max_file_size_bytes=64 * 1024 * 1024
            ),
        ),
        _toolchain_info=tc,
    ) as chk:
        res = chk.compile_and_check(_proof_req("MultiFill", multi_fill), budget=_budget())
    assert res == Incomplete("file_size_limit")


@requires_macos_live
def test_macos_live_network_egress_denied(tmp_path: Path) -> None:
    ro, rw, home, tmp = _make_mounts(tmp_path)
    py_exe = Path(sys.executable)
    seatbelt = shutil.which("sandbox-exec")
    assert seatbelt is not None
    runner = _MacOSSeatbeltRunner(
        seatbelt_binary=str(Path(seatbelt).resolve()),
        probe_options=_ProbeOptions(5.0, tmp_path, SandboxConfig()),
    )
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]
        spec = _ProcessSpec(
            args=(
                str(py_exe),
                "-c",
                f"import socket; socket.create_connection(('127.0.0.1', {port}), 1.0)",
            ),
            cwd=rw,
            env=build_clean_env(lean_path="", home_dir=home, tmp_dir=tmp),
            limits=_ResourceLimits(timeout_seconds=5.0, max_output_bytes=4096),
            mounts=_SandboxMountSpec(
                py_exe,
                (ro, Path(sys.prefix).resolve(), Path(sys.base_prefix).resolve()),
                (rw,),
                (home, tmp),
            ),
        )
        out = runner.run(spec, budget=_budget())
    assert isinstance(out, _ProcessExited) and out.returncode != 0


@requires_macos_live
def test_macos_live_output_timeout_and_disk_fill(macos_checker: LeanArtifactChecker) -> None:
    assert _LEAN_436_BIN is not None
    tc = macos_checker._toolchain.ensure(_budget())
    with LeanArtifactChecker(
        LeanCheckerConfig(lean_binary=_LEAN_436_BIN, max_output_bytes=2048, timeout_seconds=15.0),
        _toolchain_info=tc,
    ) as out_chk:
        flood = "#eval IO.println (String.ofList (List.replicate 50000 'A'))\n"
        assert out_chk.compile_and_check(
            _proof_req("Flood", flood + "theorem bad : True := trivial\n"), budget=_budget()
        ) == Incomplete("output_limit")
    with LeanArtifactChecker(
        LeanCheckerConfig(lean_binary=_LEAN_436_BIN, timeout_seconds=1.2), _toolchain_info=tc
    ) as to_chk:
        assert to_chk.compile_and_check(
            _proof_req("Sleep", "#eval IO.sleep 10000\ntheorem bad : True := trivial\n"),
            budget=_budget(),
        ) == Incomplete("timeout")
    fill_code = (
        "def fill : IO Unit := do\n"
        '  let d := (← IO.getEnv "TMPDIR").getD "/tmp"\n'
        '  let h ← IO.FS.Handle.mk (d ++ "/junk.bin") .write\n'
        "  let chunk := ByteArray.mk (Array.replicate 65536 65)\n"
        "  for _ in [0:32] do h.write chunk; h.flush\n"
        "#eval fill\ntheorem bad : True := trivial\n"
    )
    with LeanArtifactChecker(
        LeanCheckerConfig(
            lean_binary=_LEAN_436_BIN,
            timeout_seconds=15.0,
            sandbox=SandboxConfig(max_file_size_bytes=512 * 1024),
        ),
        _toolchain_info=tc,
    ) as fsize_chk:
        fill_res = fsize_chk.compile_and_check(_proof_req("Fill", fill_code), budget=_budget())
        assert fill_res in {Rejected("compile_failed"), Incomplete("file_size_limit")}


@requires_macos_live
def test_macos_live_ulimit_hard_ceilings_and_signals(tmp_path: Path) -> None:
    target = tmp_path / "big.bin"
    write_script = (
        "import signal; signal.signal(signal.SIGXFSZ, signal.SIG_DFL); "
        f"open({str(target)!r}, 'wb').write(b'x' * 65536)"
    )
    fsize_args = wrap_with_macos_ulimit(
        (sys.executable, "-c", write_script), bounds=_RlimitBounds(10, 4096)
    )
    fsize_out = execute_bounded_process(
        _HostCommandSpec(fsize_args, tmp_path, {}, 5.0, 4096),
        budget=_budget(),
        hooks=_ExecutionHooks(fsize_limit_bytes=4096),
    )
    assert isinstance(fsize_out, _ProcessFileSizeExceeded)
    cpu_args = wrap_with_macos_ulimit(
        (sys.executable, "-c", "while True: pass"), bounds=_RlimitBounds(1, 1024 * 1024)
    )
    assert isinstance(
        execute_bounded_process(
            _HostCommandSpec(cpu_args, tmp_path, {}, 10.0, 4096), budget=_budget()
        ),
        _ProcessTimedOut,
    )
    raise_args = wrap_with_macos_ulimit(
        (
            sys.executable,
            "-c",
            "import resource; print(resource.getrlimit(resource.RLIMIT_FSIZE)); "
            "resource.setrlimit(resource.RLIMIT_FSIZE, (1048576, 1048576))",
        ),
        bounds=_RlimitBounds(10, 4096),
    )
    raised = execute_bounded_process(
        _HostCommandSpec(raise_args, tmp_path, {}, 5.0, 4096), budget=_budget()
    )
    assert isinstance(raised, _ProcessExited) and raised.returncode != 0
    assert b"(4096, 4096)" in raised.stdout


@requires_macos_live
def test_macos_live_ulimit_enforces_hard_nofile(tmp_path: Path) -> None:
    nofile_args = wrap_with_macos_ulimit(
        (
            sys.executable,
            "-c",
            "import resource; print(resource.getrlimit(resource.RLIMIT_NOFILE)); "
            "resource.setrlimit(resource.RLIMIT_NOFILE, (512, 512))",
        ),
        bounds=_RlimitBounds(10, 1024 * 1024, nofile=128),
    )
    nofile_out = execute_bounded_process(
        _HostCommandSpec(nofile_args, tmp_path, {}, 5.0, 4096), budget=_budget()
    )
    assert isinstance(nofile_out, _ProcessExited) and nofile_out.returncode != 0
    assert b"(128, 128)" in nofile_out.stdout


@requires_macos_live
def test_macos_live_memory_limit_via_rss_poll() -> None:
    assert _LEAN_436_BIN is not None
    cfg = LeanCheckerConfig(
        lean_binary=_LEAN_436_BIN,
        timeout_seconds=15.0,
        sandbox=SandboxConfig(memory_max_bytes=160 * 1024 * 1024),
    )
    with LeanArtifactChecker(cfg) as checker:
        mem_res = checker.compile_and_check(
            _proof_req(
                "MemBomb",
                "def alloc : IO Nat := do\n"
                "  let mut xs : Array ByteArray := #[]\n"
                "  for _ in [0:40] do\n"
                "    xs := xs.push (ByteArray.mk (Array.replicate 8388608 7))\n"
                "  IO.sleep 1000\n"
                "  pure xs.size\n"
                "#eval alloc\n"
                "theorem bad : True := trivial\n",
            ),
            budget=_budget(),
        )
    assert mem_res == Incomplete("memory_limit")


# ---------------------------------------------------------------------------
# Live Linux bwrap + cgroup v2 + prlimit + Lean 4.36.0 adversarial tests
# ---------------------------------------------------------------------------


def test_linux_ci_must_have_bwrap_and_cgroup() -> None:
    if os.environ.get("DISCOVERY_NET_CI_LEAN_JOB") != "1" or not sys.platform.startswith("linux"):
        return
    assert _LEAN_436_BIN is not None, "CI Linux lean job must provide Lean 4.36.0"
    assert shutil.which("bwrap") is not None, "CI Linux lean job must provide bwrap"
    assert shutil.which("prlimit") is not None, "CI Linux lean job must provide prlimit"
    assert _has_active_cgroup_root(), "CI Linux lean job must provide DISCOVERY_NET_CGROUP_ROOT"


@pytest.fixture(scope="module")
def linux_checker() -> Iterator[LeanArtifactChecker]:
    if not _HAS_LINUX_LIVE:
        pytest.skip("Linux bwrap + cgroup v2 + pinned Lean 4.36.0 not available")
    assert _LEAN_436_BIN is not None
    cfg = LeanCheckerConfig(lean_binary=_LEAN_436_BIN, timeout_seconds=25.0)
    with LeanArtifactChecker(cfg) as checker:
        assert checker._runner.policy_tag == b"linux-bwrap-v1"
        assert checker.warm_up(budget=_budget()) is None
        yield checker


def _leaked_cgroups() -> list[Path]:
    cg_root = resolve_cgroup_root(None)
    return list(cg_root.glob(f"dn_v2_{os.getpid()}_*")) if cg_root is not None else []


def _python_extra_ro_mounts() -> tuple[Path, ...]:
    extras: list[Path] = []
    for raw in (sys.prefix, sys.base_prefix):
        resolved = Path(raw).resolve()
        if resolved == Path("/") or any(
            resolved == p or resolved.is_relative_to(p) for p in _LINUX_SYS_PREFIXES
        ):
            continue
        extras.append(resolved)
    return tuple(dict.fromkeys(extras))


def _run_linux_py(
    tmp_path: Path, code: str, limits: _ResourceLimits, budget: Budget
) -> _ProcessOutcome:
    cg_root = resolve_cgroup_root(None)
    bwrap_bin = shutil.which("bwrap")
    prlimit_bin = shutil.which("prlimit")
    assert cg_root is not None and bwrap_bin is not None
    ro, rw, home, tmp = _make_mounts(tmp_path)
    py_exe = Path(sys.executable)
    runner = _LinuxBwrapRunner(
        bwrap_binary=str(Path(bwrap_bin).resolve()),
        prlimit_binary=str(Path(prlimit_bin).resolve()) if prlimit_bin else None,
        probe_options=_ProbeOptions(
            limits.timeout_seconds, tmp_path, SandboxConfig(cgroup_root=cg_root)
        ),
    )
    spec = _ProcessSpec(
        args=(str(py_exe), "-c", code),
        cwd=rw,
        env=build_clean_env(lean_path="", home_dir=home, tmp_dir=tmp),
        limits=limits,
        mounts=_SandboxMountSpec(py_exe, (ro, *_python_extra_ro_mounts()), (rw,), (home, tmp)),
    )
    return runner.run(spec, budget=budget)


@requires_linux_live
def test_linux_live_end_to_end_and_isolation(
    linux_checker: LeanArtifactChecker, tmp_path: Path
) -> None:
    src = Source("Goal.lean", b"theorem g : 2 + 2 = 4 := by sorry\n")
    req = CheckRequest(
        Claim(
            ref=Ref("g"),
            toolchain=_TOOLCHAIN,
            entrypoint="Goal.lean",
            sources=(src,),
            declaration="g",
        ),
        (src,),
        (),
    )
    res = linux_checker.compile_and_check(req, budget=_budget())
    assert isinstance(res, CheckedBundle)
    assert linux_checker.replay(req, res.bundle, budget=_budget()) == res.checked
    secret = tmp_path / "secret.txt"
    secret.write_text("top-secret", encoding="utf-8")
    escape_out = tmp_path / "escaped.txt"
    for name, code in (
        ("ReadSecret", f'#eval IO.FS.readFile "{secret}"\ntheorem bad : True := trivial\n'),
        (
            "WriteEscape",
            f'#eval IO.FS.writeFile "{escape_out}" "pwn"\ntheorem bad : True := trivial\n',
        ),
        (
            "MutateSrc",
            '#eval IO.FS.writeFile "Sb/MutateSrc.lean" "x"\ntheorem bad : True := trivial\n',
        ),
    ):
        assert linux_checker.compile_and_check(
            _proof_req(name, code), budget=_budget()
        ) == Rejected("compile_failed"), name
    assert not escape_out.exists() and _leaked_cgroups() == []


@requires_linux_live
def test_linux_live_network_oom_and_pids(tmp_path: Path) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]
        net_out = _run_linux_py(
            tmp_path,
            f"import socket; socket.create_connection(('127.0.0.1', {port}), 1.0)",
            _ResourceLimits(timeout_seconds=5.0, max_output_bytes=4096),
            _budget(),
        )
        assert isinstance(net_out, _ProcessExited) and net_out.returncode != 0
    oom_out = _run_linux_py(
        tmp_path,
        "x = bytearray(128 * 1024 * 1024); x[0] = 1",
        _ResourceLimits(
            timeout_seconds=10.0, max_output_bytes=4096, memory_max_bytes=32 * 1024 * 1024
        ),
        _budget(),
    )
    assert isinstance(oom_out, _ProcessMemoryExceeded)
    pid_out = _run_linux_py(
        tmp_path,
        "import os; ps = [os.fork() for _ in range(20)]",
        _ResourceLimits(timeout_seconds=10.0, max_output_bytes=4096, max_pids=6),
        _budget(),
    )
    assert not (isinstance(pid_out, _ProcessExited) and pid_out.returncode == 0)
    assert _leaked_cgroups() == []


@requires_linux_live
def test_linux_live_budget_cleanup_and_broken_bwrap(tmp_path: Path) -> None:
    cg_root = resolve_cgroup_root(None)
    assert cg_root is not None
    with pytest.raises(BudgetExceeded):
        _run_linux_py(
            tmp_path,
            "import time; time.sleep(10)",
            _ResourceLimits(timeout_seconds=10.0, max_output_bytes=4096),
            _budget(seconds=0.3),
        )
    broken = tmp_path / "broken_bwrap"
    broken.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
    broken.chmod(0o755)
    bad_runner = _LinuxBwrapRunner(
        bwrap_binary=str(broken),
        prlimit_binary=None,
        probe_options=_ProbeOptions(5.0, tmp_path, SandboxConfig(cgroup_root=cg_root)),
    )
    assert isinstance(bad_runner.probe(budget=_budget()), _ProcessSandboxUnavailable)
    assert _leaked_cgroups() == []


@requires_linux_live
def test_linux_live_prlimit_and_lean_dos(linux_checker: LeanArtifactChecker) -> None:
    assert _LEAN_436_BIN is not None
    tc = linux_checker._toolchain.ensure(_budget())
    with LeanArtifactChecker(
        LeanCheckerConfig(lean_binary=_LEAN_436_BIN, max_output_bytes=2048, timeout_seconds=15.0),
        _toolchain_info=tc,
    ) as out_chk:
        flood = "#eval IO.println (String.ofList (List.replicate 50000 'A'))\n"
        assert out_chk.compile_and_check(
            _proof_req("Flood", flood + "theorem bad : True := trivial\n"), budget=_budget()
        ) == Incomplete("output_limit")
    with LeanArtifactChecker(
        LeanCheckerConfig(lean_binary=_LEAN_436_BIN, timeout_seconds=1.2), _toolchain_info=tc
    ) as to_chk:
        assert to_chk.compile_and_check(
            _proof_req("Sleep", "#eval IO.sleep 10000\ntheorem bad : True := trivial\n"),
            budget=_budget(),
        ) == Incomplete("timeout")
    assert _leaked_cgroups() == []


@requires_linux_live
def test_linux_live_fsize_and_multifile_disk_fill(linux_checker: LeanArtifactChecker) -> None:
    assert _LEAN_436_BIN is not None
    tc = linux_checker._toolchain.ensure(_budget())
    single = (
        'def fill : IO Unit := do\n  let d := (← IO.getEnv "TMPDIR").getD "/tmp"\n'
        '  let h ← IO.FS.Handle.mk (d ++ "/junk.bin") .write\n'
        "  let chunk := ByteArray.mk (Array.replicate 65536 65)\n"
        "  for _ in [0:32] do h.write chunk; h.flush\n#eval fill\ntheorem bad : True := trivial\n"
    )
    cfg_fsize = LeanCheckerConfig(
        lean_binary=_LEAN_436_BIN,
        timeout_seconds=15.0,
        sandbox=SandboxConfig(max_file_size_bytes=512 * 1024),
    )
    with LeanArtifactChecker(cfg_fsize, _toolchain_info=tc) as fsize_chk:
        res1 = fsize_chk.compile_and_check(_proof_req("SingleFill", single), budget=_budget())
    assert res1 in {Rejected("compile_failed"), Incomplete("file_size_limit")}
    multi = (
        'def multiFill : IO Unit := do\n  let d := (← IO.getEnv "TMPDIR").getD "/tmp"\n'
        "  let chunk := ByteArray.mk (Array.replicate 204800 65)\n"
        '  for i in [0:40] do IO.FS.writeBinFile (d ++ s!"/f{i}.bin") chunk\n'
        "#eval multiFill\ntheorem bad : True := trivial\n"
    )
    cfg_tmpfs = LeanCheckerConfig(
        lean_binary=_LEAN_436_BIN,
        timeout_seconds=15.0,
        sandbox=SandboxConfig(
            max_tmpfs_bytes=3 * 1024 * 1024, max_file_size_bytes=64 * 1024 * 1024
        ),
    )
    with LeanArtifactChecker(cfg_tmpfs, _toolchain_info=tc) as tmpfs_chk:
        res2 = tmpfs_chk.compile_and_check(_proof_req("MultiFill", multi), budget=_budget())
    assert res2 in {Rejected("compile_failed"), Incomplete("file_size_limit")}
    assert _leaked_cgroups() == []
