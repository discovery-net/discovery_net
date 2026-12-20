"""OS sandbox runners for Linux (``bwrap`` + cgroup v2 + ``prlimit``) and macOS Seatbelt.

Constructs least-privilege filesystem and namespace isolation policies, probes
the active sandbox once lazily under a ``Budget``, and fails closed whenever
required confinement cannot be configured.
"""

import math
import os
import resource
import shutil
import sys
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from ..budget import Budget
from ._config import LeanCheckerConfig, SandboxConfig
from ._exec import _BoundedSubprocessRunner, _ExecutionHooks, execute_bounded_process
from ._os_limits import (
    _CgroupV2Scope,
    _clamp_rlimit_pair,
    _RlimitBounds,
    resolve_cgroup_root,
    wrap_with_macos_ulimit,
)
from ._paths import is_clean_text
from ._runner import (
    _UNAVAILABLE_RUNNER,
    _HostCommandSpec,
    _ProcessExited,
    _ProcessOutcome,
    _ProcessRunner,
    _ProcessSandboxUnavailable,
    _ProcessSpec,
    _ProcessTimedOut,
    _ResourceLimits,
    _SandboxMountSpec,
    build_clean_env,
)
from ._workspace import cleanup_owned_dir, make_private_tempdir

_BWRAP_BASE_FLAGS: Final[tuple[str, ...]] = (
    "--unshare-net",
    "--unshare-pid",
    "--unshare-ipc",
    "--unshare-uts",
    "--unshare-cgroup-try",
    "--new-session",
    "--cap-drop",
    "ALL",
    "--die-with-parent",
    "--dev",
    "/dev",
    "--proc",
    "/proc",
)
_LINUX_SYSTEM_RO_PATHS: Final[tuple[str, ...]] = (
    "/usr",
    "/lib",
    "/lib64",
    "/lib32",
    "/bin",
    "/sbin",
    "/etc/ld.so.cache",
    "/etc/ld.so.conf",
    "/etc/ld.so.conf.d",
    "/etc/alternatives",
)
_SYSTEM_RO_PREFIXES: Final[tuple[Path, ...]] = tuple(
    Path(p) for p in ("/usr", "/lib", "/lib64", "/lib32", "/bin", "/sbin", "/etc")
)
_CANONICAL_TRUE_PATHS: Final[tuple[str, ...]] = ("/usr/bin/true", "/bin/true")
_PROBE_MAX_TIMEOUT_SECONDS: Final[float] = 10.0
_PROBE_MAX_OUTPUT_BYTES: Final[int] = 64 * 1024
_PROBE_MIN_MEMORY_BYTES: Final[int] = 64 * 1024 * 1024
_PROBE_MIN_TMPFS_BYTES: Final[int] = 16 * 1024 * 1024
_PROBE_MIN_PIDS: Final[int] = 8
_PROBE_MIN_FILE_SIZE_BYTES: Final[int] = 1024 * 1024


@dataclass(frozen=True, slots=True)
class _ProbePending:
    """Sandbox self-probe has not yet completed."""


@dataclass(frozen=True, slots=True)
class _ProbeReady:
    """Sandbox self-probe succeeded."""


_PROBE_PENDING: Final[_ProbePending] = _ProbePending()
_PROBE_READY: Final[_ProbeReady] = _ProbeReady()
type _ProbeState = _ProbePending | _ProbeReady | _ProcessSandboxUnavailable


def _is_safe_mount_path(path: Path) -> bool:
    raw = str(path)
    return is_clean_text(raw) and "\n" not in raw and "\r" not in raw


def _seatbelt_quote(path: Path) -> str:
    escaped = str(path).replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _overlaps_readonly(writable: Path, ro_resolved: tuple[Path, ...]) -> Path | None:
    if writable == Path("/"):
        return Path("/")
    sys_hit = next((sp for sp in _SYSTEM_RO_PREFIXES if sp.is_relative_to(writable)), None)
    if sys_hit is not None:
        return sys_hit
    return next((ro for ro in ro_resolved if ro.is_relative_to(writable)), None)


def validate_mounts(mounts: _SandboxMountSpec) -> str | None:
    """Returns an error message if ``mounts`` has unsafe strings or overlapping RO/RW paths."""
    all_paths = (mounts.exec_path, *mounts.ro_paths, *mounts.rw_paths, *mounts.tmpfs_paths)
    for path in all_paths:
        if not _is_safe_mount_path(path) or not _is_safe_mount_path(path.resolve()):
            return f"unsafe sandbox mount path: {path!r}"
    ro_resolved = (mounts.exec_path.resolve(), *(path.resolve() for path in mounts.ro_paths))
    writable_resolved = (
        *(path.resolve() for path in mounts.rw_paths),
        *(path.resolve() for path in mounts.tmpfs_paths),
    )
    for writable in writable_resolved:
        overlap = _overlaps_readonly(writable, ro_resolved)
        if overlap is not None:
            return f"writable mount {writable} overlaps read-only path {overlap}"
    return None


def _unique_resolved(paths: tuple[Path, ...]) -> tuple[Path, ...]:
    return tuple(dict.fromkeys(path.resolve() for path in paths))


def _append_system_ro_mounts(args: list[str]) -> None:
    for sys_path in _LINUX_SYSTEM_RO_PATHS:
        if os.path.islink(sys_path):
            args.extend(("--symlink", os.readlink(sys_path), sys_path))
        elif os.path.exists(sys_path):
            args.extend(("--ro-bind", sys_path, sys_path))


def build_bwrap_args(spec: _ProcessSpec, *, bwrap_binary: str) -> tuple[str, ...]:
    """Builds the Linux ``bwrap`` invocation enforcing namespaces, caps, and tmpfs limits."""
    err = validate_mounts(spec.mounts)
    if err is not None:
        raise ValueError(err)
    per_mount = max(1, spec.limits.max_tmpfs_bytes // (1 + len(spec.mounts.tmpfs_paths)))
    args = [bwrap_binary, *_BWRAP_BASE_FLAGS, "--size", str(per_mount), "--tmpfs", "/tmp"]
    _append_system_ro_mounts(args)
    for ro_path in _unique_resolved(spec.mounts.ro_paths):
        ro_str = str(ro_path)
        args.extend(("--ro-bind", ro_str, ro_str))
    for rw_path in _unique_resolved(spec.mounts.rw_paths):
        rw_str = str(rw_path)
        args.extend(("--bind", rw_str, rw_str))
    for tmpfs_path in _unique_resolved(spec.mounts.tmpfs_paths):
        args.extend(("--size", str(per_mount), "--tmpfs", str(tmpfs_path)))
    args.append("--clearenv")
    for key, val in spec.env.items():
        args.extend(("--setenv", key, val))
    args.extend(("--chdir", str(spec.cwd.resolve()), "--", *spec.args))
    return tuple(args)


def wrap_with_prlimit(
    args: tuple[str, ...], *, prlimit_binary: str, bounds: _RlimitBounds
) -> tuple[str, ...]:
    """Prepends ``prlimit`` CPU, file-size, and core-dump ceilings clamped to host limits."""
    cpu_soft, cpu_hard = _clamp_rlimit_pair(
        *resource.getrlimit(resource.RLIMIT_CPU), bounds.cpu_seconds, bounds.cpu_seconds + 1
    )
    fsize_soft, fsize_hard = _clamp_rlimit_pair(
        *resource.getrlimit(resource.RLIMIT_FSIZE), bounds.fsize_bytes, bounds.fsize_bytes
    )
    fsize_arg = f"{fsize_soft}" if fsize_soft == fsize_hard else f"{fsize_soft}:{fsize_hard}"
    return (
        prlimit_binary,
        f"--cpu={cpu_soft}:{cpu_hard}",
        f"--fsize={fsize_arg}",
        "--core=0",
        "--",
        *args,
    )


def build_seatbelt_profile(mounts: _SandboxMountSpec) -> str:
    """Builds a deny-default macOS Seatbelt profile pinning ``exec_path`` and allowed paths."""
    err = validate_mounts(mounts)
    if err is not None:
        raise ValueError(err)
    exec_real = mounts.exec_path.resolve()
    writable = _unique_resolved((*mounts.rw_paths, *mounts.tmpfs_paths))
    readable = _unique_resolved((*mounts.ro_paths, *writable))
    read_rules = (
        " ".join(f"(subpath {_seatbelt_quote(path)})" for path in readable)
        if readable
        else '(literal "/dev/null")'
    )
    write_rules = " ".join(
        (*(f"(subpath {_seatbelt_quote(path)})" for path in writable), '(literal "/dev/null")')
    )
    return "\n".join(
        (
            "(version 1)",
            "(deny default)",
            '(import "bsd.sb")',
            "(deny network*)",
            "(deny process-fork)",
            f"(allow process-exec (literal {_seatbelt_quote(exec_real)}))",
            f"(allow file-read* {read_rules})",
            f"(allow file-write* {write_rules})",
        )
    )


def _find_true_binary() -> str | None:
    for candidate in _CANONICAL_TRUE_PATHS:
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return shutil.which("true")


def _build_probe_spec(
    true_bin: str, probe_root: Path, timeout_seconds: float, sandbox: SandboxConfig
) -> _ProcessSpec:
    dirs = {name: probe_root / name for name in ("ro", "rw", "home", "tmp")}
    for path in dirs.values():
        path.mkdir(mode=0o700)
        os.chmod(path, 0o700)
    limits = _ResourceLimits(
        timeout_seconds=min(timeout_seconds, _PROBE_MAX_TIMEOUT_SECONDS),
        max_output_bytes=_PROBE_MAX_OUTPUT_BYTES,
        memory_max_bytes=max(sandbox.memory_max_bytes, _PROBE_MIN_MEMORY_BYTES),
        max_tmpfs_bytes=max(sandbox.max_tmpfs_bytes, _PROBE_MIN_TMPFS_BYTES),
        max_pids=max(sandbox.max_pids, _PROBE_MIN_PIDS),
        max_file_size_bytes=max(sandbox.max_file_size_bytes, _PROBE_MIN_FILE_SIZE_BYTES),
    )
    return _ProcessSpec(
        args=(true_bin,),
        cwd=dirs["rw"],
        env=build_clean_env(lean_path="", home_dir=dirs["home"], tmp_dir=dirs["tmp"]),
        limits=limits,
        mounts=_SandboxMountSpec(
            exec_path=Path(true_bin),
            ro_paths=(dirs["ro"],),
            rw_paths=(dirs["rw"],),
            tmpfs_paths=(dirs["home"], dirs["tmp"]),
        ),
    )


def _run_probe_once(
    runner: _ProcessRunner,
    *,
    workspace_base: Path | None,
    timeout_seconds: float,
    sandbox: SandboxConfig,
    budget: Budget,
) -> _ProbeState:
    true_bin = _find_true_binary()
    if true_bin is None:
        return _ProcessSandboxUnavailable("cannot locate 'true' binary for sandbox probe")
    probe_root = make_private_tempdir("dn_v2_probe_", base_dir=workspace_base)
    try:
        spec = _build_probe_spec(true_bin, probe_root, timeout_seconds, sandbox)
        outcome = runner.run(spec, budget=budget)
    finally:
        cleanup_owned_dir(probe_root)
    if isinstance(outcome, _ProcessExited) and outcome.returncode == 0:
        return _PROBE_READY
    if isinstance(outcome, _ProcessSandboxUnavailable):
        return outcome
    return _ProcessSandboxUnavailable(f"OS sandbox probe failed: {outcome}")


class _CachedProbeRunner:
    """Thread-safe lazy sandbox probe state shared by Linux and macOS runners."""

    __slots__ = ("_lock", "_sandbox", "_state", "_timeout_seconds", "_workspace_base")

    def __init__(
        self, *, timeout_seconds: float, workspace_base: Path | None, sandbox: SandboxConfig
    ) -> None:
        self._timeout_seconds = timeout_seconds
        self._workspace_base = workspace_base
        self._sandbox = sandbox
        self._lock = threading.Lock()
        self._state: _ProbeState = _PROBE_PENDING

    def probe(self, runner: _ProcessRunner, *, budget: Budget) -> _ProcessSandboxUnavailable | None:
        budget.check()
        with self._lock:
            if isinstance(self._state, _ProbePending):
                self._state = _run_probe_once(
                    runner,
                    workspace_base=self._workspace_base,
                    timeout_seconds=self._timeout_seconds,
                    sandbox=self._sandbox,
                    budget=budget,
                )
            return self._state if isinstance(self._state, _ProcessSandboxUnavailable) else None


class _LinuxBwrapRunner:
    """Linux OS confinement runner using ``bwrap``, ``prlimit``, and cgroup v2."""

    __slots__ = ("_bwrap_binary", "_cgroup_root", "_prlimit_binary", "_probe")

    def __init__(
        self,
        *,
        bwrap_binary: str,
        prlimit_binary: str | None,
        config: LeanCheckerConfig,
        workspace_base: Path | None,
    ) -> None:
        self._bwrap_binary = bwrap_binary
        self._prlimit_binary = prlimit_binary
        self._cgroup_root = resolve_cgroup_root(config.sandbox.cgroup_root)
        self._probe = _CachedProbeRunner(
            timeout_seconds=config.timeout_seconds,
            workspace_base=workspace_base,
            sandbox=config.sandbox,
        )

    @property
    def policy_tag(self) -> bytes:
        return b"linux-bwrap-v1"

    def probe(self, *, budget: Budget) -> _ProcessSandboxUnavailable | None:
        """Probes ``bwrap`` (and cgroup v2 if configured) once lazily under ``budget``."""
        return self._probe.probe(self, budget=budget)

    def _open_cgroup(self, limits: _ResourceLimits) -> _CgroupV2Scope | None:
        if self._cgroup_root is None:
            return None
        scope = _CgroupV2Scope(
            cgroup_root=self._cgroup_root,
            memory_max_bytes=limits.memory_max_bytes,
            pids_max=limits.max_pids,
        )
        return scope if scope.create() else None

    def run(self, spec: _ProcessSpec, *, budget: Budget) -> _ProcessOutcome:
        """Runs ``spec`` inside ``bwrap`` with hard rlimits and optional cgroup v2 limits."""
        budget.check()
        mount_err = validate_mounts(spec.mounts)
        if mount_err is not None:
            return _ProcessSandboxUnavailable(mount_err)
        effective_timeout = min(spec.limits.timeout_seconds, budget.seconds_remaining)
        if effective_timeout <= 0.0:
            budget.check()
            return _ProcessTimedOut(0.0)
        bounds = _RlimitBounds(
            cpu_seconds=max(1, math.ceil(effective_timeout)),
            fsize_bytes=spec.limits.max_file_size_bytes,
        )
        args = build_bwrap_args(spec, bwrap_binary=self._bwrap_binary)
        if self._prlimit_binary is not None:
            args = wrap_with_prlimit(args, prlimit_binary=self._prlimit_binary, bounds=bounds)
        cmd = _HostCommandSpec(
            args=args,
            cwd=spec.cwd,
            env={},
            timeout_seconds=effective_timeout,
            max_output_bytes=spec.limits.max_output_bytes,
        )
        scope = self._open_cgroup(spec.limits)
        if self._cgroup_root is not None and scope is None:
            return _ProcessSandboxUnavailable("failed to configure cgroup v2 scope")
        try:
            hooks = _ExecutionHooks(
                cgroup_scope=scope,
                rlimit_bounds=None if self._prlimit_binary is not None else bounds,
                fsize_limit_bytes=bounds.fsize_bytes,
            )
            return execute_bounded_process(cmd, budget=budget, hooks=hooks)
        finally:
            if scope is not None:
                scope.cleanup()


class _MacOSSeatbeltRunner:
    """macOS confinement runner using Seatbelt, hard ``ulimit`` caps, and PGID RSS polling."""

    __slots__ = ("_probe", "_seatbelt_binary")

    def __init__(
        self,
        *,
        seatbelt_binary: str,
        timeout_seconds: float,
        workspace_base: Path | None,
        sandbox: SandboxConfig,
    ) -> None:
        self._seatbelt_binary = seatbelt_binary
        self._probe = _CachedProbeRunner(
            timeout_seconds=timeout_seconds, workspace_base=workspace_base, sandbox=sandbox
        )

    @property
    def policy_tag(self) -> bytes:
        return b"macos-seatbelt-v1"

    def probe(self, *, budget: Budget) -> _ProcessSandboxUnavailable | None:
        """Probes ``sandbox-exec`` once lazily under ``budget``."""
        return self._probe.probe(self, budget=budget)

    def run(self, spec: _ProcessSpec, *, budget: Budget) -> _ProcessOutcome:
        """Runs ``spec`` under a deny-default Seatbelt profile with hard ulimit and RSS caps."""
        budget.check()
        mount_err = validate_mounts(spec.mounts)
        if mount_err is not None:
            return _ProcessSandboxUnavailable(mount_err)
        effective_timeout = min(spec.limits.timeout_seconds, budget.seconds_remaining)
        if effective_timeout <= 0.0:
            budget.check()
            return _ProcessTimedOut(0.0)
        bounds = _RlimitBounds(
            cpu_seconds=max(1, math.ceil(effective_timeout)),
            fsize_bytes=spec.limits.max_file_size_bytes,
        )
        profile = build_seatbelt_profile(spec.mounts)
        wrapped = wrap_with_macos_ulimit(
            (self._seatbelt_binary, "-p", profile, *spec.args), bounds=bounds
        )
        cmd = _HostCommandSpec(
            args=wrapped,
            cwd=spec.cwd,
            env=spec.env,
            timeout_seconds=effective_timeout,
            max_output_bytes=spec.limits.max_output_bytes,
        )
        hooks = _ExecutionHooks(
            macos_rss_limit_bytes=spec.limits.memory_max_bytes,
            fsize_limit_bytes=bounds.fsize_bytes,
        )
        return execute_bounded_process(cmd, budget=budget, hooks=hooks)


def _resolve_optional_binary(name: str) -> str | None:
    found = shutil.which(name)
    return str(Path(found).resolve()) if found is not None else None


def select_default_runner(
    config: LeanCheckerConfig, *, workspace_base: Path | None = None
) -> _ProcessRunner:
    """Selects the host OS confinement runner without spawning subprocesses."""
    if config.allow_unsandboxed:
        return _BoundedSubprocessRunner()
    if sys.platform.startswith("linux"):
        bwrap_bin = _resolve_optional_binary("bwrap")
        if bwrap_bin is None:
            return _UNAVAILABLE_RUNNER
        return _LinuxBwrapRunner(
            bwrap_binary=bwrap_bin,
            prlimit_binary=_resolve_optional_binary("prlimit"),
            config=config,
            workspace_base=workspace_base,
        )
    if sys.platform == "darwin":
        seatbelt_bin = _resolve_optional_binary("sandbox-exec")
        if seatbelt_bin is None:
            return _UNAVAILABLE_RUNNER
        return _MacOSSeatbeltRunner(
            seatbelt_binary=seatbelt_bin,
            timeout_seconds=config.timeout_seconds,
            workspace_base=workspace_base,
            sandbox=config.sandbox,
        )
    return _UNAVAILABLE_RUNNER
