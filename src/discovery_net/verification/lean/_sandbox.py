"""OS sandbox runners for Linux (``bwrap`` + cgroup v2 + ``prlimit``) and macOS Seatbelt.

Probes the active host sandbox once lazily under a ``Budget``, resolves mounts
once per run via ``_sandbox_policy``, and fails closed whenever required
confinement cannot be configured. In production Linux deployments, place
``workspace_base`` on a size-bounded host ``tmpfs`` in addition to the runtime
write-directory quota watchdog.
"""

import logging
import math
import os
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
    _RlimitBounds,
    resolve_cgroup_root,
    wrap_with_macos_ulimit,
    wrap_with_prlimit,
)
from ._paths import sanitize_log_detail
from ._runner import (
    _UNAVAILABLE_RUNNER,
    _HostCommandSpec,
    _ProbeFailure,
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
from ._sandbox_policy import (
    _build_bwrap_args_resolved,
    _build_seatbelt_profile_resolved,
    _resolve_mounts,
    _ResolvedMounts,
)
from ._sandbox_policy import build_bwrap_args as build_bwrap_args
from ._sandbox_policy import build_seatbelt_profile as build_seatbelt_profile
from ._sandbox_policy import validate_mounts as validate_mounts
from ._workspace import cleanup_owned_dir, make_private_tempdir

_LOGGER: Final[logging.Logger] = logging.getLogger(__name__)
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


@dataclass(frozen=True, slots=True)
class _PreparedRun:
    mounts: _ResolvedMounts
    effective_timeout: float
    bounds: _RlimitBounds


@dataclass(frozen=True, slots=True)
class _ProbeOptions:
    """Shared lazy probe and confinement settings for OS sandbox runners."""

    timeout_seconds: float
    workspace_base: Path | None
    sandbox: SandboxConfig


def _warn_sandbox_unavailable(
    err: _ProcessSandboxUnavailable, *, emit: bool = True
) -> _ProcessSandboxUnavailable:
    if emit:
        _LOGGER.warning("Lean OS sandbox unavailable: %s", sanitize_log_detail(err.detail))
    return err


def _prepare_sandbox_run(
    spec: _ProcessSpec, budget: Budget
) -> _PreparedRun | _ProcessSandboxUnavailable | _ProcessTimedOut:
    budget.check()
    resolved = _resolve_mounts(spec.mounts)
    if isinstance(resolved, str):
        return _ProcessSandboxUnavailable(resolved)
    effective_timeout = min(spec.limits.timeout_seconds, budget.seconds_remaining)
    if effective_timeout <= 0.0:
        budget.check()
        return _ProcessTimedOut(0.0)
    bounds = _RlimitBounds(
        cpu_seconds=max(1, math.ceil(effective_timeout)),
        fsize_bytes=spec.limits.max_file_size_bytes,
    )
    return _PreparedRun(resolved, effective_timeout, bounds)


def _find_true_binary() -> str | None:
    for candidate in _CANONICAL_TRUE_PATHS:
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return shutil.which("true")


def _build_probe_spec(true_bin: str, probe_root: Path, options: _ProbeOptions) -> _ProcessSpec:
    dirs = {name: probe_root / name for name in ("ro", "rw", "home", "tmp")}
    for path in dirs.values():
        path.mkdir(mode=0o700)
        os.chmod(path, 0o700)
    sb = options.sandbox
    limits = _ResourceLimits(
        timeout_seconds=min(options.timeout_seconds, _PROBE_MAX_TIMEOUT_SECONDS),
        max_output_bytes=_PROBE_MAX_OUTPUT_BYTES,
        memory_max_bytes=max(sb.memory_max_bytes, _PROBE_MIN_MEMORY_BYTES),
        max_tmpfs_bytes=max(sb.max_tmpfs_bytes, _PROBE_MIN_TMPFS_BYTES),
        max_pids=max(sb.max_pids, _PROBE_MIN_PIDS),
        max_file_size_bytes=max(sb.max_file_size_bytes, _PROBE_MIN_FILE_SIZE_BYTES),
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
    runner: _ProcessRunner, options: _ProbeOptions, budget: Budget
) -> _ProbeReady | _ProbeFailure:
    true_bin = _find_true_binary()
    if true_bin is None:
        return _ProcessSandboxUnavailable("cannot locate 'true' binary for sandbox probe")
    probe_root = make_private_tempdir("dn_v2_probe_", base_dir=options.workspace_base)
    try:
        outcome = runner.run(_build_probe_spec(true_bin, probe_root, options), budget=budget)
    finally:
        cleanup_owned_dir(probe_root)
    match outcome:
        case _ProcessExited(returncode=0):
            return _PROBE_READY
        case _ProcessTimedOut() | _ProcessSandboxUnavailable():
            return outcome
        case _:
            return _ProcessSandboxUnavailable(f"OS sandbox probe failed: {outcome}")


class _CachedProbeRunner:
    """Thread-safe lazy sandbox probe state shared by Linux and macOS runners."""

    __slots__ = ("_in_probe", "_lock", "_options", "_state")

    def __init__(self, options: _ProbeOptions) -> None:
        self._options = options
        self._lock = threading.Lock()
        self._state: _ProbeState = _PROBE_PENDING
        self._in_probe = False

    @property
    def in_probe(self) -> bool:
        return self._in_probe

    def probe(self, runner: _ProcessRunner, *, budget: Budget) -> _ProbeFailure | None:
        budget.check()
        with self._lock:
            if not isinstance(self._state, _ProbePending):
                return self._state if isinstance(self._state, _ProcessSandboxUnavailable) else None
            self._in_probe = True
            try:
                result = _run_probe_once(runner, self._options, budget)
            finally:
                self._in_probe = False
            if isinstance(result, _ProcessTimedOut):
                return result  # Do not negatively cache transient timeouts.
            self._state = result
            return result if isinstance(result, _ProcessSandboxUnavailable) else None


class _LinuxBwrapRunner:
    """Linux OS confinement runner using ``bwrap``, ``prlimit``, and cgroup v2."""

    __slots__ = ("_bwrap_binary", "_cgroup_root", "_prlimit_binary", "_probe")

    def __init__(
        self,
        *,
        bwrap_binary: str,
        prlimit_binary: str | None,
        probe_options: _ProbeOptions,
    ) -> None:
        self._bwrap_binary = bwrap_binary
        self._prlimit_binary = prlimit_binary
        self._cgroup_root = resolve_cgroup_root(probe_options.sandbox.cgroup_root)
        self._probe = _CachedProbeRunner(probe_options)

    @property
    def policy_tag(self) -> bytes:
        return b"linux-bwrap-v1"

    def _validate_cgroup_root(self) -> Path | _ProcessSandboxUnavailable:
        root = self._cgroup_root
        if root is None:
            return _ProcessSandboxUnavailable(
                "Linux sandbox requires a delegated cgroup v2 root "
                "(set SandboxConfig.cgroup_root or DISCOVERY_NET_CGROUP_ROOT)"
            )
        try:
            is_cgroupfs = (root / "cgroup.controllers").is_file()
        except (OSError, ValueError):
            is_cgroupfs = False
        if not is_cgroupfs:
            return _ProcessSandboxUnavailable(
                f"cgroup_root is not a mounted cgroup v2 directory: {root}"
            )
        return root

    def _open_cgroup(self, limits: _ResourceLimits) -> _CgroupV2Scope | _ProcessSandboxUnavailable:
        root = self._validate_cgroup_root()
        if isinstance(root, _ProcessSandboxUnavailable):
            return root
        scope = _CgroupV2Scope(
            cgroup_root=root,
            memory_max_bytes=limits.memory_max_bytes,
            pids_max=limits.max_pids,
        )
        if not scope.create():
            return _ProcessSandboxUnavailable("failed to configure cgroup v2 scope")
        return scope

    def probe(self, *, budget: Budget) -> _ProbeFailure | None:
        """Probes cgroup v2 delegation and ``bwrap`` once lazily under ``budget``."""
        root = self._validate_cgroup_root()
        if isinstance(root, _ProcessSandboxUnavailable):
            budget.check()
            return root
        return self._probe.probe(self, budget=budget)

    def run(self, spec: _ProcessSpec, *, budget: Budget) -> _ProcessOutcome:
        """Runs ``spec`` inside ``bwrap`` with hard rlimits and mandatory cgroup v2 limits."""
        emit = not self._probe.in_probe
        prepared = _prepare_sandbox_run(spec, budget)
        if isinstance(prepared, _ProcessSandboxUnavailable):
            return _warn_sandbox_unavailable(prepared, emit=emit)
        if not isinstance(prepared, _PreparedRun):
            return prepared
        args = _build_bwrap_args_resolved(spec, prepared.mounts, bwrap_binary=self._bwrap_binary)
        if self._prlimit_binary is not None:
            args = wrap_with_prlimit(
                args, prlimit_binary=self._prlimit_binary, bounds=prepared.bounds
            )
        scope = self._open_cgroup(spec.limits)
        if isinstance(scope, _ProcessSandboxUnavailable):
            return _warn_sandbox_unavailable(scope, emit=emit)
        try:
            hooks = _ExecutionHooks(
                cgroup_scope=scope,
                rlimit_bounds=None if self._prlimit_binary is not None else prepared.bounds,
                fsize_limit_bytes=prepared.bounds.fsize_bytes,
                monitored_write_dirs=prepared.mounts.rw_paths,
                max_write_bytes=spec.limits.max_tmpfs_bytes,
            )
            cmd = _HostCommandSpec(
                args, spec.cwd, {}, prepared.effective_timeout, spec.limits.max_output_bytes
            )
            outcome = execute_bounded_process(cmd, budget=budget, hooks=hooks)
            if isinstance(outcome, _ProcessSandboxUnavailable):
                return _warn_sandbox_unavailable(outcome, emit=emit)
            return outcome
        finally:
            scope.cleanup()


class _MacOSSeatbeltRunner:
    """macOS confinement runner using Seatbelt, hard ``ulimit`` caps, and PGID RSS polling."""

    __slots__ = ("_probe", "_seatbelt_binary")

    def __init__(self, *, seatbelt_binary: str, probe_options: _ProbeOptions) -> None:
        self._seatbelt_binary = seatbelt_binary
        self._probe = _CachedProbeRunner(probe_options)

    @property
    def policy_tag(self) -> bytes:
        return b"macos-seatbelt-v1"

    def probe(self, *, budget: Budget) -> _ProbeFailure | None:
        """Probes ``sandbox-exec`` once lazily under ``budget``."""
        return self._probe.probe(self, budget=budget)

    def run(self, spec: _ProcessSpec, *, budget: Budget) -> _ProcessOutcome:
        """Runs ``spec`` under a deny-default Seatbelt profile with hard ulimit and RSS caps."""
        emit = not self._probe.in_probe
        prepared = _prepare_sandbox_run(spec, budget)
        if isinstance(prepared, _ProcessSandboxUnavailable):
            return _warn_sandbox_unavailable(prepared, emit=emit)
        if not isinstance(prepared, _PreparedRun):
            return prepared
        profile = _build_seatbelt_profile_resolved(spec.mounts, prepared.mounts)
        wrapped = wrap_with_macos_ulimit(
            (self._seatbelt_binary, "-p", profile, *spec.args), bounds=prepared.bounds
        )
        hooks = _ExecutionHooks(
            macos_rss_limit_bytes=spec.limits.memory_max_bytes,
            fsize_limit_bytes=prepared.bounds.fsize_bytes,
            monitored_write_dirs=(*prepared.mounts.rw_paths, *prepared.mounts.tmpfs_paths),
            max_write_bytes=spec.limits.max_tmpfs_bytes,
        )
        cmd = _HostCommandSpec(
            wrapped, spec.cwd, spec.env, prepared.effective_timeout, spec.limits.max_output_bytes
        )
        outcome = execute_bounded_process(cmd, budget=budget, hooks=hooks)
        if isinstance(outcome, _ProcessSandboxUnavailable):
            return _warn_sandbox_unavailable(outcome, emit=emit)
        return outcome


def _resolve_optional_binary(name: str) -> str | None:
    found = shutil.which(name)
    return str(Path(found).resolve()) if found is not None else None


def select_default_runner(
    config: LeanCheckerConfig, *, workspace_base: Path | None = None
) -> _ProcessRunner:
    """Selects the host OS confinement runner without spawning subprocesses."""
    if config.allow_unsandboxed:
        return _BoundedSubprocessRunner()
    options = _ProbeOptions(config.timeout_seconds, workspace_base, config.sandbox)
    if sys.platform.startswith("linux"):
        bwrap_bin = _resolve_optional_binary("bwrap")
        if bwrap_bin is None:
            return _UNAVAILABLE_RUNNER
        return _LinuxBwrapRunner(
            bwrap_binary=bwrap_bin,
            prlimit_binary=_resolve_optional_binary("prlimit"),
            probe_options=options,
        )
    if sys.platform == "darwin":
        seatbelt_bin = _resolve_optional_binary("sandbox-exec")
        if seatbelt_bin is None:
            return _UNAVAILABLE_RUNNER
        return _MacOSSeatbeltRunner(seatbelt_binary=seatbelt_bin, probe_options=options)
    return _UNAVAILABLE_RUNNER
