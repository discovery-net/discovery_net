"""Bounded POSIX subprocess execution engine and unsandboxed local runner.

Implements streaming stdout+stderr byte caps, wall-clock and ``Budget``
deadline enforcement, pipe-barrier Linux cgroup v2 and ``prlimit`` attachment
without ``preexec_fn``, macOS process-group RSS polling (before and after EOF),
host-directory disk quota polling, signal-only exit classification, and safe
descendant reaping.
"""

import contextlib
import logging
import os
import selectors
import signal
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from ..budget import Budget
from ._diagnostics import sanitize_log_detail
from ._os_limits import (
    _CgroupV2Scope,
    _RlimitBounds,
    _RssProbeError,
    apply_linux_prlimits,
    disk_quota_exceeded,
    macos_pgid_rss_bytes,
)
from ._runner import (
    _HostCommandSpec,
    _ProbeFailure,
    _ProcessExited,
    _ProcessFileSizeExceeded,
    _ProcessMemoryExceeded,
    _ProcessOutcome,
    _ProcessOutputExceeded,
    _ProcessSandboxUnavailable,
    _ProcessSignaled,
    _ProcessSpawnError,
    _ProcessSpec,
    _ProcessTimedOut,
)

_LOGGER: Final[logging.Logger] = logging.getLogger(__name__)
_MAX_RETAINED_STREAM_BYTES: Final[int] = 64 * 1024
_READ_CHUNK_BYTES: Final[int] = 64 * 1024
_POLL_SLICE_SECONDS: Final[float] = 0.05
_REAP_WAIT_SECONDS: Final[float] = 5.0
_MAX_PS_CONSECUTIVE_ERRORS: Final[int] = 3
_BARRIER_SCRIPT: Final[str] = (
    "import os, sys\n"
    "fd = int(sys.argv[1])\n"
    "data = os.read(fd, 1)\n"
    "os.close(fd)\n"
    "if data != b'1':\n"
    "    sys.exit(111)\n"
    "os.execv(sys.argv[2], sys.argv[2:])\n"
)
_FATAL_SIGNAL_NAMES: Final[tuple[str, ...]] = (
    "SIGKILL",
    "SIGTERM",
    "SIGABRT",
    "SIGSEGV",
    "SIGBUS",
    "SIGFPE",
    "SIGILL",
    "SIGSYS",
    "SIGHUP",
    "SIGPIPE",
)


def _signal_num(name: str) -> int | None:
    sig = getattr(signal, name, None)
    return sig if isinstance(sig, int) else None


_SIGXFSZ: Final[int | None] = _signal_num("SIGXFSZ")
_SIGXCPU: Final[int | None] = _signal_num("SIGXCPU")
_FATAL_SIGNAL_CODES: Final[dict[int, int]] = {
    128 + sig: sig for name in _FATAL_SIGNAL_NAMES if (sig := _signal_num(name)) is not None
}


@dataclass(frozen=True, slots=True)
class _ExecutionHooks:
    """Optional OS confinement hooks applied by ``execute_bounded_process``."""

    cgroup_scope: _CgroupV2Scope | None = None
    rlimit_bounds: _RlimitBounds | None = None
    macos_rss_limit_bytes: int | None = None
    fsize_limit_bytes: int | None = None
    monitored_write_dirs: tuple[Path, ...] = ()
    max_write_bytes: int | None = None


_NO_HOOKS: Final[_ExecutionHooks] = _ExecutionHooks()


@dataclass(slots=True)
class _DrainState:
    stdout_buf: bytearray
    stderr_buf: bytearray
    max_output_bytes: int
    total_bytes: int = 0
    output_exceeded: bool = False
    timed_out: bool = False
    memory_exceeded: bool = False
    disk_exceeded: bool = False
    last_rss_check: float = 0.0
    last_disk_check: float = 0.0
    ps_error_count: int = 0


@dataclass(frozen=True, slots=True)
class _RunContext:
    proc: subprocess.Popen[bytes]
    state: _DrainState
    started: float
    deadline: float
    budget: Budget
    hooks: _ExecutionHooks


def _kill_process_group(proc: subprocess.Popen[bytes]) -> None:
    if proc.returncode is not None:
        return
    if os.name == "posix":
        with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
            os.killpg(proc.pid, signal.SIGKILL)
    else:
        with contextlib.suppress(OSError):
            proc.kill()
    with contextlib.suppress(subprocess.TimeoutExpired, OSError):
        proc.wait(timeout=_REAP_WAIT_SECONDS)


def _terminate_all(proc: subprocess.Popen[bytes], hooks: _ExecutionHooks) -> None:
    if hooks.cgroup_scope is not None:
        hooks.cgroup_scope.kill_all()
    _kill_process_group(proc)


def _close_pipes(proc: subprocess.Popen[bytes]) -> None:
    for stream in (proc.stdout, proc.stderr):
        if stream is None:
            continue
        with contextlib.suppress(OSError):
            stream.close()


def _matches_signal(returncode: int, sig: int | None) -> bool:
    return sig is not None and returncode in {-sig, 128 + sig}


def _classify_exit(
    returncode: int,
    state: _DrainState,
    started: float,
    budget: Budget,
    hooks: _ExecutionHooks,
) -> _ProcessOutcome:
    budget.check()
    if hooks.cgroup_scope is not None and hooks.cgroup_scope.oom_killed():
        return _ProcessMemoryExceeded("cgroup v2 memory.max exceeded")
    if (
        hooks.monitored_write_dirs
        and hooks.max_write_bytes is not None
        and disk_quota_exceeded(hooks.monitored_write_dirs, max_bytes=hooks.max_write_bytes)
    ):
        return _ProcessFileSizeExceeded(hooks.max_write_bytes)
    if hooks.fsize_limit_bytes is not None and _matches_signal(returncode, _SIGXFSZ):
        return _ProcessFileSizeExceeded(hooks.fsize_limit_bytes)
    if _matches_signal(returncode, _SIGXCPU):
        return _ProcessTimedOut(max(0.0, time.monotonic() - started))
    if returncode < 0:
        return _ProcessSignaled(-returncode)
    fatal = _FATAL_SIGNAL_CODES.get(returncode)
    if fatal is not None:
        return _ProcessSignaled(fatal)
    return _ProcessExited(
        returncode=returncode,
        stdout=bytes(state.stdout_buf),
        stderr=bytes(state.stderr_buf),
        total_output_bytes=state.total_bytes,
    )


def _consume_ready_fd(
    selector: selectors.BaseSelector, key: selectors.SelectorKey, state: _DrainState
) -> None:
    if state.output_exceeded:
        return
    fd = int(key.fd)
    try:
        chunk = os.read(fd, _READ_CHUNK_BYTES)
    except BlockingIOError:
        return
    except OSError:
        selector.unregister(fd)
        return
    if not chunk:
        selector.unregister(fd)
        return
    state.total_bytes += len(chunk)
    target = state.stdout_buf if key.data == "stdout" else state.stderr_buf
    keep = _MAX_RETAINED_STREAM_BYTES - len(target)
    if keep > 0:
        target.extend(chunk[:keep])
    if state.total_bytes > state.max_output_bytes:
        state.output_exceeded = True


def _check_macos_rss(ctx: _RunContext) -> bool:
    limit = ctx.hooks.macos_rss_limit_bytes
    if limit is None:
        return False
    now = time.monotonic()
    if (now - ctx.state.last_rss_check) < _POLL_SLICE_SECONDS:
        return False
    ctx.state.last_rss_check = now
    rss = macos_pgid_rss_bytes(ctx.proc.pid)
    match rss:
        case _RssProbeError(detail=detail):
            _LOGGER.warning(
                "macOS RSS probe error for pgid %d: %s",
                ctx.proc.pid,
                sanitize_log_detail(detail),
            )
            ctx.state.ps_error_count += 1
            if ctx.state.ps_error_count >= _MAX_PS_CONSECUTIVE_ERRORS:
                _LOGGER.warning(
                    "macOS RSS probe failed %d consecutive times for pgid %d; failing closed",
                    ctx.state.ps_error_count,
                    ctx.proc.pid,
                )
                return True
            return False
        case int():
            ctx.state.ps_error_count = 0
            return rss > limit


def _check_disk_quota(ctx: _RunContext) -> bool:
    limit = ctx.hooks.max_write_bytes
    if not ctx.hooks.monitored_write_dirs or limit is None:
        return False
    now = time.monotonic()
    if (now - ctx.state.last_disk_check) < _POLL_SLICE_SECONDS:
        return False
    ctx.state.last_disk_check = now
    return disk_quota_exceeded(ctx.hooks.monitored_write_dirs, max_bytes=limit)


def _check_runtime_limits(ctx: _RunContext) -> bool:
    if _check_macos_rss(ctx):
        ctx.state.memory_exceeded = True
        return True
    if _check_disk_quota(ctx):
        ctx.state.disk_exceeded = True
        return True
    return False


def _limit_outcome(ctx: _RunContext) -> _ProcessOutcome | None:
    if ctx.state.output_exceeded:
        _terminate_all(ctx.proc, ctx.hooks)
        ctx.budget.check()
        return _ProcessOutputExceeded(ctx.state.max_output_bytes, ctx.state.total_bytes)
    if ctx.state.memory_exceeded:
        _terminate_all(ctx.proc, ctx.hooks)
        ctx.budget.check()
        return _ProcessMemoryExceeded(f"macOS RSS exceeded {ctx.hooks.macos_rss_limit_bytes} bytes")
    if ctx.state.disk_exceeded and ctx.hooks.max_write_bytes is not None:
        _terminate_all(ctx.proc, ctx.hooks)
        ctx.budget.check()
        return _ProcessFileSizeExceeded(ctx.hooks.max_write_bytes)
    if ctx.state.timed_out:
        _terminate_all(ctx.proc, ctx.hooks)
        ctx.budget.check()
        return _ProcessTimedOut(max(0.0, time.monotonic() - ctx.started))
    return None


def _drain_pipes(selector: selectors.BaseSelector, ctx: _RunContext) -> None:
    while selector.get_map() and not ctx.state.output_exceeded:
        remaining = min(ctx.deadline - time.monotonic(), ctx.budget.seconds_remaining)
        if remaining <= 0.0:
            ctx.state.timed_out = True
            return
        if _check_runtime_limits(ctx):
            return
        for key, _mask in selector.select(timeout=min(remaining, _POLL_SLICE_SECONDS)):
            _consume_ready_fd(selector, key, ctx.state)


def _wait_after_eof(ctx: _RunContext) -> _ProcessOutcome:
    while True:
        if _check_runtime_limits(ctx):
            outcome = _limit_outcome(ctx)
            assert outcome is not None
            return outcome
        remaining = min(ctx.deadline - time.monotonic(), ctx.budget.seconds_remaining)
        if remaining <= 0.0:
            ctx.state.timed_out = True
            outcome = _limit_outcome(ctx)
            assert outcome is not None
            return outcome
        try:
            returncode = ctx.proc.wait(timeout=min(remaining, _POLL_SLICE_SECONDS))
        except subprocess.TimeoutExpired:
            continue
        return _classify_exit(returncode, ctx.state, ctx.started, ctx.budget, ctx.hooks)


def _run_and_drain(
    proc: subprocess.Popen[bytes],
    max_output_bytes: int,
    effective_timeout: float,
    budget: Budget,
    hooks: _ExecutionHooks,
) -> _ProcessOutcome:
    assert proc.stdout is not None and proc.stderr is not None
    stdout_fd, stderr_fd = proc.stdout.fileno(), proc.stderr.fileno()
    os.set_blocking(stdout_fd, False)
    os.set_blocking(stderr_fd, False)
    started = time.monotonic()
    ctx = _RunContext(
        proc=proc,
        state=_DrainState(bytearray(), bytearray(), max_output_bytes),
        started=started,
        deadline=started + effective_timeout,
        budget=budget,
        hooks=hooks,
    )
    with selectors.DefaultSelector() as selector:
        selector.register(stdout_fd, selectors.EVENT_READ, data="stdout")
        selector.register(stderr_fd, selectors.EVENT_READ, data="stderr")
        _drain_pipes(selector, ctx)
    stopped = _limit_outcome(ctx)
    return stopped if stopped is not None else _wait_after_eof(ctx)


def _safe_close_fd(fd: int) -> None:
    if fd >= 0:
        with contextlib.suppress(OSError):
            os.close(fd)


def _release_barrier(w_fd: int) -> None:
    if w_fd >= 0:
        with contextlib.suppress(OSError):
            os.write(w_fd, b"1")
        _safe_close_fd(w_fd)


def _apply_parent_hooks(pid: int, hooks: _ExecutionHooks) -> _ProcessSandboxUnavailable | None:
    if hooks.cgroup_scope is not None and not hooks.cgroup_scope.attach(pid):
        return _ProcessSandboxUnavailable("failed to attach process to cgroup v2")
    if hooks.rlimit_bounds is not None and not apply_linux_prlimits(pid, hooks.rlimit_bounds):
        return _ProcessSandboxUnavailable("failed to apply process resource limits")
    return None


def _try_spawn(cmd: _HostCommandSpec, r_fd: int) -> subprocess.Popen[bytes] | _ProcessSpawnError:
    use_barrier = r_fd >= 0
    spawn_args = (
        (sys.executable, "-I", "-S", "-c", _BARRIER_SCRIPT, str(r_fd), *cmd.args)
        if use_barrier
        else cmd.args
    )
    try:
        return subprocess.Popen(
            spawn_args,
            cwd=cmd.cwd,
            env=dict(cmd.env),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=(os.name == "posix"),
            pass_fds=(r_fd,) if use_barrier else (),
        )
    except OSError as err:
        return _ProcessSpawnError(str(err))


def execute_bounded_process(
    cmd: _HostCommandSpec,
    *,
    budget: Budget,
    hooks: _ExecutionHooks = _NO_HOOKS,
) -> _ProcessOutcome:
    """Executes ``cmd`` with streaming caps, deadline checks, and safe cleanup."""
    budget.check()
    budget.charge(1)
    effective_timeout = min(cmd.timeout_seconds, budget.seconds_remaining)
    if effective_timeout <= 0.0:
        budget.check()
        return _ProcessTimedOut(0.0)
    needs_barrier = hooks.cgroup_scope is not None or hooks.rlimit_bounds is not None
    r_fd, w_fd = os.pipe() if needs_barrier else (-1, -1)
    proc: subprocess.Popen[bytes] | None = None
    try:
        spawned = _try_spawn(cmd, r_fd)
        if isinstance(spawned, _ProcessSpawnError):
            return spawned
        proc = spawned
        _safe_close_fd(r_fd)
        r_fd = -1
        hook_err = _apply_parent_hooks(proc.pid, hooks)
        if hook_err is not None:
            return hook_err
        _release_barrier(w_fd)
        w_fd = -1
        return _run_and_drain(proc, cmd.max_output_bytes, effective_timeout, budget, hooks)
    finally:
        _safe_close_fd(r_fd)
        _safe_close_fd(w_fd)
        if proc is not None:
            _terminate_all(proc, hooks)
            _close_pipes(proc)


class _HostProcessRunner:
    """Trusted host runner for local Lean toolchain queries, builds, and Git pin checks."""

    __slots__ = ()

    def run(self, spec: _HostCommandSpec, *, budget: Budget) -> _ProcessOutcome:
        return execute_bounded_process(spec, budget=budget)


_DEFAULT_HOST_RUNNER: Final[_HostProcessRunner] = _HostProcessRunner()


class _BoundedSubprocessRunner:
    """Unsandboxed local runner enforcing timeouts, output caps, and process-group reaping."""

    __slots__ = ()

    @property
    def policy_tag(self) -> bytes:
        return b"unsandboxed-v1"

    def probe(self, *, budget: Budget) -> _ProbeFailure | None:
        budget.check()
        return None

    def run(self, spec: _ProcessSpec, *, budget: Budget) -> _ProcessOutcome:
        cmd = _HostCommandSpec(
            args=spec.args,
            cwd=spec.cwd,
            env=spec.env,
            timeout_seconds=spec.limits.timeout_seconds,
            max_output_bytes=spec.limits.max_output_bytes,
        )
        return execute_bounded_process(cmd, budget=budget)
