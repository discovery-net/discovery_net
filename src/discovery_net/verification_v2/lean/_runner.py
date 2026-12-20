"""Bounded subprocess runner protocol and unsandboxed/fail-closed implementations.

Defines the private ``_ProcessRunner`` dependency-injection seam used by
``LeanArtifactChecker`` so OS confinement backends can be swapped in without
changing compilation or replay orchestration. Includes a fail-closed
``_UnavailableSandboxRunner`` default, a bounded ``_BoundedSubprocessRunner``,
and shared ``map_process_outcome`` translation.
"""

import contextlib
import os
import selectors
import signal
import subprocess
import time
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Protocol, assert_never

from ..budget import Budget
from ..models import Incomplete, Rejected

_MAX_RETAINED_STREAM_BYTES: Final[int] = 64 * 1024
_READ_CHUNK_BYTES: Final[int] = 64 * 1024
_POLL_SLICE_SECONDS: Final[float] = 0.05
_REAP_WAIT_SECONDS: Final[float] = 5.0


@dataclass(frozen=True, slots=True)
class _ProcessSpec:
    """Immutable command, environment, and resource bounds for one subprocess."""

    args: tuple[str, ...]
    cwd: Path
    env: Mapping[str, str]
    timeout_seconds: float
    max_output_bytes: int


@dataclass(frozen=True, slots=True)
class _ProcessExited:
    """Subprocess terminated on its own within time and output caps."""

    returncode: int
    stdout: bytes
    stderr: bytes
    total_output_bytes: int


@dataclass(frozen=True, slots=True)
class _ProcessTimedOut:
    """Subprocess exceeded its per-call wall-clock timeout and was terminated."""

    elapsed_seconds: float


@dataclass(frozen=True, slots=True)
class _ProcessOutputExceeded:
    """Subprocess exceeded its combined stdout+stderr byte cap and was terminated."""

    limit_bytes: int
    observed_bytes: int


@dataclass(frozen=True, slots=True)
class _ProcessMemoryExceeded:
    """Subprocess was terminated for exceeding a memory ceiling."""

    detail: str


@dataclass(frozen=True, slots=True)
class _ProcessSandboxUnavailable:
    """Required OS confinement runner is unavailable and execution failed closed."""

    detail: str


@dataclass(frozen=True, slots=True)
class _ProcessSpawnError:
    """Subprocess could not be spawned (missing binary, permissions, OS error)."""

    detail: str


type _ProcessOutcome = (
    _ProcessExited
    | _ProcessTimedOut
    | _ProcessOutputExceeded
    | _ProcessMemoryExceeded
    | _ProcessSandboxUnavailable
    | _ProcessSpawnError
)


class _ProcessRunner(Protocol):
    """Dependency-injection seam for executing confined or bounded subprocesses."""

    @property
    def policy_tag(self) -> bytes:
        """Stable tag identifying this runner's confinement class for policy digests."""
        ...

    def is_available(self) -> bool:
        """Returns whether this runner can execute subprocesses (false when failing closed)."""
        ...

    def run(self, spec: _ProcessSpec, *, budget: Budget) -> _ProcessOutcome:
        """Executes ``spec`` under ``budget`` and returns a discriminated outcome."""
        ...


class _UnavailableSandboxRunner:
    """Fail-closed runner used when no OS sandbox is installed or opted out."""

    __slots__ = ()

    @property
    def policy_tag(self) -> bytes:
        return b"unavailable-v1"

    def is_available(self) -> bool:
        return False

    def run(self, _spec: _ProcessSpec, *, budget: Budget) -> _ProcessOutcome:
        budget.check()
        return _ProcessSandboxUnavailable(
            "OS sandbox runner is unavailable; pass allow_unsandboxed=True only for local dev"
        )


_UNAVAILABLE_RUNNER: Final[_UnavailableSandboxRunner] = _UnavailableSandboxRunner()


def map_process_outcome(
    outcome: _ProcessOutcome,
    *,
    non_zero: Rejected | Incomplete,
    spawn_error_cause: str = "spawn_error",
) -> Rejected | Incomplete | None:
    """Maps a ``_ProcessOutcome`` to ``None`` on exit 0 or a typed failure outcome."""
    match outcome:
        case _ProcessExited(returncode=0):
            return None
        case _ProcessExited():
            return non_zero
        case _ProcessTimedOut():
            return Incomplete("timeout")
        case _ProcessOutputExceeded():
            return Incomplete("output_limit")
        case _ProcessMemoryExceeded():
            return Incomplete("memory_limit")
        case _ProcessSandboxUnavailable():
            return Incomplete("sandbox_unavailable")
        case _ProcessSpawnError():
            return Incomplete(spawn_error_cause)
        case _:
            assert_never(outcome)


def build_clean_env(
    *,
    lean_path: str,
    home_dir: Path,
    tmp_dir: Path,
    shared_lib_dir: Path | None = None,
    path_env: str = "/usr/bin:/bin",
) -> dict[str, str]:
    """Constructs a minimal allowlisted subprocess environment."""
    env: dict[str, str] = {
        "LEAN_PATH": lean_path,
        "HOME": str(home_dir),
        "TMPDIR": str(tmp_dir),
        "PATH": path_env,
    }
    if shared_lib_dir is not None:
        lib_str = str(shared_lib_dir)
        env["DYLD_LIBRARY_PATH"] = lib_str
        env["LD_LIBRARY_PATH"] = lib_str
    return env


@dataclass(slots=True)
class _DrainState:
    stdout_buf: bytearray
    stderr_buf: bytearray
    max_output_bytes: int
    total_bytes: int = 0
    output_exceeded: bool = False
    timed_out: bool = False


def _kill_process_group(proc: subprocess.Popen[bytes]) -> None:
    if os.name == "posix":
        with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
            os.killpg(proc.pid, signal.SIGKILL)
    else:
        with contextlib.suppress(OSError):
            proc.kill()
    with contextlib.suppress(subprocess.TimeoutExpired, OSError):
        proc.wait(timeout=_REAP_WAIT_SECONDS)


def _close_pipes(proc: subprocess.Popen[bytes]) -> None:
    for stream in (proc.stdout, proc.stderr):
        if stream is None:
            continue
        with contextlib.suppress(OSError):
            stream.close()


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


def _drain_pipes(
    selector: selectors.BaseSelector, state: _DrainState, deadline: float, budget: Budget
) -> None:
    while selector.get_map() and not state.output_exceeded:
        remaining = deadline - time.monotonic()
        if remaining <= 0.0 or budget.seconds_remaining <= 0.0:
            state.timed_out = True
            return
        for key, _mask in selector.select(timeout=min(remaining, _POLL_SLICE_SECONDS)):
            _consume_ready_fd(selector, key, state)


def _wait_after_eof(
    proc: subprocess.Popen[bytes],
    state: _DrainState,
    deadline: float,
    started: float,
    budget: Budget,
) -> _ProcessOutcome:
    remaining = min(deadline - time.monotonic(), budget.seconds_remaining)
    if remaining <= 0.0:
        _kill_process_group(proc)
        budget.check()
        return _ProcessTimedOut(max(0.0, time.monotonic() - started))
    try:
        returncode = proc.wait(timeout=remaining)
    except subprocess.TimeoutExpired:
        _kill_process_group(proc)
        budget.check()
        return _ProcessTimedOut(max(0.0, time.monotonic() - started))
    budget.check()
    return _ProcessExited(
        returncode=returncode,
        stdout=bytes(state.stdout_buf),
        stderr=bytes(state.stderr_buf),
        total_output_bytes=state.total_bytes,
    )


def _run_and_drain(
    proc: subprocess.Popen[bytes], spec: _ProcessSpec, effective_timeout: float, budget: Budget
) -> _ProcessOutcome:
    assert proc.stdout is not None
    assert proc.stderr is not None
    stdout_fd = proc.stdout.fileno()
    stderr_fd = proc.stderr.fileno()
    os.set_blocking(stdout_fd, False)
    os.set_blocking(stderr_fd, False)
    started = time.monotonic()
    deadline = started + effective_timeout
    state = _DrainState(bytearray(), bytearray(), spec.max_output_bytes)
    with selectors.DefaultSelector() as selector:
        selector.register(stdout_fd, selectors.EVENT_READ, data="stdout")
        selector.register(stderr_fd, selectors.EVENT_READ, data="stderr")
        _drain_pipes(selector, state, deadline, budget)
    if state.output_exceeded:
        _kill_process_group(proc)
        budget.check()
        return _ProcessOutputExceeded(spec.max_output_bytes, state.total_bytes)
    if state.timed_out:
        _kill_process_group(proc)
        budget.check()
        return _ProcessTimedOut(max(0.0, time.monotonic() - started))
    return _wait_after_eof(proc, state, deadline, started, budget)


class _BoundedSubprocessRunner:
    """Unsandboxed local runner enforcing timeouts, output caps, and process-group reaping."""

    __slots__ = ()

    @property
    def policy_tag(self) -> bytes:
        return b"unsandboxed-v1"

    def is_available(self) -> bool:
        return True

    def run(self, spec: _ProcessSpec, *, budget: Budget) -> _ProcessOutcome:
        budget.check()
        budget.charge(1)
        effective_timeout = min(spec.timeout_seconds, budget.seconds_remaining)
        if effective_timeout <= 0.0:
            budget.check()
            return _ProcessTimedOut(0.0)
        try:
            proc = subprocess.Popen(
                spec.args,
                cwd=spec.cwd,
                env=dict(spec.env),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                start_new_session=(os.name == "posix"),
            )
        except OSError as err:
            return _ProcessSpawnError(str(err))
        try:
            return _run_and_drain(proc, spec, effective_timeout, budget)
        finally:
            if proc.poll() is None:
                _kill_process_group(proc)
            _close_pipes(proc)
