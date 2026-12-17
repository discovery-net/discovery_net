"""Bounded subprocess execution, stream accounting, cgroup v2 control, and cleanup."""

from __future__ import annotations

import contextlib
import math
import os
import selectors
import signal
import subprocess
import sys
import time
import types
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from discovery_net.verification.certificates import (
    DEFAULT_MAX_OUTPUT_BYTES,
    DEFAULT_MAX_PIDS,
    DEFAULT_MAX_TMPFS_BYTES,
    DEFAULT_MEMORY_MAX_BYTES,
    FailureKind,
    UnverifiableError,
    VerificationFailure,
)

BUDGET_EXHAUSTED_MARKER: Final = "overall verification time budget exhausted"
_MAX_RETAINED_DIAGNOSTIC_BYTES: Final = 4096
_READ_CHUNK_BYTES: Final = 8192
_CGROUP_ENV_VAR: Final = "DISCOVERY_NET_CGROUP_ROOT"

_resource: types.ModuleType | None
try:
    import resource as _resource_module
except ImportError:  # pragma: no cover - Windows
    _resource = None
else:
    _resource = _resource_module


def resolve_default_cgroup_root() -> Path | None:
    """Return the configured delegated cgroup v2 root from the environment, if set."""
    raw = os.environ.get(_CGROUP_ENV_VAR)
    if raw is None or not raw.strip():
        return None
    return Path(raw.strip())


@dataclass(frozen=True, slots=True, kw_only=True)
class ProcessRunRequest:
    """Parameters governing one bounded Lean or checker subprocess execution."""

    args: tuple[str, ...]
    cwd: Path
    env: dict[str, str]
    label: str
    timeout_seconds: float
    deadline: float | None
    failure_is_unverifiable: bool
    mathlib_configured: bool = False
    max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES
    memory_max_bytes: int = DEFAULT_MEMORY_MAX_BYTES
    max_tmpfs_bytes: int = DEFAULT_MAX_TMPFS_BYTES
    max_pids: int = DEFAULT_MAX_PIDS
    cgroup_root: Path | None = None
    redact_paths: tuple[Path, ...] = ()


@dataclass(frozen=True, slots=True)
class _StreamOutcome:
    stdout: str
    stderr: str
    returncode: int
    total_output_bytes: int
    timed_out: bool
    output_exceeded: bool


def check_deadline(deadline: float | None, *, clock: Callable[[], float] = time.monotonic) -> None:
    """Raise `BUDGET_EXHAUSTED` when `deadline` has elapsed."""
    if deadline is not None and clock() >= deadline:
        raise UnverifiableError(
            BUDGET_EXHAUSTED_MARKER,
            failure_kind=FailureKind.BUDGET_EXHAUSTED,
        )


def resolve_call_timeout(
    *,
    timeout_seconds: float,
    deadline: float | None,
    label: str,
    clock: Callable[[], float] = time.monotonic,
) -> tuple[float, bool]:
    """Clamp `timeout_seconds` to `deadline`, returning `(effective_timeout, clamped)`."""
    if deadline is None:
        return timeout_seconds, False
    remaining = deadline - clock()
    if remaining <= 0:
        raise UnverifiableError(
            f"{BUDGET_EXHAUSTED_MARKER} before {label}",
            failure_kind=FailureKind.BUDGET_EXHAUSTED,
        )
    if remaining < timeout_seconds:
        return remaining, True
    return timeout_seconds, False


def redact_diagnostic(
    text: str,
    *,
    redact_paths: tuple[Path, ...] = (),
    max_chars: int = 600,
) -> str:
    """Redact temporary host paths and bound diagnostic text length."""
    cleaned = text.strip()
    for path in redact_paths:
        for variant in (str(path), str(path.resolve())):
            if variant:
                cleaned = cleaned.replace(variant, "<work>")
    if len(cleaned) > max_chars:
        return cleaned[:max_chars] + "..."
    return cleaned


class _CgroupScope:
    """Owns one delegated Linux cgroup v2 leaf directory for a single subprocess."""

    __slots__ = ("_leaf",)

    def __init__(self, leaf: Path) -> None:
        self._leaf = leaf

    @classmethod
    def create(cls, root: Path, *, request: ProcessRunRequest, cpu_seconds: int) -> _CgroupScope:
        leaf = root / f"dn-{os.getpid()}-{uuid.uuid4().hex[:12]}"
        try:
            leaf.mkdir(parents=False, exist_ok=False)
            _configure_cgroup_limits(leaf, request=request, cpu_seconds=cpu_seconds)
        except OSError as error:
            with contextlib.suppress(OSError):
                if leaf.exists():
                    leaf.rmdir()
            raise UnverifiableError(
                f"delegated cgroup v2 setup failed under '{root}': {error}",
                failure_kind=FailureKind.SANDBOX_UNAVAILABLE,
            ) from error
        return cls(leaf)

    @property
    def procs_path(self) -> Path:
        return self._leaf / "cgroup.procs"

    def attach(self, pid: int) -> None:
        try:
            self.procs_path.write_text(f"{pid}\n", encoding="utf-8")
            procs = self.procs_path.read_text(encoding="utf-8").split()
        except OSError as error:
            raise UnverifiableError(
                f"failed attaching pid {pid} to cgroup v2: {error}",
                failure_kind=FailureKind.SANDBOX_UNAVAILABLE,
            ) from error
        if str(pid) not in procs:
            raise UnverifiableError(
                f"pid {pid} was not observed in cgroup v2 membership",
                failure_kind=FailureKind.SANDBOX_UNAVAILABLE,
            )

    def oom_killed(self) -> bool:
        events_path = self._leaf / "memory.events"
        try:
            content = events_path.read_text(encoding="utf-8")
        except OSError:
            return False
        for line in content.splitlines():
            key, _, raw_val = line.partition(" ")
            stripped = raw_val.strip()
            if key in {"oom_kill", "oom_group_kill"} and stripped.isdigit() and int(stripped) > 0:
                return True
        return False

    def cleanup(self) -> None:
        kill_file = self._leaf / "cgroup.kill"
        if kill_file.exists():
            with contextlib.suppress(OSError):
                kill_file.write_text("1\n", encoding="utf-8")
        with contextlib.suppress(OSError):
            self._leaf.rmdir()


def _configure_cgroup_limits(leaf: Path, *, request: ProcessRunRequest, cpu_seconds: int) -> None:
    _write_and_verify_int(leaf / "memory.max", request.memory_max_bytes)
    swap_file = leaf / "memory.swap.max"
    if swap_file.exists():
        with contextlib.suppress(OSError):
            swap_file.write_text("0\n", encoding="utf-8")
    _write_and_verify_int(leaf / "pids.max", request.max_pids)
    cpu_file = leaf / "cpu.max"
    if cpu_file.exists():
        quota_us = max(100_000, cpu_seconds * 100_000)
        with contextlib.suppress(OSError):
            cpu_file.write_text(f"{quota_us} 100000\n", encoding="utf-8")


def _write_and_verify_int(path: Path, expected: int) -> None:
    path.write_text(f"{expected}\n", encoding="utf-8")
    observed = path.read_text(encoding="utf-8").strip()
    if observed != str(expected):
        raise OSError(f"cgroup limit '{path.name}' read back '{observed}', expected '{expected}'")


def verify_linux_cgroup_root(cgroup_root: Path) -> None:
    """Verify a delegated Linux cgroup v2 subtree supports memory and pids limits."""
    controllers_path = cgroup_root / "cgroup.controllers"
    if not cgroup_root.is_dir() or not controllers_path.is_file():
        raise UnverifiableError(
            f"cgroup v2 root '{cgroup_root}' is unavailable",
            failure_kind=FailureKind.SANDBOX_UNAVAILABLE,
        )
    controllers = set(controllers_path.read_text(encoding="utf-8").split())
    missing = {"memory", "pids"} - controllers
    if missing:
        raise UnverifiableError(
            f"cgroup v2 root '{cgroup_root}' lacks controllers: {sorted(missing)}",
            failure_kind=FailureKind.SANDBOX_UNAVAILABLE,
        )
    probe = _CgroupScope.create(
        cgroup_root,
        request=ProcessRunRequest(
            args=("true",),
            cwd=cgroup_root,
            env={},
            label="cgroup probe",
            timeout_seconds=1.0,
            deadline=None,
            failure_is_unverifiable=True,
        ),
        cpu_seconds=1,
    )
    probe.cleanup()


def run_lean_process(
    request: ProcessRunRequest,
    *,
    clock: Callable[[], float] = time.monotonic,
) -> str:
    """Execute one Lean or checker subprocess under wall, CPU, memory, and output limits."""
    call_timeout, clamped = resolve_call_timeout(
        timeout_seconds=request.timeout_seconds,
        deadline=request.deadline,
        label=request.label,
        clock=clock,
    )
    cpu_limit = max(1, math.ceil(call_timeout))
    outcome, oom_killed = _spawn_and_collect(request, call_timeout, cpu_limit, clock)
    _check_process_outcome(
        request=request,
        outcome=outcome,
        oom_killed=oom_killed,
        call_timeout=call_timeout,
        cpu_limit=cpu_limit,
        clamped=clamped,
    )
    return outcome.stdout


def _spawn_and_collect(
    request: ProcessRunRequest,
    call_timeout: float,
    cpu_limit: int,
    clock: Callable[[], float],
) -> tuple[_StreamOutcome, bool]:
    use_cgroup = request.cgroup_root is not None and sys.platform.startswith("linux")
    cgroup = (
        _CgroupScope.create(request.cgroup_root, request=request, cpu_seconds=cpu_limit)
        if use_cgroup and request.cgroup_root is not None
        else None
    )
    proc: subprocess.Popen[bytes] | None = None
    oom_killed = False
    try:
        proc = subprocess.Popen(
            request.args,
            cwd=request.cwd,
            env=request.env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=(os.name == "posix"),
            preexec_fn=_build_rlimit_preexec(
                request,
                cpu_limit,
                use_cgroup=use_cgroup,
                cgroup_procs=cgroup.procs_path if cgroup is not None else None,
            ),
        )
        outcome = _drain_streams_bounded(
            proc,
            deadline=clock() + call_timeout,
            max_output_bytes=request.max_output_bytes,
            clock=clock,
        )
        oom_killed = cgroup.oom_killed() if cgroup is not None else False
        return outcome, oom_killed
    except (OSError, subprocess.SubprocessError) as error:
        kind = (
            FailureKind.SANDBOX_UNAVAILABLE
            if cgroup is not None and isinstance(error, subprocess.SubprocessError)
            else FailureKind.OPERATIONAL_ERROR
        )
        raise UnverifiableError(f"failed {request.label}: {error}", failure_kind=kind) from error
    finally:
        if proc is not None:
            kill_process_group(proc)
        if cgroup is not None:
            oom_killed = oom_killed or cgroup.oom_killed()
            cgroup.cleanup()


def _drain_streams_bounded(
    proc: subprocess.Popen[bytes],
    *,
    deadline: float,
    max_output_bytes: int,
    clock: Callable[[], float],
) -> _StreamOutcome:
    stdout_buf = bytearray()
    stderr_buf = bytearray()
    total_bytes = 0
    timed_out = False
    output_exceeded = False

    with selectors.DefaultSelector() as selector:
        _register_pipe(selector, proc.stdout, "out")
        _register_pipe(selector, proc.stderr, "err")
        while selector.get_map():
            remaining = deadline - clock()
            if remaining <= 0:
                timed_out = True
                break
            events = selector.select(timeout=min(remaining, 0.05))
            if not events:
                continue
            total_bytes, output_exceeded = _consume_events(
                selector, events, stdout_buf, stderr_buf, total_bytes, max_output_bytes
            )
            if output_exceeded:
                break

    if timed_out or output_exceeded:
        kill_process_group(proc)
    returncode = _wait_remaining(proc, deadline=deadline, clock=clock)
    if returncode is None:
        timed_out = True
        kill_process_group(proc)
        returncode = proc.returncode if proc.returncode is not None else -9
    return _StreamOutcome(
        stdout=stdout_buf.decode("utf-8", errors="replace"),
        stderr=stderr_buf.decode("utf-8", errors="replace"),
        returncode=returncode,
        total_output_bytes=total_bytes,
        timed_out=timed_out,
        output_exceeded=output_exceeded,
    )


def _register_pipe(selector: selectors.BaseSelector, stream: object, label: str) -> None:
    if stream is None:
        return
    fd = stream.fileno()  # type: ignore[attr-defined]
    if hasattr(os, "set_blocking"):
        os.set_blocking(fd, False)
    selector.register(fd, selectors.EVENT_READ, data=label)


def _consume_events(
    selector: selectors.BaseSelector,
    events: list[tuple[selectors.SelectorKey, int]],
    stdout_buf: bytearray,
    stderr_buf: bytearray,
    total_bytes: int,
    max_output_bytes: int,
) -> tuple[int, bool]:
    for key, _mask in events:
        try:
            chunk = os.read(key.fd, _READ_CHUNK_BYTES)
        except BlockingIOError:
            continue
        except OSError:
            chunk = b""
        if not chunk:
            selector.unregister(key.fd)
            continue
        total_bytes += len(chunk)
        target = stdout_buf if key.data == "out" else stderr_buf
        room = _MAX_RETAINED_DIAGNOSTIC_BYTES - len(target)
        if room > 0:
            target.extend(chunk[:room])
        if total_bytes > max_output_bytes:
            return total_bytes, True
    return total_bytes, False


def _wait_remaining(
    proc: subprocess.Popen[bytes],
    *,
    deadline: float,
    clock: Callable[[], float],
) -> int | None:
    if proc.poll() is not None:
        return proc.returncode
    remaining = max(0.0, deadline - clock())
    try:
        return proc.wait(timeout=remaining)
    except subprocess.TimeoutExpired:
        return None


def _check_process_outcome(
    *,
    request: ProcessRunRequest,
    outcome: _StreamOutcome,
    oom_killed: bool,
    call_timeout: float,
    cpu_limit: int,
    clamped: bool,
) -> None:
    if outcome.output_exceeded:
        raise UnverifiableError(
            f"Lean output exceeded {request.max_output_bytes} bytes while {request.label}",
            failure_kind=FailureKind.OUTPUT_LIMIT,
        )
    if outcome.timed_out:
        _raise_timeout(request.label, call_timeout=call_timeout, clamped=clamped)
    if oom_killed:
        raise UnverifiableError(
            f"Lean process exceeded memory limit while {request.label}",
            failure_kind=FailureKind.OOM_KILL,
        )
    if outcome.returncode == 0:
        return
    _raise_nonzero_exit(
        request=request,
        outcome=outcome,
        cpu_limit=cpu_limit,
        clamped=clamped,
    )


def _raise_timeout(label: str, *, call_timeout: float, clamped: bool) -> None:
    if clamped:
        raise UnverifiableError(
            f"{BUDGET_EXHAUSTED_MARKER} while {label}",
            failure_kind=FailureKind.BUDGET_EXHAUSTED,
        )
    raise UnverifiableError(
        f"Lean process timed out after {call_timeout:g}s while {label}",
        failure_kind=FailureKind.TIMEOUT,
    )


def _raise_nonzero_exit(
    *,
    request: ProcessRunRequest,
    outcome: _StreamOutcome,
    cpu_limit: int,
    clamped: bool,
) -> None:
    code = outcome.returncode
    if _matches_signal(code, "SIGXCPU"):
        _raise_timeout(request.label, call_timeout=float(cpu_limit), clamped=clamped)
    if _matches_signal(code, "SIGXFSZ"):
        raise UnverifiableError(
            f"Lean file output exceeded limit while {request.label}",
            failure_kind=FailureKind.FILE_SIZE_LIMIT,
        )
    details = redact_diagnostic(outcome.stderr or outcome.stdout, redact_paths=request.redact_paths)
    if not request.mathlib_configured and "unknown module prefix 'Mathlib'" in details:
        raise UnverifiableError(
            "Mathlib is unavailable. Pass --mathlib-root with a trusted pinned build.",
            failure_kind=FailureKind.MATHLIB_UNAVAILABLE,
        )
    snippet = details if details else f"exit code {code}"
    if request.failure_is_unverifiable:
        raise UnverifiableError(
            f"Lean checker error while {request.label}: {snippet}",
            failure_kind=FailureKind.OPERATIONAL_ERROR,
        )
    raise VerificationFailure(f"Lean failed while {request.label}: {snippet}")


def _matches_signal(returncode: int, signal_name: str) -> bool:
    sig = getattr(signal, signal_name, None)
    return isinstance(sig, int) and returncode in {-sig, 128 + sig}


def _build_rlimit_preexec(
    request: ProcessRunRequest,
    cpu_limit: int,
    *,
    use_cgroup: bool,
    cgroup_procs: Path | None = None,
) -> Callable[[], None] | None:
    if _resource is None or os.name != "posix":
        return None
    res_mod = _resource
    fsize = request.max_tmpfs_bytes
    # Lean reserves multi-GB virtual address space for thread stacks and arenas; physical RSS
    # is enforced by cgroup v2 `memory.max` when delegated, with a higher virtual fallback.
    mem_limit = (
        max(request.memory_max_bytes * 4, 8 * 1024 * 1024 * 1024)
        if (sys.platform.startswith("linux") and not use_cgroup)
        else None
    )

    def _apply() -> None:
        if cgroup_procs is not None:
            with cgroup_procs.open("wb") as handle:
                handle.write(f"{os.getpid()}\n".encode())
        _clamp_rlimit(res_mod, "RLIMIT_CPU", cpu_limit)
        _clamp_rlimit(res_mod, "RLIMIT_FSIZE", fsize)
        if mem_limit is not None:
            _clamp_rlimit(res_mod, "RLIMIT_AS", mem_limit)

    return _apply


def _clamp_rlimit(res_mod: types.ModuleType, attr_name: str, limit: int) -> None:
    resource_id = getattr(res_mod, attr_name, None)
    if not isinstance(resource_id, int):
        return
    with contextlib.suppress(OSError, ValueError):
        soft, hard = res_mod.getrlimit(resource_id)
        target = limit if hard == res_mod.RLIM_INFINITY else min(limit, hard)
        if soft == res_mod.RLIM_INFINITY or target < soft:
            res_mod.setrlimit(resource_id, (target, hard))


def kill_process_group(proc: subprocess.Popen[bytes] | subprocess.Popen[str]) -> None:
    """Terminate a spawned subprocess and its POSIX process group cleanly."""
    killpg = getattr(os, "killpg", None)
    sigkill = getattr(signal, "SIGKILL", None)
    if callable(killpg) and isinstance(sigkill, int):
        with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
            killpg(proc.pid, sigkill)
    if proc.poll() is None:
        with contextlib.suppress(OSError):
            proc.kill()
    with contextlib.suppress(subprocess.TimeoutExpired):
        proc.wait(timeout=5.0)


def clean_subprocess_env(
    *,
    lean_path: str,
    home_dir: Path,
    shared_lib_dir: Path | None = None,
    tmp_dir: Path | None = None,
) -> dict[str, str]:
    """Construct a minimal deterministic environment for Lean compilation or checking."""
    env: dict[str, str] = {
        "LEAN_PATH": lean_path,
        "HOME": str(home_dir),
    }
    if tmp_dir is not None:
        env["TMPDIR"] = str(tmp_dir)
    if shared_lib_dir is not None:
        env["DYLD_LIBRARY_PATH"] = str(shared_lib_dir)
        env["LD_LIBRARY_PATH"] = str(shared_lib_dir)
    system_path = os.environ.get("PATH")
    if system_path is not None:
        env["PATH"] = system_path
    return env
