"""Subprocess deadline enforcement, environment hygiene, and process-group cleanup."""

from __future__ import annotations

import contextlib
import math
import os
import signal
import subprocess
import time
import types
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from discovery_net.verification.certificates import (
    FailureKind,
    UnverifiableError,
    VerificationFailure,
)

BUDGET_EXHAUSTED_MARKER: Final = "overall verification time budget exhausted"

_resource: types.ModuleType | None
try:
    import resource as _resource_module
except ImportError:  # pragma: no cover - Windows
    _resource = None
else:
    _resource = _resource_module


@dataclass(frozen=True, slots=True, kw_only=True)
class ProcessRunRequest:
    """Parameters governing one bounded Lean subprocess execution."""

    args: tuple[str, ...]
    cwd: Path
    env: dict[str, str]
    label: str
    timeout_seconds: float
    deadline: float | None
    failure_is_unverifiable: bool
    mathlib_configured: bool = False
    redact_paths: tuple[Path, ...] = ()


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


def _cpu_rlimit_preexec(cpu_limit: int) -> Callable[[], None] | None:
    if _resource is None or os.name != "posix":
        return None
    res_mod = _resource

    def _apply() -> None:
        soft, hard = res_mod.getrlimit(res_mod.RLIMIT_CPU)
        target = cpu_limit if hard == res_mod.RLIM_INFINITY else min(cpu_limit, hard)
        if soft == res_mod.RLIM_INFINITY or target < soft:
            res_mod.setrlimit(res_mod.RLIMIT_CPU, (target, hard))

    return _apply


@dataclass(frozen=True, slots=True)
class _ProcessOutcome:
    stdout: str
    stderr: str
    returncode: int
    cpu_limit: int
    clamped: bool


def run_lean_process(
    request: ProcessRunRequest,
    *,
    clock: Callable[[], float] = time.monotonic,
) -> str:
    """Execute one Lean or checker subprocess under wall-clock and CPU limits."""
    call_timeout, clamped = resolve_call_timeout(
        timeout_seconds=request.timeout_seconds,
        deadline=request.deadline,
        label=request.label,
        clock=clock,
    )
    cpu_limit = max(1, math.ceil(call_timeout))
    stdout, stderr, returncode = _execute_popen(request, call_timeout, cpu_limit, clamped)
    if returncode == 0:
        return stdout
    _raise_nonzero_exit(
        request,
        _ProcessOutcome(stdout, stderr, returncode, cpu_limit, clamped),
    )
    return stdout  # pragma: no cover - unreachable


def _execute_popen(
    request: ProcessRunRequest,
    call_timeout: float,
    cpu_limit: int,
    clamped: bool,
) -> tuple[str, str, int]:
    proc: subprocess.Popen[str] | None = None
    try:
        proc = subprocess.Popen(
            request.args,
            cwd=request.cwd,
            env=request.env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            encoding="utf-8",
            errors="replace",
            start_new_session=(os.name == "posix"),
            preexec_fn=_cpu_rlimit_preexec(cpu_limit),
        )
        stdout, stderr = proc.communicate(timeout=call_timeout)
        return stdout, stderr, proc.returncode
    except OSError as error:
        raise UnverifiableError(
            f"failed {request.label}: {error}",
            failure_kind=FailureKind.OPERATIONAL_ERROR,
        ) from error
    except subprocess.TimeoutExpired as error:
        if clamped:
            raise UnverifiableError(
                f"{BUDGET_EXHAUSTED_MARKER} while {request.label}",
                failure_kind=FailureKind.BUDGET_EXHAUSTED,
            ) from error
        raise UnverifiableError(
            f"Lean process timed out after {call_timeout:g}s while {request.label}",
            failure_kind=FailureKind.TIMEOUT,
        ) from error
    finally:
        if proc is not None:
            kill_process_group(proc)


def _raise_nonzero_exit(request: ProcessRunRequest, outcome: _ProcessOutcome) -> None:
    sigxcpu = getattr(signal, "SIGXCPU", None)
    if isinstance(sigxcpu, int) and outcome.returncode in {-sigxcpu, 128 + sigxcpu}:
        if outcome.clamped:
            raise UnverifiableError(
                f"{BUDGET_EXHAUSTED_MARKER} while {request.label}",
                failure_kind=FailureKind.BUDGET_EXHAUSTED,
            )
        raise UnverifiableError(
            f"Lean process timed out (CPU limit {outcome.cpu_limit}s) while {request.label}",
            failure_kind=FailureKind.TIMEOUT,
        )
    details = _redact_paths((outcome.stderr or outcome.stdout).strip(), request.redact_paths)
    if not request.mathlib_configured and "unknown module prefix 'Mathlib'" in details:
        raise UnverifiableError(
            "Mathlib is unavailable. Pass --mathlib-root with a trusted pinned build.",
            failure_kind=FailureKind.MATHLIB_UNAVAILABLE,
        )
    snippet = details[:600] if details else f"exit code {outcome.returncode}"
    if request.failure_is_unverifiable:
        raise UnverifiableError(f"Lean checker error while {request.label}: {snippet}")
    raise VerificationFailure(f"Lean failed while {request.label}: {snippet}")


def _redact_paths(text: str, redact_paths: tuple[Path, ...]) -> str:
    redacted = text
    for path in redact_paths:
        resolved = str(path.resolve())
        redacted = redacted.replace(resolved, "<sandbox>").replace(str(path), "<sandbox>")
    return redacted


def kill_process_group(proc: subprocess.Popen[str]) -> None:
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
