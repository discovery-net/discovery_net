"""Opt-in host conformance probes. No verification, arbitrary commands or native Lean."""

import json
import math
import os
import subprocess
import sys
import time
from collections.abc import Callable
from contextlib import suppress
from dataclasses import dataclass, replace
from pathlib import Path

from ..resources import AdmissionUnavailable
from .admission import OperatorDomain
from .policy import (
    CLEANUP_SECONDS,
    RESPONSE_BYTES,
    WALL_SECONDS,
    Fixture,
    Installation,
    Observation,
    Role,
    Stop,
)

_BOOTSTRAP = """
import runpy, sys
sys.path.insert(0, sys.argv.pop(1))
runpy.run_module("execution._supervisor", run_name="__main__")
"""


def _supervisor(
    host: Installation, role: Role, fixture: Fixture, deadline: float, fd: int
) -> subprocess.Popen[bytes] | None:
    try:
        return subprocess.Popen(
            (
                sys.executable,
                "-I",
                "-S",
                "-B",
                "-c",
                _BOOTSTRAP,
                str(Path(__file__).resolve().parents[1]),
                str(os.getpid()),
                str(deadline),
                role.value,
                fixture.value,
                str(host.delegation),
                str(host.scratch),
                str(host.probe),
                host.probe_sha256,
            ),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            cwd="/",
            env={},
            start_new_session=True,
            pass_fds=(fd,),
        )
    except (OSError, ValueError):
        return None


def _receive(proc: subprocess.Popen[bytes]) -> Observation:
    assert proc.stdout is not None
    if proc.returncode:
        raise OSError("supervisor lost")
    raw = proc.stdout.read(RESPONSE_BYTES + 1)
    if len(raw) > RESPONSE_BYTES:
        raise OSError("oversized supervisor response")
    reason, cpu, total, stdout, stderr = json.loads(raw)
    stop = Stop(reason)
    if stop is Stop.QUARANTINED:
        raise OSError("job failed reconciliation")
    return Observation(stop, int(cpu), int(total), bytes.fromhex(stdout), bytes.fromhex(stderr))


@dataclass(frozen=True, slots=True, kw_only=True)
class RunControl:
    """Optional earlier absolute monotonic deadline and trusted cancellation check."""

    deadline: float | None = None
    cancelled: Callable[[], bool] | None = None

    def end(self) -> float:
        end = time.monotonic() + WALL_SECONDS
        if self.deadline is None:
            return end
        if not math.isfinite(self.deadline):
            raise ValueError("deadline must be finite")
        return min(self.deadline, end)

    def interrupted(self) -> bool:
        return self.cancelled is not None and self.cancelled()


def _close(proc: subprocess.Popen[bytes], finish_by: float) -> None:
    assert proc.stdin is not None and proc.stdout is not None
    proc.stdin.close()
    proc.stdout.close()
    if proc.poll() is not None:
        return
    try:
        proc.wait(timeout=min(CLEANUP_SECONDS, max(0, finish_by - time.monotonic())))
    except subprocess.TimeoutExpired:
        proc.kill()
        with suppress(subprocess.TimeoutExpired):
            proc.wait(timeout=0.1)


def _watch(proc: subprocess.Popen[bytes], deadline: float, control: RunControl) -> Observation:
    assert proc.stdin is not None
    finish_by = deadline + CLEANUP_SECONDS + 0.5
    cancelled = False
    try:
        while proc.poll() is None:
            if not cancelled and control.interrupted():
                proc.stdin.close()
                cancelled = True
                finish_by = min(finish_by, time.monotonic() + CLEANUP_SECONDS + 0.5)
            if time.monotonic() >= finish_by:
                raise TimeoutError("supervisor lost")
            time.sleep(0.01)
        result = _receive(proc)
        if result.stop is not Stop.COMPLETED:
            return result
        if cancelled or control.interrupted():
            return replace(result, stop=Stop.CANCELLED)
        if time.monotonic() >= deadline:
            return replace(result, stop=Stop.DEADLINE)
        return result
    finally:
        _close(proc, finish_by)


def run_fixture(
    domain: OperatorDomain,
    host: Installation,
    role: Role,
    fixture: Fixture,
    control: RunControl = RunControl(),
) -> Observation:
    """Acquire before setup. Busy raises AdmissionBusy. Uncertain cleanup quarantines.

    A successful observation covers one controlled fixture only. Use a private
    local operator domain shared by all caches. Never pass caller-provided
    installations, executables or path grants.
    """
    if type(role) is not Role or type(fixture) is not Fixture:
        raise ValueError("unknown probe")
    end = control.end()
    if sys.platform != "linux":
        return Observation(Stop.UNAVAILABLE)
    try:
        with domain.reserve_host() as fd:
            if control.interrupted():
                return Observation(Stop.CANCELLED)
            if time.monotonic() >= end:
                return Observation(Stop.DEADLINE)
            proc = _supervisor(host, role, fixture, end, fd)
            if proc is None:
                return Observation(Stop.UNAVAILABLE)
            return _watch(proc, end, control)
    except AdmissionUnavailable:
        return Observation(Stop.UNAVAILABLE)
    except (OSError, ValueError, TypeError):
        return Observation(Stop.QUARANTINED)
