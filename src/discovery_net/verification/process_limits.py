"""Limit subprocesses, account for both pipes and reap each process group."""

from __future__ import annotations

import contextlib
import math
import os
import selectors
import signal
import subprocess
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass, fields
from pathlib import Path

from .certificates import FailureKind as Kind
from .certificates import _UnverifiableError as Incomplete
from .sandbox import delegated, unavailable


@dataclass(frozen=True, slots=True)
class Limits:
    """Hard Linux limits. macOS is for supervised development only."""

    memory_max_bytes: int = 2 << 30
    max_output_bytes: int = 4 << 20
    max_olean_bytes: int = 64 << 20
    max_artifact_olean_bytes: int = 128 << 20
    max_tmpfs_bytes: int = 128 << 20
    max_pids: int = 64
    checker_max_heartbeats: int = 200_000_000
    cgroup_root: Path | None = None
    max_nodes: int = 512
    source_bytes: int = 16 << 20
    response_bytes: int = 128 << 10

    def __post_init__(self) -> None:
        for field in fields(self):
            value = getattr(self, field.name)
            if field.name != "cgroup_root" and (type(value) is not int or not 0 < value < 2**63):
                raise ValueError(f"{field.name} must be a positive integer below 2^63")


def deadline_for(
    overall: float, seconds: float, clock: Callable[[], float] = time.monotonic
) -> float:
    """Clip the attempt deadline without changing the requested limit."""
    now = clock()
    if now >= overall:
        raise Incomplete("overall verification time budget exhausted", Kind.BUDGET_EXHAUSTED)
    return min(overall, now + seconds)


def _read(proc: subprocess.Popen[bytes], end: float, cap: int, label: str) -> bytes:
    total = 0
    retained = bytearray()
    with selectors.DefaultSelector() as sel:
        for stream in (proc.stdout, proc.stderr):
            assert stream
            sel.register(stream, selectors.EVENT_READ)
        while sel.get_map() or proc.poll() is None:
            remaining = end - time.monotonic()
            if remaining <= 0:
                raise Incomplete(f"Lean process timed out while {label}", Kind.TIMEOUT)
            for key, _ in sel.select(min(remaining, 0.05)):
                data = os.read(key.fd, 65536)
                if not data:
                    sel.unregister(key.fd)
                    continue
                total += len(data)
                if total > cap:
                    raise Incomplete(f"output limit while {label}", Kind.OUTPUT_LIMIT)
                retained.extend(data[: 65536 - len(retained)])
    return bytes(retained)


def _terminate(proc: subprocess.Popen[bytes]) -> None:
    with contextlib.suppress(ProcessLookupError):
        os.killpg(proc.pid, signal.SIGKILL)
    proc.wait()
    for pipe in (proc.stdout, proc.stderr):
        if pipe:
            pipe.close()


def _check_exit(code: int, group: Path | None, label: str) -> None:
    if group:
        events = dict(line.split() for line in (group / "memory.events").read_text().splitlines())
        if int(events["oom_kill"]):
            raise Incomplete(f"memory exhausted while {label}", Kind.OOM_KILL)
        if (group / "pids.events").read_text().strip() != "max 0":
            raise Incomplete(f"task limit while {label}")
    if code in (125, 126, 127):
        raise unavailable("failed to launch isolated process")
    if code in (-signal.SIGXFSZ, 128 + signal.SIGXFSZ):
        raise Incomplete(f"file limit while {label}", Kind.FILE_SIZE_LIMIT)
    if code < 0 or code >= 128:
        raise Incomplete(f"process terminated while {label}", Kind.TIMEOUT)


def run(
    args: tuple[str, ...],
    cwd: Path,
    env: dict[str, str],
    label: str,
    end: float,
    limits: Limits,
    *,
    isolated: bool = False,
) -> tuple[int, bytes]:
    """Return exit status and a bounded diagnostic. Never inherit standard input."""
    with delegated(limits.cgroup_root, limits.memory_max_bytes, limits.max_pids, isolated) as group:
        remaining = end - time.monotonic()
        if remaining <= 0:
            raise Incomplete("overall verification time budget exhausted", Kind.BUDGET_EXHAUSTED)
        cmd = (
            sys.executable,
            "-I",
            "-S",
            str(Path(__file__).with_name("_launch.py")),
            str(group or ""),
            str(math.ceil(remaining)),
            str(limits.max_olean_bytes),
            *args,
        )
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            cwd=cwd,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
        try:
            output = _read(proc, end, limits.max_output_bytes, label)
            _check_exit(proc.returncode, group, label)
            return proc.returncode, output
        finally:
            _terminate(proc)
