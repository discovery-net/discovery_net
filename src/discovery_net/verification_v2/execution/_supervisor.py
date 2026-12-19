"""Dedicated child subreaper. Lives outside the job group, even on caller loss."""

import ctypes
import json
import os
import selectors
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import IO

from ._host import Group, Usage, collect, command, discard, preflight, stage
from .policy import (
    CLEANUP_SECONDS,
    FILE_BYTES,
    OUTPUT_BYTES,
    RESPONSE_BYTES,
    RETAIN_BYTES,
    Fixture,
    Installation,
    Observation,
    Role,
    Stop,
)

_ERRORS = (OSError, ValueError, KeyError, subprocess.SubprocessError)
_PR_SET_CHILD_SUBREAPER = 36


class _Unreconciled(RuntimeError):
    """It is unsafe to touch outputs or release the host reservation."""


@dataclass(slots=True)
class _Job:
    host: Installation
    role: Role
    fixture: Fixture
    owner: int
    deadline: float
    cleanup: float = 0

    def interrupted(self) -> Stop | None:
        if time.monotonic() >= self.deadline:
            return Stop.DEADLINE
        try:
            os.read(0, 1)  # Any cancellation byte or EOF means stop.
        except BlockingIOError:
            if self.owner == os.getppid():
                return None
        return Stop.CANCELLED

    def cleanup_deadline(self) -> float:
        if not self.cleanup:
            self.cleanup = time.monotonic() + CLEANUP_SECONDS
        return self.cleanup


@dataclass(slots=True)
class _Capture:
    total: int = 0
    stdout: bytes = b""
    stderr: bytes = b""

    def drain(self, selector: selectors.BaseSelector) -> None:
        for key, _ in selector.select(0.01):
            chunk = os.read(key.fd, 16 * 1024)
            if not chunk:
                selector.unregister(key.fd)
                continue
            self.total += len(chunk)
            if key.data == "stdout":
                self.stdout += chunk[: RETAIN_BYTES - len(self.stdout)]
            else:
                self.stderr += chunk[: RETAIN_BYTES - len(self.stderr)]

    def report(self, stop: Stop, usage: Usage) -> Observation:
        return Observation(usage.stop or stop, usage.cpu_usec, self.total, self.stdout, self.stderr)


def _drain(
    proc: subprocess.Popen[bytes], group: Group, job: _Job, capture: _Capture
) -> Stop | None:
    with selectors.DefaultSelector() as selector:
        assert proc.stdout is not None and proc.stderr is not None
        selector.register(proc.stdout, selectors.EVENT_READ, "stdout")
        selector.register(proc.stderr, selectors.EVENT_READ, "stderr")
        return _read_streams(selector, proc, group, job, capture)


def _read_streams(
    selector: selectors.BaseSelector,
    proc: subprocess.Popen[bytes],
    group: Group,
    job: _Job,
    capture: _Capture,
) -> Stop | None:
    while selector.get_map() or proc.poll() is None:
        if stop := job.interrupted() or group.usage().stop:
            return stop
        capture.drain(selector)
        if capture.total > OUTPUT_BYTES:
            return Stop.OUTPUT
    return job.interrupted()


def _monitor(proc: subprocess.Popen[bytes], group: Group, job: _Job, capture: _Capture) -> Stop:
    if stop := _drain(proc, group, job, capture):
        return stop
    # These are controlled fixture diagnostics only. No child status grants trust.
    return {
        0: Stop.COMPLETED,
        40: Stop.FILE,
        41: Stop.SPACE,
        42: Stop.INODES,
    }.get(proc.wait(), Stop.UNAVAILABLE)


def _close_pipes(proc: subprocess.Popen[bytes]) -> None:
    for pipe in (proc.stdin, proc.stdout, proc.stderr):
        if pipe is not None:
            pipe.close()


def _no_children() -> bool:
    try:
        while os.waitpid(-1, os.WNOHANG)[0]:
            pass
    except ChildProcessError:
        return True
    return False


def _reap(proc: subprocess.Popen[bytes], group: Group, deadline: float) -> Usage:
    try:
        group.kill()
    finally:
        proc.kill()  # Also cover failure before placement.
        _close_pipes(proc)
        proc.wait(timeout=max(0.0, deadline - time.monotonic()))
    while time.monotonic() < deadline:
        if _no_children() and group.empty():
            return group.usage()
        time.sleep(0.005)
    raise TimeoutError("unreconciled job tree")


def _release(pipe: IO[bytes], job: _Job) -> Stop | None:
    if stop := job.interrupted():
        return stop
    pipe.write(b"1")
    pipe.close()
    return None


def _run(job: _Job, group: Group) -> Observation:
    gate = str(Path(__file__).with_name("_gate.py"))
    args = command(job.host, job.role, job.fixture)
    capture = _Capture()
    proc = subprocess.Popen(
        (sys.executable, "-I", "-S", "-B", gate, str(FILE_BYTES), *args),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd="/",
        env={},
        close_fds=True,
    )
    try:
        assert proc.stdin is not None
        group.place(proc.pid)
        stop = _release(proc.stdin, job) or _monitor(proc, group, job, capture)
    finally:
        try:
            usage = _reap(proc, group, job.cleanup_deadline())
        except _ERRORS as error:
            raise _Unreconciled from error
    if stop is Stop.COMPLETED and not usage.stop:
        stop = job.interrupted() or collect(job.host.scratch / "job")
    return capture.report(stop, usage)


def _execute(job: _Job) -> Observation:
    preflight(job.host)
    if stop := job.interrupted():
        return Observation(stop)
    group = Group(job.host.delegation / "v2-fixture")
    root = job.host.scratch / "job"
    group.path.mkdir()
    staged = False
    try:
        group.configure()
        root.mkdir(mode=0o700)
        staged = True
        stage(root)
        observation = _run(job, group)
    except _ERRORS:
        observation = Observation(Stop.UNAVAILABLE)
    # On uncertain reaping, _Unreconciled bypasses collection and destruction.
    try:
        if staged:
            discard(root, job.cleanup_deadline())
        group.path.rmdir()
        if time.monotonic() >= job.cleanup_deadline():
            raise TimeoutError
    except _ERRORS as error:
        raise _Unreconciled from error
    return observation


def _main() -> Observation:
    _, owner, deadline, role, fixture, delegation, scratch, probe, digest = sys.argv
    host = Installation(Path(delegation), Path(scratch), Path(probe), digest)
    job = _Job(host, Role(role), Fixture(fixture), int(owner), float(deadline))
    os.set_blocking(0, False)
    if ctypes.CDLL(None).prctl(_PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) != 0:
        return Observation(Stop.UNAVAILABLE)
    try:
        return _execute(job)
    except _ERRORS:
        return Observation(Stop.UNAVAILABLE)
    except _Unreconciled:
        return Observation(Stop.QUARANTINED)


def _send(result: Observation) -> None:
    # Never put more than one atomic pipe write between the owner and a clean exit.
    data = [
        result.stop,
        result.cpu_usec,
        result.total_output,
        result.stdout.hex(),
        result.stderr.hex(),
    ]
    raw = json.dumps(data).encode("ascii")
    if len(raw) > min(RESPONSE_BYTES, os.fpathconf(1, "PC_PIPE_BUF")):
        raise OSError("oversized supervisor response")
    if os.write(1, raw) != len(raw):
        raise OSError("incomplete supervisor response")


if __name__ == "__main__":
    _send(_main())
