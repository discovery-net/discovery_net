"""Enforce bounded output, deadlines, process-group cleanup and OS resource limits."""

from __future__ import annotations

import contextlib
import errno
import os
import selectors
import shutil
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

_resource: types.ModuleType | None
try:
    import resource as _resource_module
except ImportError:  # pragma: no cover - Windows
    _resource = None
else:
    _resource = _resource_module

STREAM_CHUNK_BYTES: Final = 64 * 1024
MAX_RETAINED_STREAM_BYTES: Final = 64 * 1024
DEFAULT_MAX_OUTPUT_BYTES: Final = 4 * 1024 * 1024
DEFAULT_MEMORY_MAX_BYTES: Final = 2 * 1024 * 1024 * 1024
DEFAULT_MAX_OLEAN_BYTES: Final = 64 * 1024 * 1024
DEFAULT_MAX_ARTIFACT_OLEAN_BYTES: Final = 128 * 1024 * 1024
DEFAULT_MAX_TMPFS_BYTES: Final = 256 * 1024 * 1024
DEFAULT_MAX_PIDS: Final = 64
DEFAULT_CHECKER_MAX_HEARTBEATS: Final = 200_000_000
_MACOS_RSS_POLL_INTERVAL_SECONDS: Final = 0.05


@dataclass(frozen=True, slots=True)
class BoundedProcessResult:
    """Outcome of one resource-bounded subprocess invocation."""

    returncode: int
    stdout: str
    stderr: str
    total_output_bytes: int
    timed_out: bool = False
    output_limit_exceeded: bool = False
    oom_killed: bool = False
    file_size_limit_exceeded: bool = False
    cpu_limit_exceeded: bool = False


class CgroupV2Scope:
    """Per-subprocess Linux cgroup v2 leaf directory enforcing memory and PID caps."""

    __slots__ = ("_leaf_dir", "_memory_max_bytes", "_pids_max")

    def __init__(
        self,
        *,
        cgroup_root: Path,
        memory_max_bytes: int,
        pids_max: int,
    ) -> None:
        self._leaf_dir = cgroup_root / f"dn_job_{os.getpid()}_{uuid.uuid4().hex[:12]}"
        self._memory_max_bytes = memory_max_bytes
        self._pids_max = pids_max

    @property
    def leaf_dir(self) -> Path:
        return self._leaf_dir

    def create(self) -> bool:
        """Create and configure the leaf cgroup; returns False if unavailable."""
        try:
            self._leaf_dir.mkdir(parents=False, exist_ok=False)
            self._write_optional("memory.max", str(self._memory_max_bytes))
            self._write_optional("memory.swap.max", "0")
            self._write_optional("memory.oom.group", "1")
            self._write_optional("pids.max", str(self._pids_max))
        except OSError:
            self.cleanup()
            return False
        return True

    def attach(self, pid: int) -> bool:
        """Move `pid` into this leaf cgroup."""
        try:
            (self._leaf_dir / "cgroup.procs").write_text(f"{pid}\n", encoding="ascii")
        except OSError:
            return False
        return True

    def oom_killed(self) -> bool:
        """Return True if kernel `memory.events` recorded an OOM kill in this cgroup."""
        events_path = self._leaf_dir / "memory.events"
        try:
            raw = events_path.read_text(encoding="ascii", errors="replace")
        except OSError:
            return False
        for line in raw.splitlines():
            key, _, raw_val = line.partition(" ")
            if key in {"oom_kill", "oom_group_kill"}:
                with contextlib.suppress(ValueError):
                    if int(raw_val.strip()) > 0:
                        return True
        return False

    def kill_all(self) -> None:
        """Terminate every process inside this leaf cgroup."""
        self._write_optional("cgroup.kill", "1")

    def cleanup(self) -> None:
        """Kill any remaining tasks and remove the leaf cgroup directory."""
        self.kill_all()
        if not self._leaf_dir.exists():
            return
        for _ in range(10):
            try:
                self._leaf_dir.rmdir()
                return
            except OSError as error:
                if error.errno not in {errno.EBUSY, errno.ENOTEMPTY}:
                    return
                time.sleep(0.01)

    def _write_optional(self, filename: str, content: str) -> None:
        path = self._leaf_dir / filename
        with contextlib.suppress(OSError):
            path.write_text(f"{content}\n", encoding="ascii")


def resolve_default_cgroup_root() -> Path | None:
    """Resolve an operator/CI-delegated cgroup v2 directory on Linux, if configured."""
    raw = os.environ.get("DISCOVERY_NET_CGROUP_ROOT", "").strip()
    if not raw:
        return None
    candidate = Path(raw)
    if candidate.is_dir():
        return candidate
    return None


def wrap_with_prlimit(
    args: tuple[str, ...],
    *,
    cpu_seconds: int,
    fsize_bytes: int,
) -> tuple[str, ...]:
    """Use Linux `prlimit` when available so child rlimits avoid Python `preexec_fn`."""
    if not sys.platform.startswith("linux"):
        return args
    prlimit_bin = shutil.which("prlimit")
    if prlimit_bin is None:
        return args
    return (
        prlimit_bin,
        f"--cpu={cpu_seconds}",
        f"--fsize={fsize_bytes}",
        "--core=0",
        "--",
        *args,
    )


def kill_process_group(proc: subprocess.Popen[bytes]) -> None:
    """Kill the subprocess and every descendant in its session/process group."""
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


def _set_rlimit_ceiling(res_mod: types.ModuleType, resource_kind: int, ceiling: int) -> None:
    soft, hard = res_mod.getrlimit(resource_kind)
    target = ceiling if hard == res_mod.RLIM_INFINITY else min(ceiling, hard)
    if soft == res_mod.RLIM_INFINITY or target < soft:
        res_mod.setrlimit(resource_kind, (target, hard))


def _macos_pgid_rss_bytes(pgid: int) -> int:
    """Return aggregate resident memory (bytes) for all processes in macOS process group `pgid`."""
    try:
        completed = subprocess.run(
            ("ps", "-o", "rss=", "-g", str(pgid)),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            check=False,
            timeout=1.0,
        )
    except (OSError, subprocess.SubprocessError):
        return 0
    if completed.returncode != 0:
        return 0
    total_kib = 0
    for line in completed.stdout.splitlines():
        token = line.strip()
        if not token:
            continue
        with contextlib.suppress(ValueError):
            total_kib += int(token)
    return total_kib * 1024


@dataclass(frozen=True, slots=True, kw_only=True)
class Limits:
    timeout_seconds: float = 60
    total_timeout_seconds: float = 300
    allow_unsandboxed: bool = False
    memory_max_bytes: int = DEFAULT_MEMORY_MAX_BYTES
    max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES
    max_olean_bytes: int = DEFAULT_MAX_OLEAN_BYTES
    max_artifact_olean_bytes: int = DEFAULT_MAX_ARTIFACT_OLEAN_BYTES
    max_tmpfs_bytes: int = DEFAULT_MAX_TMPFS_BYTES
    max_pids: int = DEFAULT_MAX_PIDS
    checker_max_heartbeats: int = DEFAULT_CHECKER_MAX_HEARTBEATS
    cgroup_root: Path | None = None

    def __post_init__(self) -> None:
        import math
        from dataclasses import fields

        if type(self.allow_unsandboxed) is not bool:
            raise TypeError("allow_unsandboxed must be a bool")
        for key in fields(self):
            value = getattr(self, key.name)
            if key.name.endswith("_seconds"):
                if type(value) not in (int, float) or value <= 0 or not math.isfinite(value):
                    raise ValueError(f"{key.name} must be a finite positive number")
            elif key.name not in ("allow_unsandboxed", "cgroup_root") and (
                type(value) is not int or value <= 0
            ):
                raise ValueError(f"{key.name} must be a positive integer")


def _preexec(cpu: int, size: int) -> Callable[[], None] | None:
    if _resource is None or os.name != "posix":
        return None
    resource = _resource

    def apply() -> None:
        _set_rlimit_ceiling(resource, resource.RLIMIT_CPU, cpu)
        _set_rlimit_ceiling(resource, resource.RLIMIT_FSIZE, size)
        _set_rlimit_ceiling(resource, resource.RLIMIT_CORE, 0)

    return apply


def _read(selector: selectors.BaseSelector, key: selectors.SelectorKey) -> int:
    try:
        chunk = os.read(key.fd, STREAM_CHUNK_BYTES)
    except BlockingIOError:
        return 0
    if not chunk:
        selector.unregister(key.fd)
    output: bytearray = key.data
    output.extend(chunk[: MAX_RETAINED_STREAM_BYTES - len(output)])
    return len(chunk)


def _collect(
    proc: subprocess.Popen[bytes], limits: Limits, deadline: float
) -> BoundedProcessResult:
    assert proc.stdout is not None and proc.stderr is not None
    out, err = bytearray(), bytearray()
    total, last_poll = 0, 0.0
    oom = False
    with selectors.DefaultSelector() as selector:
        for stream, buf in ((proc.stdout, out), (proc.stderr, err)):
            os.set_blocking(stream.fileno(), False)
            selector.register(stream, selectors.EVENT_READ, buf)
        while selector.get_map() or proc.poll() is None:
            now = time.monotonic()
            if now >= deadline or total > limits.max_output_bytes:
                break
            if sys.platform == "darwin" and now - last_poll >= _MACOS_RSS_POLL_INTERVAL_SECONDS:
                last_poll = now
                oom = _macos_pgid_rss_bytes(proc.pid) > limits.memory_max_bytes
                if oom:
                    break
            for key, _ in selector.select(min(deadline - now, _MACOS_RSS_POLL_INTERVAL_SECONDS)):
                total += _read(selector, key)
    code = proc.poll()
    return BoundedProcessResult(
        returncode=code if code is not None else -1,
        stdout=out.decode(errors="replace"),
        stderr=err.decode(errors="replace"),
        total_output_bytes=total,
        timed_out=time.monotonic() >= deadline,
        output_limit_exceeded=total > limits.max_output_bytes,
        oom_killed=oom,
        file_size_limit_exceeded=code in (-signal.SIGXFSZ, 128 + signal.SIGXFSZ),
        cpu_limit_exceeded=code in (-signal.SIGXCPU, 128 + signal.SIGXCPU),
    )


def _scope(limits: Limits) -> CgroupV2Scope | None:
    if limits.cgroup_root is None or not sys.platform.startswith("linux"):
        return None
    scope = CgroupV2Scope(
        cgroup_root=limits.cgroup_root,
        memory_max_bytes=limits.memory_max_bytes,
        pids_max=limits.max_pids,
    )
    if not scope.create():
        raise OSError("failed to create configured cgroup")
    return scope


def run_bounded_process(
    args: tuple[str, ...], cwd: Path, env: dict[str, str], limits: Limits, timeout: float
) -> BoundedProcessResult:
    """Drain both pipes without buffering their full contents, including after exit."""
    from dataclasses import replace
    from math import ceil

    cpu, size = max(1, ceil(timeout)), max(limits.max_olean_bytes, limits.max_tmpfs_bytes)
    command = wrap_with_prlimit(args, cpu_seconds=cpu, fsize_bytes=size)
    deadline = time.monotonic() + timeout
    with contextlib.ExitStack() as cleanup:
        scope = _scope(limits)
        if scope:
            cleanup.callback(scope.cleanup)
        proc = subprocess.Popen(
            command,
            cwd=cwd,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
            preexec_fn=_preexec(cpu, size) if args is command else None,
        )
        cleanup.enter_context(proc)
        cleanup.callback(kill_process_group, proc)
        if scope and not scope.attach(proc.pid):
            raise OSError("failed to attach process to configured cgroup")
        result = _collect(proc, limits, deadline)
        if scope and scope.oom_killed():
            return replace(result, oom_killed=True)
        return result
