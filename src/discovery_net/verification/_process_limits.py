# Bounded subprocess execution, OS resource limits, and streaming `.olean` I/O.

from __future__ import annotations

import contextlib
import errno
import hashlib
import os
import selectors
import shutil
import signal
import stat
import subprocess
import sys
import time
import types
import uuid
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Final

_resource: types.ModuleType | None
try:
    import resource as _resource_module
except ImportError:  # pragma: no cover - Windows
    _resource = None
else:
    _resource = _resource_module

MAX_RETAINED_STREAM_BYTES: Final = 64 * 1024
DEFAULT_MAX_OUTPUT_BYTES: Final = 4 * 1024 * 1024
DEFAULT_MEMORY_MAX_BYTES: Final = 2 * 1024 * 1024 * 1024
DEFAULT_MAX_OLEAN_BYTES: Final = 64 * 1024 * 1024
DEFAULT_MAX_ARTIFACT_OLEAN_BYTES: Final = 128 * 1024 * 1024
DEFAULT_MAX_TMPFS_BYTES: Final = 256 * 1024 * 1024
DEFAULT_MAX_PIDS: Final = 64
DEFAULT_CHECKER_MAX_HEARTBEATS: Final = 200_000_000
MAX_CHECKER_RESPONSE_BYTES: Final = 1 * 1024 * 1024
STREAM_CHUNK_BYTES: Final = 64 * 1024
OLEAN_MAGIC_PREFIX: Final = b"olean"
_MACOS_RSS_POLL_INTERVAL_SECONDS: Final = 0.05


class FailureKind(StrEnum):
    """Structured classification for non-semantic/resource verification outcomes."""

    TIMEOUT = "timeout"
    OOM_KILL = "oom_kill"
    OUTPUT_LIMIT = "output_limit"
    FILE_SIZE_LIMIT = "file_size_limit"
    OLEAN_SIZE_LIMIT = "olean_size_limit"
    CLOSURE_LIMIT = "closure_limit"
    BUDGET_EXHAUSTED = "budget_exhausted"
    TOOLCHAIN_MISMATCH = "toolchain_mismatch"
    MATHLIB_UNAVAILABLE = "mathlib_unavailable"
    SANDBOX_UNAVAILABLE = "sandbox_unavailable"
    OPERATIONAL_ERROR = "operational_error"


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


def run_bounded_process(
    *,
    args: tuple[str, ...],
    cwd: Path,
    env: dict[str, str],
    timeout_seconds: float,
    cpu_limit_seconds: int,
    fsize_limit_bytes: int,
    max_output_bytes: int,
    memory_max_bytes: int,
    max_pids: int,
    cgroup_root: Path | None = None,
) -> BoundedProcessResult:
    """Execute a subprocess with bounded streaming I/O and hard OS resource limits."""
    effective_args = wrap_with_prlimit(
        args,
        cpu_seconds=cpu_limit_seconds,
        fsize_bytes=fsize_limit_bytes,
    )
    used_prlimit = effective_args is not args

    cgroup_scope: CgroupV2Scope | None = None
    if cgroup_root is not None and sys.platform.startswith("linux"):
        candidate = CgroupV2Scope(
            cgroup_root=cgroup_root,
            memory_max_bytes=memory_max_bytes,
            pids_max=max_pids,
        )
        if candidate.create():
            cgroup_scope = candidate

    preexec: object | None = None
    if _resource is not None and os.name == "posix" and not used_prlimit:
        res_mod = _resource

        def _apply_posix_limits() -> None:
            _set_rlimit_ceiling(res_mod, res_mod.RLIMIT_CPU, cpu_limit_seconds)
            _set_rlimit_ceiling(res_mod, res_mod.RLIMIT_FSIZE, fsize_limit_bytes)
            _set_rlimit_ceiling(res_mod, res_mod.RLIMIT_CORE, 0)

        preexec = _apply_posix_limits

    proc: subprocess.Popen[bytes] | None = None
    stdout_buf = bytearray()
    stderr_buf = bytearray()
    total_output_bytes = 0
    timed_out = False
    output_limit_exceeded = False
    oom_killed = False
    returncode = -1

    try:
        proc = subprocess.Popen(
            effective_args,
            cwd=cwd,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=(os.name == "posix"),
            preexec_fn=preexec if callable(preexec) else None,
        )
        if cgroup_scope is not None:
            cgroup_scope.attach(proc.pid)

        assert proc.stdout is not None
        assert proc.stderr is not None
        stdout_fd = proc.stdout.fileno()
        stderr_fd = proc.stderr.fileno()
        os.set_blocking(stdout_fd, False)
        os.set_blocking(stderr_fd, False)

        selector = selectors.DefaultSelector()
        try:
            selector.register(stdout_fd, selectors.EVENT_READ, data="stdout")
            selector.register(stderr_fd, selectors.EVENT_READ, data="stderr")
            deadline = time.monotonic() + timeout_seconds
            last_rss_check = 0.0
            check_macos_rss = sys.platform == "darwin" and memory_max_bytes > 0

            while selector.get_map():
                now = time.monotonic()
                remaining = deadline - now
                if remaining <= 0:
                    timed_out = True
                    break

                if check_macos_rss and (now - last_rss_check) >= _MACOS_RSS_POLL_INTERVAL_SECONDS:
                    last_rss_check = now
                    if _macos_pgid_rss_bytes(proc.pid) > memory_max_bytes:
                        oom_killed = True
                        break

                poll_timeout = min(remaining, _MACOS_RSS_POLL_INTERVAL_SECONDS)
                events = selector.select(timeout=poll_timeout)
                for key, _mask in events:
                    fd = int(key.fd)
                    try:
                        chunk = os.read(fd, STREAM_CHUNK_BYTES)
                    except BlockingIOError:
                        continue
                    except OSError:
                        chunk = b""

                    if not chunk:
                        selector.unregister(fd)
                        continue

                    total_output_bytes += len(chunk)
                    target_buf = stdout_buf if key.data == "stdout" else stderr_buf
                    remaining_keep = MAX_RETAINED_STREAM_BYTES - len(target_buf)
                    if remaining_keep > 0:
                        target_buf.extend(chunk[:remaining_keep])

                    if total_output_bytes > max_output_bytes:
                        output_limit_exceeded = True
                        break

                if output_limit_exceeded:
                    break

                if proc.poll() is not None and not events:
                    # Drain any residual bytes after exit before closing the loop.
                    for key in tuple(selector.get_map().values()):
                        fd = int(key.fd)
                        try:
                            chunk = os.read(fd, STREAM_CHUNK_BYTES)
                        except (BlockingIOError, OSError):
                            chunk = b""
                        if not chunk:
                            selector.unregister(fd)
                            continue
                        total_output_bytes += len(chunk)
                        target_buf = stdout_buf if key.data == "stdout" else stderr_buf
                        remaining_keep = MAX_RETAINED_STREAM_BYTES - len(target_buf)
                        if remaining_keep > 0:
                            target_buf.extend(chunk[:remaining_keep])
                        if total_output_bytes > max_output_bytes:
                            output_limit_exceeded = True
                            break
                    if output_limit_exceeded:
                        break
        finally:
            selector.close()

        if timed_out or output_limit_exceeded or oom_killed:
            if cgroup_scope is not None:
                cgroup_scope.kill_all()
            kill_process_group(proc)
            returncode = proc.returncode if proc.returncode is not None else -9
        else:
            remaining_wait = max(0.0, deadline - time.monotonic())
            try:
                returncode = proc.wait(timeout=remaining_wait)
            except subprocess.TimeoutExpired:
                timed_out = True
                if cgroup_scope is not None:
                    cgroup_scope.kill_all()
                kill_process_group(proc)
                returncode = proc.returncode if proc.returncode is not None else -9
    finally:
        if proc is not None:
            kill_process_group(proc)
            if proc.stdout is not None:
                with contextlib.suppress(OSError):
                    proc.stdout.close()
            if proc.stderr is not None:
                with contextlib.suppress(OSError):
                    proc.stderr.close()
        if cgroup_scope is not None:
            if not oom_killed:
                oom_killed = cgroup_scope.oom_killed()
            cgroup_scope.cleanup()

    sigxcpu = getattr(signal, "SIGXCPU", None)
    sigxfsz = getattr(signal, "SIGXFSZ", None)
    cpu_limit_exceeded = isinstance(sigxcpu, int) and returncode in {-sigxcpu, 128 + sigxcpu}
    file_size_limit_exceeded = isinstance(sigxfsz, int) and returncode in {-sigxfsz, 128 + sigxfsz}

    return BoundedProcessResult(
        returncode=returncode,
        stdout=stdout_buf.decode("utf-8", errors="replace"),
        stderr=stderr_buf.decode("utf-8", errors="replace"),
        total_output_bytes=total_output_bytes,
        timed_out=timed_out,
        output_limit_exceeded=output_limit_exceeded,
        oom_killed=oom_killed,
        file_size_limit_exceeded=file_size_limit_exceeded,
        cpu_limit_exceeded=cpu_limit_exceeded,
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


def stream_file_sha256(path: Path, *, max_bytes: int | None = None) -> tuple[str, int]:
    """Compute SHA-256 and byte length of `path` using bounded 64 KiB streaming reads."""
    digest = hashlib.sha256()
    total = 0
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(STREAM_CHUNK_BYTES)
            if not chunk:
                break
            total += len(chunk)
            if max_bytes is not None and total > max_bytes:
                raise OleanSizeLimitError(
                    f"file '{path.name}' exceeded maximum allowed size ({max_bytes} bytes)"
                )
            digest.update(chunk)
    return digest.hexdigest(), total


class OleanSizeLimitError(RuntimeError):
    """Raised when a compiled `.olean` or sidecar exceeds configured byte caps."""


class OleanIntegrityError(RuntimeError):
    """Raised when a compiled `.olean` fails regular-file, containment, or header checks."""


def stream_copy_regular_file_nofollow(
    src: Path,
    dst: Path,
    *,
    root_dir: Path,
    rel_path: str,
    max_file_bytes: int,
    require_olean_magic: bool = False,
) -> tuple[str, int]:
    """Stream-copy an untrusted regular file without following symlinks."""
    if src.is_symlink() or not src.is_file():
        raise OleanIntegrityError(f"Lean did not produce expected regular olean for '{rel_path}'")
    resolved_src = src.resolve()
    resolved_root = root_dir.resolve()
    if not resolved_src.is_relative_to(resolved_root):
        raise OleanIntegrityError(f"compiled olean for '{rel_path}' escaped output directory")

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(src, flags)
    except OSError as error:
        raise OleanIntegrityError(
            f"failed to open compiled olean for '{rel_path}': {error}"
        ) from error

    digest = hashlib.sha256()
    total_bytes = 0
    checked_header = not require_olean_magic
    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp_dst = dst.with_name(f".{dst.name}.tmp.{os.getpid()}")

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OleanIntegrityError(f"compiled olean for '{rel_path}' is not a regular file")
        if st.st_size > max_file_bytes:
            raise OleanSizeLimitError(
                f"compiled olean for '{rel_path}' ({st.st_size} bytes) exceeds limit "
                f"({max_file_bytes} bytes)"
            )
        with os.fdopen(fd, "rb") as reader:
            fd = -1
            with tmp_dst.open("wb") as writer:
                while True:
                    chunk = reader.read(STREAM_CHUNK_BYTES)
                    if not chunk:
                        break
                    if not checked_header:
                        if not chunk.startswith(OLEAN_MAGIC_PREFIX):
                            raise OleanIntegrityError(
                                f"compiled olean for '{rel_path}' has invalid olean magic header"
                            )
                        checked_header = True
                    total_bytes += len(chunk)
                    if total_bytes > max_file_bytes:
                        raise OleanSizeLimitError(
                            f"compiled olean for '{rel_path}' exceeded limit "
                            f"({max_file_bytes} bytes)"
                        )
                    digest.update(chunk)
                    writer.write(chunk)
        if require_olean_magic and not checked_header:
            raise OleanIntegrityError(
                f"compiled olean for '{rel_path}' is empty or missing olean magic header"
            )
        os.replace(tmp_dst, dst)
    except Exception:
        with contextlib.suppress(OSError):
            tmp_dst.unlink(missing_ok=True)
        raise
    finally:
        if fd >= 0:
            os.close(fd)

    return digest.hexdigest(), total_bytes


def read_bounded_text(path: Path, *, max_bytes: int = MAX_CHECKER_RESPONSE_BYTES) -> str:
    """Read at most `max_bytes` UTF-8 bytes from a regular file."""
    with path.open("rb") as handle:
        data = handle.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise OleanSizeLimitError(
            f"response file '{path.name}' exceeded maximum size ({max_bytes} bytes)"
        )
    return data.decode("utf-8", errors="replace")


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
