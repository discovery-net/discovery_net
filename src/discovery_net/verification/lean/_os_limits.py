"""POSIX resource limits, Linux cgroup v2 scopes, and macOS RSS inspection.

Provides stdlib-only OS limit primitives used by ``_exec`` and ``_sandbox``
without importing any Lean, filesystem-staging, or runner modules.
"""

import contextlib
import errno
import logging
import os
import signal
import subprocess
import sys
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from ._paths import sanitize_log_detail

if sys.platform != "win32":
    import resource

DEFAULT_MAX_OPEN_FILES: Final[int] = 1024

_LOGGER: Final[logging.Logger] = logging.getLogger(__name__)
_CGROUP_RMDIR_RETRIES: Final[int] = 50
_CGROUP_RMDIR_SLEEP_SECONDS: Final[float] = 0.02
_PS_TIMEOUT_SECONDS: Final[float] = 1.0
_DEFAULT_MAX_WRITE_ENTRIES: Final[int] = 4096
_O_WRONLY_NO_CREAT: Final[int] = os.O_WRONLY
_O_DIRECTORY: Final[int] = getattr(os, "O_DIRECTORY", 0)
_O_NOFOLLOW: Final[int] = getattr(os, "O_NOFOLLOW", 0)
# Bash 3.2 on macOS uses 1024-byte blocks for `ulimit -f` and requires lowering
# soft before hard; each limit is clamped so inherited ceilings are never raised.
_MACOS_ULIMIT_SCRIPT: Final[str] = (
    "_set_both() { "
    '_fl="$1"; _lim="$2"; _cs=$(ulimit -S"$_fl"); _ch=$(ulimit -H"$_fl"); '
    'if [ "$_cs" = unlimited ] || [ "$_lim" -lt "$_cs" ]; then '
    'ulimit -S"$_fl" "$_lim" || exit 1; fi; '
    'if [ "$_ch" = unlimited ] || [ "$_lim" -lt "$_ch" ]; then '
    'ulimit -H"$_fl" "$_lim" || exit 1; fi; '
    "}; "
    "_set_both c 0; "
    '_set_both f "$1"; '
    '_set_both n "$4"; '
    '_cs=$(ulimit -St); _ch=$(ulimit -Ht); _st="$2"; _ht="$3"; '
    'if [ "$_ch" != unlimited ] && [ "$_ht" -gt "$_ch" ]; then _ht="$_ch"; fi; '
    'if [ "$_st" -gt "$_ht" ]; then _st="$_ht"; fi; '
    'if [ "$_cs" = unlimited ] || [ "$_st" -lt "$_cs" ]; then ulimit -St "$_st" || exit 1; fi; '
    'if [ "$_ch" = unlimited ] || [ "$_ht" -lt "$_ch" ]; then ulimit -Ht "$_ht" || exit 1; fi; '
    'shift 4; exec "$@"'
)


@dataclass(frozen=True, slots=True)
class _RlimitBounds:
    """CPU, file-size, and open-file ceilings applied without raising inherited limits."""

    cpu_seconds: int
    fsize_bytes: int
    nofile: int = DEFAULT_MAX_OPEN_FILES


class _CgroupV2Scope:
    """Per-subprocess Linux cgroup v2 leaf directory enforcing memory and PID caps.

    Call ``create()`` before spawning; it fails closed if ``memory.max`` or
    ``pids.max`` cannot be written. Call ``cleanup()`` in a ``finally`` block
    to terminate remaining tasks and remove the leaf directory.
    """

    __slots__ = ("_leaf_dir", "_memory_max_bytes", "_pids_max")

    def __init__(self, *, cgroup_root: Path, memory_max_bytes: int, pids_max: int) -> None:
        self._leaf_dir = cgroup_root / f"dn_v2_{os.getpid()}_{uuid.uuid4().hex[:12]}"
        self._memory_max_bytes = memory_max_bytes
        self._pids_max = pids_max

    @property
    def leaf_dir(self) -> Path:
        """Returns the leaf cgroup directory path managed by this scope."""
        return self._leaf_dir

    def create(self) -> bool:
        """Creates the leaf directory and writes required memory and PID caps."""
        try:
            self._leaf_dir.mkdir(parents=False, exist_ok=False)
        except (OSError, ValueError):
            return False
        try:
            self._write_required("memory.max", str(self._memory_max_bytes))
            self._write_required("pids.max", str(self._pids_max))
        except OSError:
            self.cleanup()
            return False
        self._write_optional("memory.swap.max", "0")
        self._write_optional("memory.oom.group", "1")
        return True

    def attach(self, pid: int) -> bool:
        """Moves ``pid`` into this leaf cgroup, returning ``False`` on ``OSError``."""
        try:
            (self._leaf_dir / "cgroup.procs").write_text(f"{pid}\n", encoding="ascii")
        except OSError:
            return False
        return True

    def oom_killed(self) -> bool:
        """Returns whether kernel ``memory.events`` recorded an OOM kill."""
        try:
            raw = (self._leaf_dir / "memory.events").read_text(encoding="ascii", errors="replace")
        except OSError:
            return False
        for line in raw.splitlines():
            key, _, raw_val = line.partition(" ")
            token = raw_val.strip()
            if (
                key in {"oom_kill", "oom_group_kill"}
                and token.isascii()
                and token.isdigit()
                and int(token) > 0
            ):
                return True
        return False

    def kill_all(self) -> None:
        """Terminates every process inside this leaf cgroup."""
        kill_path = self._leaf_dir / "cgroup.kill"
        try:
            fd = os.open(kill_path, _O_WRONLY_NO_CREAT)
        except OSError:
            self._kill_procs_fallback()
            return
        try:
            os.write(fd, b"1\n")
        except OSError:
            self._kill_procs_fallback()
        finally:
            os.close(fd)

    def cleanup(self) -> None:
        """Kills remaining tasks and removes the leaf cgroup directory."""
        self.kill_all()
        if not self._leaf_dir.exists():
            return
        for _ in range(_CGROUP_RMDIR_RETRIES):
            if _rmdir_once(self._leaf_dir):
                return
            self.kill_all()
            time.sleep(_CGROUP_RMDIR_SLEEP_SECONDS)

    def _kill_procs_fallback(self) -> None:
        if os.name != "posix":
            return
        try:
            raw = (self._leaf_dir / "cgroup.procs").read_text(encoding="ascii", errors="replace")
        except OSError:
            return
        for line in raw.splitlines():
            token = line.strip()
            if not token:
                continue
            with contextlib.suppress(ValueError, ProcessLookupError, PermissionError, OSError):
                os.kill(int(token), signal.SIGKILL)

    def _write_required(self, filename: str, content: str) -> None:
        (self._leaf_dir / filename).write_text(f"{content}\n", encoding="ascii")

    def _write_optional(self, filename: str, content: str) -> None:
        with contextlib.suppress(OSError):
            (self._leaf_dir / filename).write_text(f"{content}\n", encoding="ascii")


def _rmdir_once(path: Path) -> bool:
    try:
        path.rmdir()
    except OSError as err:
        return err.errno != errno.EBUSY
    return True


def resolve_cgroup_root(configured: Path | None) -> Path | None:
    """Returns ``configured`` if set, else ``Path(DISCOVERY_NET_CGROUP_ROOT)`` if non-empty."""
    if configured is not None:
        return configured
    raw = os.environ.get("DISCOVERY_NET_CGROUP_ROOT", "").strip()
    return Path(raw) if raw else None


def _clamp_rlimit_pair(soft: int, hard: int, new_soft: int, new_hard: int) -> tuple[int, int]:
    inf = resource.RLIM_INFINITY
    target_hard = new_hard if hard == inf else min(new_hard, hard)
    target_soft = new_soft if soft == inf else min(new_soft, soft)
    return min(target_soft, target_hard), target_hard


def apply_linux_prlimits(pid: int, bounds: _RlimitBounds) -> bool:
    """Lowers soft and hard CPU, file-size, open-file, and core limits on ``pid``."""
    if not sys.platform.startswith("linux"):
        return False
    prlimit_fn = getattr(resource, "prlimit", None)
    if not callable(prlimit_fn):
        return False
    caps = (
        (resource.RLIMIT_CPU, bounds.cpu_seconds, bounds.cpu_seconds + 1),
        (resource.RLIMIT_FSIZE, bounds.fsize_bytes, bounds.fsize_bytes),
        (resource.RLIMIT_NOFILE, bounds.nofile, bounds.nofile),
        (resource.RLIMIT_CORE, 0, 0),
    )
    try:
        for kind, new_soft, new_hard in caps:
            soft, hard = prlimit_fn(pid, kind)
            prlimit_fn(pid, kind, _clamp_rlimit_pair(soft, hard, new_soft, new_hard))
    except (OSError, ValueError):
        return False
    return True


def _format_rlimit_arg(soft: int, hard: int) -> str:
    return f"{soft}" if soft == hard else f"{soft}:{hard}"


def wrap_with_prlimit(
    args: tuple[str, ...], *, prlimit_binary: str, bounds: _RlimitBounds
) -> tuple[str, ...]:
    """Prepends ``prlimit`` CPU, file-size, open-file, and core-dump ceilings."""
    cpu_soft, cpu_hard = _clamp_rlimit_pair(
        *resource.getrlimit(resource.RLIMIT_CPU), bounds.cpu_seconds, bounds.cpu_seconds + 1
    )
    fsize_soft, fsize_hard = _clamp_rlimit_pair(
        *resource.getrlimit(resource.RLIMIT_FSIZE), bounds.fsize_bytes, bounds.fsize_bytes
    )
    nofile_soft, nofile_hard = _clamp_rlimit_pair(
        *resource.getrlimit(resource.RLIMIT_NOFILE), bounds.nofile, bounds.nofile
    )
    return (
        prlimit_binary,
        f"--cpu={cpu_soft}:{cpu_hard}",
        f"--fsize={_format_rlimit_arg(fsize_soft, fsize_hard)}",
        f"--nofile={_format_rlimit_arg(nofile_soft, nofile_hard)}",
        "--core=0",
        "--",
        *args,
    )


def wrap_with_macos_ulimit(args: tuple[str, ...], *, bounds: _RlimitBounds) -> tuple[str, ...]:
    """Wraps ``args`` with ``/bin/sh`` lowering hard+soft limits via ``posix_spawn``."""
    fsize_kib = max(1, (bounds.fsize_bytes + 1023) // 1024)
    return (
        "/bin/sh",
        "-c",
        _MACOS_ULIMIT_SCRIPT,
        "--",
        str(fsize_kib),
        str(bounds.cpu_seconds),
        str(bounds.cpu_seconds + 1),
        str(bounds.nofile),
        *args,
    )


@dataclass(slots=True)
class _DiskScanState:
    max_bytes: int
    max_entries: int
    bytes_used: int = 0
    entries: int = 0


def _entry_size_or_subdir(entry: os.DirEntry[str], parent: Path) -> int | Path | None:
    try:
        if entry.is_dir(follow_symlinks=False):
            return parent / entry.name
        if entry.is_file(follow_symlinks=False):
            return entry.stat(follow_symlinks=False).st_size
    except (FileNotFoundError, NotADirectoryError):
        return None
    return None


def _accumulate_entry(
    entry: os.DirEntry[str], parent: Path, state: _DiskScanState, subdirs: list[Path]
) -> bool:
    state.entries += 1
    item = _entry_size_or_subdir(entry, parent)
    if isinstance(item, Path):
        subdirs.append(item)
    elif item is not None:
        state.bytes_used += item
    return state.entries <= state.max_entries and state.bytes_used <= state.max_bytes


def _scan_dir_fd(path: Path, state: _DiskScanState, subdirs: list[Path]) -> bool:
    if os.scandir not in os.supports_fd:
        with os.scandir(path) as it:
            return all(_accumulate_entry(entry, path, state, subdirs) for entry in it)
    fd = os.open(path, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW)
    try:
        with os.scandir(fd) as it:
            return all(_accumulate_entry(entry, path, state, subdirs) for entry in it)
    finally:
        os.close(fd)


def _scan_dir_entries(path: Path, state: _DiskScanState) -> list[Path] | None:
    subdirs: list[Path] = []
    try:
        ok = _scan_dir_fd(path, state, subdirs)
    except FileNotFoundError:
        return subdirs
    except NotADirectoryError:
        # On macOS, O_DIRECTORY | O_NOFOLLOW raises ENOTDIR on symlinks; fail closed on symlinks.
        return None if path.is_symlink() else subdirs
    except OSError:
        # Fail closed on PermissionError (e.g. chmod 0o000), ELOOP, or other I/O failures.
        return None
    return subdirs if ok else None


def disk_quota_exceeded(
    dirs: tuple[Path, ...], *, max_bytes: int, max_entries: int = _DEFAULT_MAX_WRITE_ENTRIES
) -> bool:
    """Returns whether aggregate host bytes or entry count across ``dirs`` exceeds limits."""
    stack = list(dirs)
    state = _DiskScanState(max_bytes=max_bytes, max_entries=max_entries)
    while stack:
        subdirs = _scan_dir_entries(stack.pop(), state)
        if subdirs is None:
            return True
        stack.extend(subdirs)
    return False


def macos_pgid_rss_bytes(pgid: int) -> int | None:
    """Returns aggregate resident memory in bytes for macOS process group ``pgid``.

    Returns ``0`` when the process group has exited cleanly, and ``None`` when
    ``/bin/ps`` fails or times out so the caller can enforce per-subprocess
    fail-closed error ceilings without global state.
    """
    try:
        completed = subprocess.run(
            ("/bin/ps", "-o", "rss=", "-g", str(pgid)),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            check=False,
            timeout=_PS_TIMEOUT_SECONDS,
        )
    except (OSError, subprocess.SubprocessError) as err:
        detail = sanitize_log_detail(str(err) or type(err).__name__)
        _LOGGER.warning("macOS RSS probe error for pgid %d: %s", pgid, detail)
        return None
    if completed.returncode != 0:
        stderr = completed.stderr.strip()
        if completed.returncode == 1 and not stderr:
            return 0
        detail = sanitize_log_detail(f"ps exited {completed.returncode}: {stderr or 'unknown'}")
        _LOGGER.warning("macOS RSS probe error for pgid %d: %s", pgid, detail)
        return None
    total_kib = 0
    for line in completed.stdout.splitlines():
        token = line.strip()
        if not token:
            continue
        with contextlib.suppress(ValueError):
            total_kib += int(token)
    return total_kib * 1024
