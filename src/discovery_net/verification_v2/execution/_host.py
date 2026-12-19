"""Linux controls and grants for a single bounded probe in a delegated installation."""

import hashlib
import os
import stat
import time
from collections.abc import Iterator
from contextlib import ExitStack, suppress
from dataclasses import dataclass
from pathlib import Path

from .policy import (
    BWRAP,
    CPU_USEC,
    INODES,
    MEMORY,
    MIB,
    PIDS,
    SCRATCH_BYTES,
    Fixture,
    Installation,
    Role,
    Stop,
)

_CONTROLS = {
    "memory.max": str(MEMORY),
    "memory.swap.max": "0",
    "memory.oom.group": "1",
    "pids.max": str(PIDS),
    "cpu.max": "50000 100000",
}


def _mount_table() -> Iterator[tuple[str, Path, str, str]]:
    with Path("/proc/self/mountinfo").open(encoding="ascii", errors="replace") as mounts:
        for line in mounts:
            fields, _, fs = line.partition(" - ")
            root, mount, options = fields.split()[3:6]
            yield root, Path(mount), options, fs.split()[0]


def _mounts(host: Installation) -> None:
    """Require a dedicated quota for all writable paths and the actual v2 hierarchy."""
    cgroup_type = ""
    depth = -1
    scratch_ok = False
    for root, point, options, fs in _mount_table():
        if host.delegation.is_relative_to(point) and len(point.parts) >= depth:
            cgroup_type, depth = fs, len(point.parts)
        if point == host.scratch:
            scratch_ok = (
                root == "/"
                and fs == "tmpfs"
                and {"nodev", "noexec", "nosuid", "rw"} <= set(options.split(","))
            )
        elif point.is_relative_to(host.scratch):
            raise OSError("unexpected nested mount")
    if not scratch_ok or cgroup_type != "cgroup2":
        raise OSError("required Linux mounts unavailable")


def _workspace(root: Path) -> None:
    info = root.stat()
    quota = os.statvfs(root)
    if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise OSError("private workspace required")
    if not (0 < quota.f_blocks * quota.f_frsize <= SCRATCH_BYTES and 0 < quota.f_files <= INODES):
        raise OSError("finite aggregate byte and inode quotas required")
    with os.scandir(root) as files:
        if next(files, None) is not None:
            raise OSError("workspace is occupied")


def preflight(host: Installation) -> None:
    for path in (host.scratch, host.delegation, host.probe):
        if path.resolve(strict=True) != path:
            raise OSError("absolute canonical provisioning paths required")
    _mounts(host)
    _workspace(host.scratch)
    bwrap = Path(BWRAP).stat(follow_symlinks=False)
    if not stat.S_ISREG(bwrap.st_mode) or bwrap.st_uid != 0 or bwrap.st_mode & 0o6022:
        raise OSError("expected a non-setuid, system-owned Bubblewrap")
    probe = host.probe.stat()
    if (
        not stat.S_ISREG(probe.st_mode)
        or probe.st_mode & 0o6022
        or probe.st_uid not in {0, os.geteuid()}
        or probe.st_size > 4 * MIB
    ):
        raise OSError("invalid fixture executable")
    with host.probe.open("rb") as fp:
        if hashlib.sha256(fp.read(4 * MIB + 1)).hexdigest() != host.probe_sha256:
            raise OSError("wrong fixture executable")


@dataclass(frozen=True, slots=True)
class Usage:
    cpu_usec: int
    stop: Stop | None


def _fields(path: Path) -> dict[str, int]:
    return {key: int(n) for key, n in (row.split() for row in path.read_text().splitlines())}


@dataclass(frozen=True, slots=True)
class Group:
    path: Path

    def configure(self) -> None:
        for name, value in _CONTROLS.items():
            control = self.path / name
            control.write_text(value)
            if control.read_text().strip() != value:
                raise OSError(f"cannot enforce {name}")
        # Prove kill is usable before putting anything in this newly created group.
        self.kill()
        if not self.empty() or self.usage().stop:
            raise OSError("fresh cgroup unavailable")

    def place(self, pid: int) -> None:
        members = self.path / "cgroup.procs"
        members.write_text(str(pid))
        if members.read_text().split() != [str(pid)]:
            raise OSError("cannot confirm placement")

    def usage(self) -> Usage:
        cpu = _fields(self.path / "cpu.stat")["usage_usec"]
        memory = _fields(self.path / "memory.events")
        pids = _fields(self.path / "pids.events")
        if memory["max"] or memory["oom_kill"]:
            return Usage(cpu, Stop.MEMORY)
        if pids["max"]:
            return Usage(cpu, Stop.PIDS)
        return Usage(cpu, Stop.CPU if cpu >= CPU_USEC else None)

    def kill(self) -> None:
        (self.path / "cgroup.kill").write_text("1")

    def empty(self) -> bool:
        return _fields(self.path / "cgroup.events")["populated"] == 0


def stage(root: Path) -> None:
    """The entire writable tree, including test inputs and staging, shares one quota."""
    for name in ("source", "target", "private-store"):
        (root / name).write_text(name)
    for name in ("work", "work/home", "work/tmp", "work/out"):
        (root / name).mkdir(mode=0o700)


_ISOLATION = (
    "--unshare-user",
    "--disable-userns",
    "--unshare-pid",
    "--unshare-ipc",
    "--unshare-net",
    "--unshare-uts",
    "--die-with-parent",
    "--new-session",
    "--cap-drop",
    "ALL",
)


def command(host: Installation, role: Role, fixture: Fixture) -> tuple[str, ...]:
    root = host.scratch / "job"
    name = "source" if role is Role.COMPILER else "target"
    return (
        BWRAP,
        *_ISOLATION,
        "--clearenv",
        "--setenv",
        "HOME",
        "/work/home",
        "--setenv",
        "TMPDIR",
        "/work/tmp",
        "--ro-bind",
        str(host.probe),
        "/probe",
        "--ro-bind",
        str(root / name),
        "/" + name,
        "--bind",
        str(root / "work"),
        "/work",
        "--chdir",
        "/work",
        "--remount-ro",
        "/",
        "--",
        "/probe",
        name,
        fixture.value,
        str(root / "private-store"),
    )


def _directory(parent: int, name: str) -> int:
    return os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)


def _receipt(out: int) -> Stop:
    with os.scandir(out) as files:
        entry = next(files, None)
        if entry is None or entry.name != "receipt" or next(files, None) is not None:
            return Stop.INVALID
    info = entry.stat(follow_symlinks=False)
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_nlink != 1
        or info.st_uid != os.geteuid()
        or info.st_dev != os.fstat(out).st_dev
        or info.st_size != 2
    ):
        return Stop.INVALID
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
    fd = os.open(entry.name, flags, dir_fd=out)
    try:
        if not os.path.samestat(info, os.fstat(fd)):
            return Stop.INVALID
        return Stop.COMPLETED if os.read(fd, 3) == b"ok" else Stop.INVALID
    finally:
        os.close(fd)


def collect(root: Path) -> Stop:
    """Only after verified quiescence. No links, blocking opens, or arbitrary reads."""
    with suppress(OSError), ExitStack() as stack:
        directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        stack.callback(os.close, directory)
        for name in ("work", "out"):
            directory = _directory(directory, name)
            stack.callback(os.close, directory)
        return _receipt(directory)
    return Stop.INVALID


def _clear(directory: int, depth: int, deadline: float) -> None:
    """Reject unexpected nesting. Never follow a renamed output directory."""
    with os.scandir(directory) as files:
        for entry in files:
            if time.monotonic() >= deadline:
                raise TimeoutError
            if not entry.is_dir(follow_symlinks=False):
                os.unlink(entry.name, dir_fd=directory)
                continue
            if not depth:
                raise OSError("unexpected workspace depth")
            child = _directory(directory, entry.name)
            try:
                _clear(child, depth - 1, deadline)
            finally:
                os.close(child)
            os.rmdir(entry.name, dir_fd=directory)


def discard(root: Path, deadline: float) -> None:
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        _clear(fd, 2, deadline)
    finally:
        os.close(fd)
    root.rmdir()
