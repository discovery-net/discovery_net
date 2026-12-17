"""Build platform-specific sandbox policies for Lean."""

from __future__ import annotations

import os
import shutil
import sys
import time
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Final

from .certificates import FailureKind, _UnverifiableError

_LINUX_BWRAP_SYSTEM_RO_PATHS: Final[tuple[str, ...]] = (
    "/usr",
    "/lib",
    "/lib64",
    "/lib32",
    "/bin",
    "/sbin",
    "/etc/ld.so.cache",
    "/etc/ld.so.conf",
    "/etc/ld.so.conf.d",
    "/etc/alternatives",
)


def _wrap_with_os_sandbox(
    args: tuple[str, ...],
    *,
    writable_dir: Path,
    ro_deps_dir: Path,
    sysroot: Path,
    library_paths: tuple[Path, ...] = (),
    allow_unsandboxed: bool = False,
) -> tuple[str, ...]:
    """Run untrusted Lean compilation in an OS sandbox (fail closed unless opted out)."""
    if sys.platform == "darwin" and shutil.which("sandbox-exec") is not None:
        profile = _macos_seatbelt_profile(
            writable_dir=writable_dir,
            ro_deps_dir=ro_deps_dir,
            sysroot=sysroot,
            library_paths=library_paths,
        )
        return ("sandbox-exec", "-p", profile, *args)
    if sys.platform.startswith("linux") and shutil.which("bwrap") is not None:
        bwrap_args: list[str] = [
            "bwrap",
            "--unshare-net",
            "--unshare-pid",
            "--unshare-ipc",
            "--unshare-uts",
            "--new-session",
            "--cap-drop",
            "ALL",
            "--die-with-parent",
            "--dev",
            "/dev",
            "--proc",
            "/proc",
            "--dir",
            "/tmp",
        ]
        for system_path in _LINUX_BWRAP_SYSTEM_RO_PATHS:
            if os.path.islink(system_path):
                bwrap_args.extend(("--symlink", os.readlink(system_path), system_path))
            elif os.path.exists(system_path):
                bwrap_args.extend(("--ro-bind", system_path, system_path))
        ro_deps_real = str(ro_deps_dir.resolve())
        writable_real = str(writable_dir.resolve())
        sysroot_real = str(sysroot.resolve())
        for library in library_paths:
            bwrap_args.extend(("--ro-bind", str(library), str(library)))
        bwrap_args.extend(
            (
                "--ro-bind",
                sysroot_real,
                sysroot_real,
                "--ro-bind",
                ro_deps_real,
                ro_deps_real,
                "--bind",
                writable_real,
                writable_real,
                "--remount-ro",
                "/",
                "--remount-ro",
                "/dev",
                "--",
                *args,
            )
        )
        return tuple(bwrap_args)
    if allow_unsandboxed:
        return args
    raise unavailable(
        "no OS sandbox available for untrusted Lean compilation "
        "(install bubblewrap 'bwrap' on Linux or sandbox-exec on macOS)"
    )


def _seatbelt_quote(path: Path) -> str:
    escaped = str(path).replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _macos_seatbelt_profile(
    *, writable_dir: Path, ro_deps_dir: Path, sysroot: Path, library_paths: tuple[Path, ...]
) -> str:
    # Deny-default Seatbelt profile restricting untrusted Lean elaboration:
    # - Denies network access
    # - Read access to the runtime, pinned libraries, upstream modules and work dir
    # - Allows writing ONLY inside `writable_dir` and `/dev/null`
    writable_real = writable_dir.resolve()
    readable = (sysroot.resolve(), *library_paths, ro_deps_dir.resolve(), writable_real)
    read_rules = " ".join(f"(subpath {_seatbelt_quote(path)})" for path in readable)
    return "\n".join(
        (
            "(version 1)",
            "(deny default)",
            '(import "bsd.sb")',
            "(deny network*)",
            "(allow process-exec)",
            "(deny process-fork)",
            f"(allow file-read* {read_rules})",
            f'(allow file-write* (subpath {_seatbelt_quote(writable_real)}) (literal "/dev/null"))',
        )
    )


def unavailable(message: str) -> _UnverifiableError:
    return _UnverifiableError(message, FailureKind.SANDBOX_UNAVAILABLE)


def scratch_root(cap: int, required: bool) -> Path | None:
    """Require a kernel-bounded tmpfs for Linux writable workspaces."""
    if not required or not sys.platform.startswith("linux"):
        return None
    root = Path(os.getenv("DISCOVERY_NET_SCRATCH", "/nonexistent")).resolve()
    mounts = Path("/proc/self/mountinfo").read_text().splitlines()
    if not any(m.split()[4] == str(root) and " - tmpfs " in m for m in mounts):
        raise unavailable("provide a dedicated DISCOVERY_NET_SCRATCH tmpfs")
    fs = os.statvfs(root)
    if fs.f_blocks <= 0 or fs.f_blocks * fs.f_frsize > cap:
        raise unavailable("scratch mount exceeds configured quota")
    return root


def _apply(group: Path, name: str, value: str) -> None:
    control = group / name
    control.write_text(value)
    if control.read_text().strip() != value:
        raise unavailable(f"ineffective {name}")


@contextmanager
def delegated(root: Path | None, memory: int, pids: int, required: bool) -> Iterator[Path | None]:
    """Own a fresh cgroup until all processes and their descendants have exited."""
    if not required or not sys.platform.startswith("linux"):
        yield None
        return
    base = (root or Path(os.getenv("DISCOVERY_NET_CGROUP_ROOT", "/nonexistent"))).resolve()
    if not base.is_relative_to("/sys/fs/cgroup") or not (base / "cgroup.controllers").is_file():
        raise unavailable("configure a delegated cgroup v2 root")
    group = base / ("check-" + uuid.uuid4().hex)
    try:
        group.mkdir()
        _apply(group, "pids.max", str(pids))
        _apply(group, "memory.max", str(memory))
        _apply(group, "memory.swap.max", "0")
        _apply(group, "cpu.max", "100000 100000")
        _apply(group, "memory.oom.group", "1")
        if not os.access(group / "cgroup.kill", os.W_OK):
            raise unavailable("cgroup.kill unavailable")
    except OSError as error:
        raise unavailable("cgroup setup failed") from error
    else:
        yield group
    finally:
        if group.exists():
            if (group / "cgroup.procs").read_text().strip():
                (group / "cgroup.kill").write_text("1")
            for _ in range(100):
                if not (group / "cgroup.procs").read_text().strip():
                    break
                time.sleep(0.005)
            group.rmdir()
