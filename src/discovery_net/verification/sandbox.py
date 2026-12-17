"""Build platform-specific sandbox policies for Lean."""

from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path
from typing import Final

from .certificates import _UnverifiableError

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
            "--tmpfs",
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
                "--",
                *args,
            )
        )
        return tuple(bwrap_args)
    if allow_unsandboxed:
        return args
    raise _UnverifiableError(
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
            "(allow process-exec process-fork)",
            f"(allow file-read* {read_rules})",
            f'(allow file-write* (subpath {_seatbelt_quote(writable_real)}) (literal "/dev/null"))',
        )
    )
