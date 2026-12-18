"""Platform-specific OS sandbox construction for untrusted Lean execution."""

from __future__ import annotations

import os
import shutil
import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from discovery_net.verification.certificates import FailureKind, UnverifiableError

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


@dataclass(frozen=True, slots=True, kw_only=True)
class SandboxPaths:
    """Filesystem boundaries granted to one sandboxed Lean subprocess."""

    writable_dir: Path
    ro_deps_dir: Path
    sysroot: Path
    library_paths: tuple[Path, ...] = ()
    extra_ro_paths: tuple[Path, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "writable_dir", self.writable_dir.resolve())
        object.__setattr__(self, "ro_deps_dir", self.ro_deps_dir.resolve())
        object.__setattr__(self, "sysroot", self.sysroot.resolve())
        object.__setattr__(
            self, "library_paths", tuple(path.resolve() for path in self.library_paths)
        )
        object.__setattr__(
            self, "extra_ro_paths", tuple(path.resolve() for path in self.extra_ro_paths)
        )


def wrap_with_os_sandbox(
    args: tuple[str, ...],
    *,
    paths: SandboxPaths,
    allow_unsandboxed: bool = False,
    platform: str | None = None,
    which: Callable[[str], str | None] = shutil.which,
) -> tuple[str, ...]:
    """Wrap `args` in the host OS sandbox, failing closed unless explicitly opted out.

    Args:
        args: Command vector to execute inside the sandbox.
        paths: Read-only and writable directory roots exposed to the process.
        allow_unsandboxed: If true, fall back to direct execution when no OS sandbox exists.
        platform: Optional `sys.platform` override for testing.
        which: Executable lookup callable (defaults to `shutil.which`).

    Returns:
        Sandboxed command vector ready for `subprocess.Popen`.

    Raises:
        UnverifiableError: When no supported OS sandbox is available and unsandboxed mode is off.
    """
    active_platform = sys.platform if platform is None else platform
    if active_platform == "darwin" and which("sandbox-exec") is not None:
        return ("sandbox-exec", "-p", macos_seatbelt_profile(paths), *args)
    if active_platform.startswith("linux") and which("bwrap") is not None:
        return _linux_bwrap_args(args, paths)
    if allow_unsandboxed:
        return args
    raise UnverifiableError(
        "no OS sandbox available for untrusted Lean compilation "
        "(install bubblewrap 'bwrap' on Linux or sandbox-exec on macOS)",
        failure_kind=FailureKind.SANDBOX_UNAVAILABLE,
    )


_LINUX_BWRAP_BASE_ARGS: Final[tuple[str, ...]] = (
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
)


def _linux_bwrap_args(args: tuple[str, ...], paths: SandboxPaths) -> tuple[str, ...]:
    bwrap_args = list(_LINUX_BWRAP_BASE_ARGS)
    for system_path in _LINUX_BWRAP_SYSTEM_RO_PATHS:
        _append_system_mount(bwrap_args, system_path)
    for library in paths.library_paths:
        bwrap_args.extend(("--ro-bind", str(library), str(library)))
    for ro_path in paths.extra_ro_paths:
        resolved = str(ro_path.resolve())
        bwrap_args.extend(("--ro-bind", resolved, resolved))
    sysroot_real = str(paths.sysroot.resolve())
    ro_deps_real = str(paths.ro_deps_dir.resolve())
    writable_real = str(paths.writable_dir.resolve())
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


def _append_system_mount(bwrap_args: list[str], system_path: str) -> None:
    if os.path.islink(system_path):
        bwrap_args.extend(("--symlink", os.readlink(system_path), system_path))
        return
    if os.path.exists(system_path):
        bwrap_args.extend(("--ro-bind", system_path, system_path))


def _seatbelt_quote(path: Path) -> str:
    raw = str(path)
    if any(ch in raw for ch in ("\n", "\r", "\x00")):
        raise ValueError(f"unsafe control character in sandbox path: {raw!r}")
    escaped = raw.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def macos_seatbelt_profile(paths: SandboxPaths) -> str:
    """Build a deny-default macOS Seatbelt profile for untrusted Lean elaboration."""
    writable_real = paths.writable_dir.resolve()
    readable = (
        paths.sysroot.resolve(),
        *paths.library_paths,
        paths.ro_deps_dir.resolve(),
        *(path.resolve() for path in paths.extra_ro_paths),
        writable_real,
    )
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
