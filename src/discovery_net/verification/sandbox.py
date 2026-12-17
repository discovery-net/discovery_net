"""Platform-specific OS sandbox construction for Lean compilation and kernel replay."""

from __future__ import annotations

import os
import shutil
import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from discovery_net.verification.certificates import (
    DEFAULT_MAX_TMPFS_BYTES,
    FailureKind,
    UnverifiableError,
)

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
    """Filesystem and storage boundaries granted to one sandboxed Lean subprocess."""

    writable_dir: Path
    ro_deps_dir: Path
    sysroot: Path
    library_paths: tuple[Path, ...] = ()
    extra_ro_paths: tuple[Path, ...] = ()
    extra_rw_paths: tuple[Path, ...] = ()
    max_tmpfs_bytes: int = DEFAULT_MAX_TMPFS_BYTES


def wrap_with_os_sandbox(
    args: tuple[str, ...],
    *,
    paths: SandboxPaths,
    allow_unsandboxed: bool = False,
    platform: str | None = None,
    which: Callable[[str], str | None] = shutil.which,
) -> tuple[str, ...]:
    """Wrap `args` in the host OS sandbox, failing closed unless explicitly opted out.

    On Linux, uses bubblewrap (`bwrap`) with unshared network/pid/ipc/uts namespaces,
    dropped capabilities, bounded `/tmp` tmpfs, and explicit read-only/writable binds.
    On macOS (development profile), uses a deny-default Seatbelt profile denying network
    and `process-fork` while permitting `process-exec` only for the resolved executable.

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
        executable = _resolve_executable(args[0], which) if args else None
        return ("sandbox-exec", "-p", macos_seatbelt_profile(paths, executable=executable), *args)
    if active_platform.startswith("linux") and which("bwrap") is not None:
        return _linux_bwrap_args(args, paths)
    if allow_unsandboxed:
        return args
    raise UnverifiableError(
        "no OS sandbox available for untrusted Lean compilation "
        "(install bubblewrap 'bwrap' on Linux or sandbox-exec on macOS)",
        failure_kind=FailureKind.SANDBOX_UNAVAILABLE,
    )


def _resolve_executable(command: str, which: Callable[[str], str | None]) -> Path | None:
    candidate = Path(command)
    if candidate.is_absolute() or os.sep in command:
        return candidate.resolve()
    located = which(command)
    return Path(located).resolve() if located is not None else None


def _linux_bwrap_args(args: tuple[str, ...], paths: SandboxPaths) -> tuple[str, ...]:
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
        "--size",
        str(paths.max_tmpfs_bytes),
        "--tmpfs",
        "/tmp",
    ]
    for system_path in _LINUX_BWRAP_SYSTEM_RO_PATHS:
        _append_system_mount(bwrap_args, system_path)
    _append_ro_binds(bwrap_args, paths)
    _append_rw_binds(bwrap_args, paths)
    bwrap_args.extend(("--", *args))
    return tuple(bwrap_args)


def _append_ro_binds(bwrap_args: list[str], paths: SandboxPaths) -> None:
    ro_paths = (
        *paths.library_paths,
        paths.sysroot.resolve(),
        paths.ro_deps_dir.resolve(),
        *(p.resolve() for p in paths.extra_ro_paths),
    )
    seen: set[str] = set()
    for path in ro_paths:
        text = str(path)
        if text in seen:
            continue
        seen.add(text)
        bwrap_args.extend(("--ro-bind", text, text))


def _append_rw_binds(bwrap_args: list[str], paths: SandboxPaths) -> None:
    rw_paths = (paths.writable_dir.resolve(), *(p.resolve() for p in paths.extra_rw_paths))
    seen: set[str] = set()
    for path in rw_paths:
        text = str(path)
        if text in seen:
            continue
        seen.add(text)
        bwrap_args.extend(("--bind", text, text))


def _append_system_mount(bwrap_args: list[str], system_path: str) -> None:
    if os.path.islink(system_path):
        bwrap_args.extend(("--symlink", os.readlink(system_path), system_path))
        return
    if os.path.exists(system_path):
        bwrap_args.extend(("--ro-bind", system_path, system_path))


def _seatbelt_quote(path: Path) -> str:
    escaped = str(path).replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def macos_seatbelt_profile(paths: SandboxPaths, *, executable: Path | None = None) -> str:
    """Build a deny-default macOS Seatbelt development profile for Lean execution."""
    writable = (paths.writable_dir.resolve(), *(p.resolve() for p in paths.extra_rw_paths))
    readable = (
        paths.sysroot.resolve(),
        *paths.library_paths,
        paths.ro_deps_dir.resolve(),
        *(p.resolve() for p in paths.extra_ro_paths),
        *writable,
    )
    read_rules = " ".join(f"(subpath {_seatbelt_quote(path)})" for path in readable)
    write_rules = " ".join(f"(subpath {_seatbelt_quote(path)})" for path in writable)
    exec_rule = (
        f"(allow process-exec (literal {_seatbelt_quote(executable)}))"
        if executable is not None
        else "(allow process-exec)"
    )
    return "\n".join(
        (
            "(version 1)",
            "(deny default)",
            '(import "bsd.sb")',
            "(deny network*)",
            "(deny process-fork)",
            exec_rule,
            f"(allow file-read* {read_rules})",
            f'(allow file-write* {write_rules} (literal "/dev/null"))',
        )
    )
