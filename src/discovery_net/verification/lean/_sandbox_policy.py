"""Pure mount validation and command/profile builders for Linux ``bwrap`` and macOS Seatbelt.

Contains zero subprocesses or platform probes; validates mount hygiene and
constructs least-privilege namespace and Seatbelt policies from resolved paths.
"""

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from ._paths import is_clean_text
from ._runner import _ProcessSpec, _SandboxMountSpec

_BWRAP_BASE_FLAGS: Final[tuple[str, ...]] = (
    "--unshare-net",
    "--unshare-pid",
    "--unshare-ipc",
    "--unshare-uts",
    "--unshare-cgroup-try",
    "--new-session",
    "--cap-drop",
    "ALL",
    "--die-with-parent",
    "--dev",
    "/dev",
    "--proc",
    "/proc",
)
_LINUX_SYSTEM_RO_PATHS: Final[tuple[str, ...]] = (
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
_SYSTEM_RO_PREFIXES: Final[tuple[Path, ...]] = tuple(
    dict.fromkeys(
        p
        for raw in (
            "/usr",
            "/lib",
            "/lib64",
            "/lib32",
            "/bin",
            "/sbin",
            "/etc",
            "/System",
            "/Library",
        )
        for p in (Path(raw), Path(raw).resolve())
    )
)


@dataclass(frozen=True, slots=True)
class _ResolvedMounts:
    exec_path: Path
    ro_paths: tuple[Path, ...]
    rw_paths: tuple[Path, ...]
    tmpfs_paths: tuple[Path, ...]


def _is_safe_mount_path(path: Path) -> bool:
    raw = str(path)
    return is_clean_text(raw) and "\n" not in raw and "\r" not in raw


def _seatbelt_quote(path: Path) -> str:
    return '"' + str(path).replace("\\", "\\\\").replace('"', '\\"') + '"'


def _unique_paths(paths: tuple[Path, ...]) -> tuple[Path, ...]:
    return tuple(dict.fromkeys(paths))


def _overlaps_readonly(writable: Path, ro_resolved: tuple[Path, ...]) -> Path | None:
    if writable == Path("/"):
        return Path("/")
    for group in (_SYSTEM_RO_PREFIXES, ro_resolved):
        hit = next(
            (p for p in group if writable.is_relative_to(p) or p.is_relative_to(writable)), None
        )
        if hit is not None:
            return hit
    return None


def _resolve_mounts(mounts: _SandboxMountSpec) -> _ResolvedMounts | str:
    all_paths = (mounts.exec_path, *mounts.ro_paths, *mounts.rw_paths, *mounts.tmpfs_paths)
    for path in all_paths:
        if not _is_safe_mount_path(path) or not _is_safe_mount_path(path.resolve()):
            return f"unsafe sandbox mount path: {path!r}"
    exec_real = mounts.exec_path.resolve()
    ro_real = _unique_paths(tuple(path.resolve() for path in mounts.ro_paths))
    rw_real = _unique_paths(tuple(path.resolve() for path in mounts.rw_paths))
    tmpfs_real = _unique_paths(tuple(path.resolve() for path in mounts.tmpfs_paths))
    ro_check = (exec_real, *ro_real)
    for writable in (*rw_real, *tmpfs_real):
        overlap = _overlaps_readonly(writable, ro_check)
        if overlap is not None:
            return f"writable mount {writable} overlaps read-only path {overlap}"
    return _ResolvedMounts(exec_real, ro_real, rw_real, tmpfs_real)


def validate_mounts(mounts: _SandboxMountSpec) -> str | None:
    """Returns an error message if ``mounts`` has unsafe strings or overlapping RO/RW paths."""
    resolved = _resolve_mounts(mounts)
    return resolved if isinstance(resolved, str) else None


def _append_system_ro_mounts(args: list[str]) -> None:
    for sys_path in _LINUX_SYSTEM_RO_PATHS:
        if os.path.islink(sys_path):
            args.extend(("--symlink", os.readlink(sys_path), sys_path))
        elif os.path.exists(sys_path):
            args.extend(("--ro-bind", sys_path, sys_path))


def _build_bwrap_args_resolved(
    spec: _ProcessSpec, resolved: _ResolvedMounts, *, bwrap_binary: str
) -> tuple[str, ...]:
    per_mount = max(1, spec.limits.max_tmpfs_bytes // (1 + len(resolved.tmpfs_paths)))
    args = [bwrap_binary, *_BWRAP_BASE_FLAGS, "--size", str(per_mount), "--tmpfs", "/tmp"]
    _append_system_ro_mounts(args)
    for ro_path in resolved.ro_paths:
        ro_str = str(ro_path)
        args.extend(("--ro-bind", ro_str, ro_str))
    for rw_path in resolved.rw_paths:
        rw_str = str(rw_path)
        args.extend(("--bind", rw_str, rw_str))
    for tmpfs_path in resolved.tmpfs_paths:
        args.extend(("--size", str(per_mount), "--tmpfs", str(tmpfs_path)))
    args.append("--clearenv")
    for key, val in spec.env.items():
        args.extend(("--setenv", key, val))
    args.extend(("--chdir", str(spec.cwd.resolve()), "--", *spec.args))
    return tuple(args)


def build_bwrap_args(spec: _ProcessSpec, *, bwrap_binary: str) -> tuple[str, ...]:
    """Builds the Linux ``bwrap`` invocation enforcing namespaces, caps, and tmpfs limits."""
    resolved = _resolve_mounts(spec.mounts)
    if isinstance(resolved, str):
        raise ValueError(resolved)
    return _build_bwrap_args_resolved(spec, resolved, bwrap_binary=bwrap_binary)


def _ancestor_literals(paths: tuple[Path, ...]) -> tuple[Path, ...]:
    seen: dict[Path, None] = {}
    for path in paths:
        for cur in (path, *path.parents):
            seen[cur] = None
    return tuple(seen)


def _build_seatbelt_profile_resolved(mounts: _SandboxMountSpec, resolved: _ResolvedMounts) -> str:
    execs = _unique_paths((resolved.exec_path, mounts.exec_path))
    writable = _unique_paths(
        (*resolved.rw_paths, *resolved.tmpfs_paths, *mounts.rw_paths, *mounts.tmpfs_paths)
    )
    readable = _unique_paths((*resolved.ro_paths, *mounts.ro_paths, *writable))
    ancestors = _ancestor_literals((*execs, *readable))
    exec_rules = " ".join(f"(literal {_seatbelt_quote(p)})" for p in execs)
    anc_rules = " ".join(f"(literal {_seatbelt_quote(p)})" for p in ancestors)
    read_rules = " ".join(f"(subpath {_seatbelt_quote(p)})" for p in readable)
    write_rules = " ".join(
        (*(f"(subpath {_seatbelt_quote(p)})" for p in writable), '(literal "/dev/null")')
    )
    read_clause = (
        f"(allow file-read* {read_rules} {exec_rules})"
        if read_rules
        else f"(allow file-read* {exec_rules})"
    )
    lines = [
        "(version 1)",
        "(deny default)",
        '(import "system.sb")',
        "(deny network*)",
        "(deny process-fork)",
        "(deny mach-register)",
        '(deny file-write-create (prefix "/cores/"))',
        '(deny file-read-data (literal "/private/etc/passwd") '
        '(literal "/private/etc/master.passwd"))',
        "(allow signal (target self))",
        f"(allow process-exec {exec_rules})",
        f"(allow file-read-metadata {anc_rules})",
        read_clause,
        f"(allow file-write* {write_rules})",
    ]
    if writable:
        wx_rules = " ".join(f"(subpath {_seatbelt_quote(p)})" for p in writable)
        lines.append(f"(deny file-map-executable {wx_rules})")
    return "\n".join(lines)


def build_seatbelt_profile(mounts: _SandboxMountSpec) -> str:
    """Builds a deny-default macOS Seatbelt profile pinning ``exec_path`` and allowed paths."""
    resolved = _resolve_mounts(mounts)
    if isinstance(resolved, str):
        raise ValueError(resolved)
    return _build_seatbelt_profile_resolved(mounts, resolved)
