"""Content-addressed, integrity-verified on-disk cache for the compiled Lean checker.

Persists compiled ``_discovery_verify`` artifacts across CLI invocations without
weakening trust boundaries: entries live under a private ``0o700`` cache root,
reject symlinks and group/world-writable paths, are committed atomically via
same-filesystem ``os.rename``, and have every required file's size and SHA-256
digest verified via ``O_NOFOLLOW`` before execution. Any untrusted, corrupt, or
unwritable cache state logs a warning and falls back to an ephemeral build.
"""

import hashlib
import json
import logging
import os
import platform
import re
import stat
import struct
import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Literal, Protocol

from ._paths import HASH_CHUNK_BYTES, parse_bounded_json_int
from ._workspace import _open_regular_nofollow, _UntrustedFileError, write_new_file

type CheckerBuildMode = Literal["native", "interpreted"]

_LOGGER: Final[logging.Logger] = logging.getLogger(__name__)
_CACHE_SCHEMA_VERSION: Final[int] = 1
_MAX_MANIFEST_BYTES: Final[int] = 64 * 1024
_MAX_ARTIFACT_BYTES: Final[int] = 64 * 1024 * 1024
_HEX64_RE: Final = re.compile(r"^[0-9a-f]{64}$")
_SAFE_VER_RE: Final = re.compile(r"[^A-Za-z0-9._-]+")
_COMPILE_SPEC_TAG: Final[bytes] = b"leanc-O2-lleanshared-v1"
_RUNNER_REL: Final[str] = "RunChecker.lean"
_CHECKER_SRC_REL: Final[str] = "DiscoveryVerify/Checker.lean"
_CHECKER_OLEAN_REL: Final[str] = "DiscoveryVerify/Checker.olean"
_NATIVE_EXE_REL: Final[str] = "discovery_verify_checker"
_MANIFEST_NAME: Final[str] = "manifest.json"


@dataclass(frozen=True, slots=True)
class CheckerCacheKeyInput:
    """Inputs identifying a unique compiled Lean checker binary."""

    lean_version: str
    sysroot: Path
    libdir: Path
    lean_exe: str
    checker_source: bytes
    runner_source: bytes
    native_main_suffix: bytes


@dataclass(frozen=True, slots=True)
class CachedCheckerEntry:
    """Verified on-disk checker directory ready for read-only sandbox mounting."""

    checker_dir: Path
    checker_runner: Path
    checker_executable: Path | None
    mode: CheckerBuildMode


class _HashLike(Protocol):
    def update(self, _data: bytes) -> None: ...


def _hash_bytes(hasher: _HashLike, data: bytes) -> None:
    hasher.update(struct.pack("!Q", len(data)))
    hasher.update(data)


def _hash_text(hasher: _HashLike, text: str) -> None:
    _hash_bytes(hasher, text.encode("utf-8"))


def compute_checker_cache_key(spec: CheckerCacheKeyInput) -> tuple[str, str]:
    """Returns ``(entry_dirname, full_sha256_hex)`` for one Lean + checker build configuration."""
    hasher = hashlib.sha256(b"dn-lean-checker-cache-v1\x00")
    for text in (
        spec.lean_version,
        str(spec.sysroot),
        str(spec.libdir),
        spec.lean_exe,
        sys.platform,
        platform.machine(),
    ):
        _hash_text(hasher, text)
    exe_path = Path(spec.lean_exe)
    try:
        st = os.stat(exe_path) if exe_path.is_file() else None
    except OSError:
        st = None
    exe_meta = f"{st.st_size}:{st.st_mtime_ns}" if st is not None else "missing"
    _hash_text(hasher, exe_meta)
    for blob in (
        _COMPILE_SPEC_TAG,
        spec.checker_source,
        spec.runner_source,
        spec.native_main_suffix,
    ):
        _hash_bytes(hasher, blob)
    digest = hasher.hexdigest()
    safe_ver = _SAFE_VER_RE.sub("_", spec.lean_version).strip("._-") or "unknown"
    return f"{safe_ver}-{digest[:24]}", digest


def _is_trusted_owner_and_mode(st: os.stat_result) -> bool:
    if (st.st_mode & 0o022) != 0:
        return False
    return not hasattr(os, "getuid") or st.st_uid == os.getuid()


def _is_trusted_dir(path: Path) -> bool:
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISDIR(st.st_mode) and _is_trusted_owner_and_mode(st)


def _create_private_dirs(path: Path) -> None:
    missing: list[Path] = []
    cur = path
    while not cur.exists():
        missing.append(cur)
        if cur.parent == cur:
            break
        cur = cur.parent
    for part in reversed(missing):
        part.mkdir(mode=0o700, exist_ok=True)
        os.chmod(part, 0o700)


def prepare_checker_cache_root(cache_dir: Path) -> Path | None:
    """Validates or creates a private ``0o700`` checker cache root, returning ``None`` on error."""
    if cache_dir.is_symlink():
        _LOGGER.warning("Ignoring symlinked checker_cache_dir; falling back to ephemeral build")
        return None
    try:
        resolved = cache_dir.resolve()
        _create_private_dirs(resolved)
    except OSError as err:
        _LOGGER.warning("Cannot prepare checker_cache_dir (%s); using ephemeral build", err)
        return None
    if not _is_trusted_dir(resolved):
        _LOGGER.warning(
            "Ignoring untrusted checker_cache_dir (owner/permissions); using ephemeral build"
        )
        return None
    return resolved


def _required_files(mode: CheckerBuildMode) -> tuple[str, ...]:
    tail = _NATIVE_EXE_REL if mode == "native" else _CHECKER_OLEAN_REL
    return (_CHECKER_SRC_REL, _RUNNER_REL, tail)


def _hash_fd_bounded(fd: int) -> tuple[int, str]:
    hasher = hashlib.sha256()
    total = 0
    while chunk := os.read(fd, HASH_CHUNK_BYTES):
        total += len(chunk)
        if total > _MAX_ARTIFACT_BYTES:
            raise _UntrustedFileError("cache_file_too_large", is_limit=True)
        hasher.update(chunk)
    return total, hasher.hexdigest()


def _hash_regular_file(path: Path, root_dir: Path, *, require_trusted: bool) -> tuple[int, str]:
    fd, st_size = _open_regular_nofollow(path, root_dir)
    try:
        st = os.fstat(fd)
        if require_trusted and not _is_trusted_owner_and_mode(st):
            raise _UntrustedFileError("untrusted_cache_file", is_limit=False)
        if st_size > _MAX_ARTIFACT_BYTES:
            raise _UntrustedFileError("cache_file_too_large", is_limit=True)
        return _hash_fd_bounded(fd)
    finally:
        os.close(fd)


def _read_bounded_fd(fd: int, max_bytes: int) -> bytes | None:
    buf = bytearray()
    while chunk := os.read(fd, HASH_CHUNK_BYTES):
        if len(buf) + len(chunk) > max_bytes:
            return None
        buf.extend(chunk)
    return bytes(buf)


def _read_manifest(entry_dir: Path) -> dict[str, object] | None:
    try:
        fd, st_size = _open_regular_nofollow(entry_dir / _MANIFEST_NAME, entry_dir)
    except _UntrustedFileError:
        return None
    try:
        st = os.fstat(fd)
        if not _is_trusted_owner_and_mode(st) or st_size > _MAX_MANIFEST_BYTES:
            return None
        raw = _read_bounded_fd(fd, _MAX_MANIFEST_BYTES)
    except OSError:
        return None
    finally:
        os.close(fd)
    if raw is None:
        return None
    try:
        parsed: object = json.loads(raw.decode("utf-8"), parse_int=parse_bounded_json_int)
    except (UnicodeDecodeError, ValueError):
        return None
    return parsed if isinstance(parsed, dict) else None


def _parse_manifest_mode(manifest: dict[str, object], expected_key: str) -> CheckerBuildMode | None:
    if manifest.get("schema") != _CACHE_SCHEMA_VERSION:
        return None
    if manifest.get("cache_key") != expected_key:
        return None
    mode = manifest.get("mode")
    if mode == "native":
        return "native"
    if mode == "interpreted":
        return "interpreted"
    return None


def _verify_file_entry(  # lint-reason: JSON manifest boundary
    entry_dir: Path, rel: str, meta: object
) -> bool:
    if not isinstance(meta, dict):
        return False
    expected_size = meta.get("size")
    expected_sha = meta.get("sha256")
    if (
        isinstance(expected_size, bool)
        or not isinstance(expected_size, int)
        or expected_size < 0
        or not isinstance(expected_sha, str)
        or _HEX64_RE.match(expected_sha) is None
    ):
        return False
    try:
        actual_size, actual_sha = _hash_regular_file(
            entry_dir / rel, entry_dir, require_trusted=True
        )
    except (_UntrustedFileError, OSError):
        return False
    return actual_size == expected_size and actual_sha == expected_sha


def _verify_entry_files(  # lint-reason: JSON manifest boundary
    entry_dir: Path, mode: CheckerBuildMode, files_obj: object
) -> bool:
    if not isinstance(files_obj, dict):
        return False
    required = _required_files(mode)
    if set(files_obj) != set(required):
        return False
    return all(_verify_file_entry(entry_dir, rel, files_obj[rel]) for rel in required)


def load_cached_checker(
    entry_dir: Path,
    expected_key: str,
    *,
    is_noexec_mount: Callable[[Path], bool],
) -> CachedCheckerEntry | None:
    """Loads and SHA-256 verifies a cached checker entry, returning ``None`` on miss or error."""
    if not entry_dir.exists() and not entry_dir.is_symlink():
        return None
    if not _is_trusted_dir(entry_dir):
        _LOGGER.warning("Ignoring untrusted cached checker entry; using ephemeral build")
        return None
    manifest = _read_manifest(entry_dir)
    if manifest is None:
        _LOGGER.warning("Ignoring unreadable cached checker manifest; using ephemeral build")
        return None
    mode = _parse_manifest_mode(manifest, expected_key)
    if mode is None or not _verify_entry_files(entry_dir, mode, manifest.get("files")):
        _LOGGER.warning("Ignoring invalid cached checker entry; using ephemeral build")
        return None
    exe_path: Path | None = None
    if mode == "native":
        candidate = entry_dir / _NATIVE_EXE_REL
        if is_noexec_mount(entry_dir) or not os.access(candidate, os.X_OK):
            return None
        exe_path = candidate
    return CachedCheckerEntry(entry_dir, entry_dir / _RUNNER_REL, exe_path, mode)


def write_checker_manifest(staging_dir: Path, cache_key: str, *, mode: CheckerBuildMode) -> bool:
    """Hashes compiled artifacts in ``staging_dir`` and writes ``manifest.json``."""
    files: dict[str, dict[str, int | str]] = {}
    try:
        for rel in _required_files(mode):
            size, sha = _hash_regular_file(staging_dir / rel, staging_dir, require_trusted=False)
            files[rel] = {"size": size, "sha256": sha}
        payload = {
            "schema": _CACHE_SCHEMA_VERSION,
            "cache_key": cache_key,
            "mode": mode,
            "files": files,
        }
        raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(
            "ascii"
        )
        write_new_file(staging_dir / _MANIFEST_NAME, raw)
    except (_UntrustedFileError, OSError) as err:
        _LOGGER.warning("Failed to write checker cache manifest (%s); using ephemeral build", err)
        return False
    return True
