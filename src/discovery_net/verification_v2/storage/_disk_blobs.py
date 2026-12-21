"""POSIX-hardened content-addressed blob storage and lockfile management.

Manages the on-disk directory layout under a ``DiskCheckStore`` root:
an exclusive ``flock`` lockfile (``.lock``), private ``0o700`` directories,
``0o600`` content-addressed blob files under ``blobs/<ab>/<sha256>.bin``,
atomic staging via ``tmp/``, streaming SHA-256 verification reads under a
``Budget``, and startup orphan sweeping.

Depends only on the Python standard library and ``verification_v2`` contracts.
"""

import errno
import fcntl
import hashlib
import os
import re
import secrets
import stat
from collections.abc import Iterable
from contextlib import suppress
from pathlib import Path
from typing import Final

from ..budget import Budget
from ..checking.backends import Bundle

_CHUNK_BYTES: Final[int] = 65_536
_DIR_MODE: Final[int] = 0o700
_FILE_MODE: Final[int] = 0o600
_SHA256_RE: Final[re.Pattern[str]] = re.compile(r"^[0-9a-f]{64}$")
_SHARD_RE: Final[re.Pattern[str]] = re.compile(r"^[0-9a-f]{2}$")
_SQLITE_FILENAMES: Final[tuple[str, ...]] = (
    "index.sqlite3",
    "index.sqlite3-wal",
    "index.sqlite3-shm",
    "index.sqlite3-journal",
)


def _require_os_flag(name: str) -> int:
    value = getattr(os, name, None)
    if not isinstance(value, int):
        raise RuntimeError(f"DiskCheckStore requires POSIX os.{name}")
    return value


_O_NOFOLLOW: Final[int] = _require_os_flag("O_NOFOLLOW")
_O_NONBLOCK: Final[int] = _require_os_flag("O_NONBLOCK")
_O_CLOEXEC: Final[int] = _require_os_flag("O_CLOEXEC")
_O_DIRECTORY: Final[int] = _require_os_flag("O_DIRECTORY")

_DIR_OPEN_FLAGS: Final[int] = os.O_RDONLY | _O_NOFOLLOW | _O_CLOEXEC | _O_DIRECTORY
_BLOB_READ_FLAGS: Final[int] = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
_LOCK_OPEN_FLAGS: Final[int] = os.O_RDWR | os.O_CREAT | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
_STAGE_OPEN_FLAGS: Final[int] = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_CLOEXEC


class _BlobCorruptError(Exception):
    """Raised when an on-disk blob is missing, unsafe, or fails verification."""


def _validate_sha256(sha256: str) -> None:
    if not _SHA256_RE.fullmatch(sha256):
        raise _BlobCorruptError(f"invalid sha256 digest: {sha256!r}")


def _validate_root_path(root: Path | str) -> Path:
    raw = os.fspath(root)
    if not raw or "\x00" in raw:
        raise ValueError("root path must be non-empty and contain no NUL bytes")
    try:
        raw.encode("utf-8")
    except UnicodeEncodeError as err:
        raise ValueError("root path must be valid UTF-8") from err
    return Path(raw)


def _check_owned_dir(st: os.stat_result, path: Path) -> None:
    if not stat.S_ISDIR(st.st_mode):
        raise OSError(errno.ENOTDIR, f"expected directory: {path}")
    if st.st_uid != os.geteuid():
        raise PermissionError(f"directory not owned by current user: {path}")


def _ensure_private_dir(path: Path, *, create_parents: bool) -> Path:
    if create_parents:
        path.parent.mkdir(parents=True, exist_ok=True)
    created = False
    try:
        os.mkdir(path, _DIR_MODE)
        created = True
    except FileExistsError:
        pass
    if created:
        _fsync_dir(path.parent.resolve())
    fd = os.open(path, _DIR_OPEN_FLAGS)
    try:
        st = os.fstat(fd)
        _check_owned_dir(st, path)
        os.fchmod(fd, _DIR_MODE)
        resolved = path.resolve()
        if not os.path.samestat(st, os.lstat(resolved)):
            raise OSError(errno.ELOOP, f"directory path resolved across symlink: {path}")
        return resolved
    finally:
        os.close(fd)


def _acquire_lock_file(root: Path) -> int:
    lock_path = root / ".lock"
    fd = os.open(lock_path, _LOCK_OPEN_FLAGS, _FILE_MODE)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise OSError(errno.EINVAL, f"unsafe lock file: {lock_path}")
        if st.st_uid != os.geteuid():
            raise PermissionError(f"lock file not owned by current user: {lock_path}")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        os.fchmod(fd, _FILE_MODE)
    except BaseException:
        os.close(fd)
        raise
    return fd


def _validate_sqlite_files(root: Path) -> None:
    uid = os.geteuid()
    for name in _SQLITE_FILENAMES:
        target = root / name
        try:
            st = os.lstat(target)
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(st.st_mode):
            raise OSError(errno.ELOOP, f"symlink not allowed for sqlite file: {target}")
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_uid != uid:
            raise OSError(errno.EPERM, f"unsafe sqlite file metadata: {target}")


def _tighten_one_sqlite_file(target: Path, uid: int) -> None:
    try:
        fd = os.open(target, _BLOB_READ_FLAGS)
    except FileNotFoundError:
        return
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_uid != uid:
            raise OSError(errno.EPERM, f"unsafe sqlite file metadata: {target}")
        os.fchmod(fd, _FILE_MODE)
    finally:
        os.close(fd)


def tighten_sqlite_permissions(root: Path) -> None:
    """Enforces ``0o600`` permissions on existing SQLite files without following symlinks."""
    uid = os.geteuid()
    for name in _SQLITE_FILENAMES:
        _tighten_one_sqlite_file(root / name, uid)


def _fsync_dir(path: Path) -> None:
    fd = os.open(path, _DIR_OPEN_FLAGS)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _verify_blob_fd(fd: int, expected_size: int) -> tuple[int, tuple[int, int]]:
    try:
        st = os.fstat(fd)
        valid = (
            stat.S_ISREG(st.st_mode)
            and st.st_nlink == 1
            and st.st_uid == os.geteuid()
            and st.st_size == expected_size
        )
    except OSError as err:
        os.close(fd)
        raise _BlobCorruptError("failed to stat blob fd") from err
    if not valid:
        os.close(fd)
        raise _BlobCorruptError("blob metadata or size mismatch")
    return fd, (st.st_dev, st.st_ino)


def _read_verified_chunks(
    fd: int, expected_sha256: str, expected_size: int, budget: Budget
) -> Bundle:
    hasher = hashlib.sha256()
    chunks: list[bytes] = []
    total = 0
    chunk_idx = 0
    while True:
        to_read = min(_CHUNK_BYTES, expected_size - total + 1)
        try:
            chunk = os.read(fd, to_read)
        except OSError as err:
            raise _BlobCorruptError("failed reading blob") from err
        if not chunk:
            break
        if chunk_idx >= 1:
            budget.charge(1)
        chunk_idx += 1
        total += len(chunk)
        if total > expected_size:
            raise _BlobCorruptError("blob grew past expected size")
        hasher.update(chunk)
        chunks.append(chunk)
    if total != expected_size or hasher.hexdigest() != expected_sha256:
        raise _BlobCorruptError("blob size or sha256 mismatch")
    if len(chunks) == 1:
        return Bundle(chunks[0])
    return Bundle(b"".join(chunks))


def read_verified_fd(fd: int, expected_sha256: str, expected_size: int, budget: Budget) -> Bundle:
    """Reads, verifies SHA-256 of, and always closes an opened blob file descriptor."""
    try:
        with budget.reserve(expected_size):
            return _read_verified_chunks(fd, expected_sha256, expected_size, budget)
    finally:
        os.close(fd)


def verify_blob_fd(fd: int, expected_sha256: str, expected_size: int, budget: Budget) -> bool:
    """Streams and verifies SHA-256 of ``fd`` in constant memory, always closing ``fd``."""
    try:
        return _stream_verify_chunks(fd, expected_sha256, expected_size, budget)
    finally:
        os.close(fd)


def _stream_verify_chunks(
    fd: int, expected_sha256: str, expected_size: int, budget: Budget
) -> bool:
    hasher = hashlib.sha256()
    total = 0
    chunk_idx = 0
    while True:
        to_read = min(_CHUNK_BYTES, expected_size - total + 1)
        try:
            chunk = os.read(fd, to_read)
        except OSError:
            return False
        if not chunk:
            break
        budget.charge(1 if chunk_idx >= 1 else 0)
        chunk_idx += 1
        total += len(chunk)
        if total > expected_size:
            return False
        hasher.update(chunk)
    return total == expected_size and hasher.hexdigest() == expected_sha256


def hash_bundle(bundle: Bundle, budget: Budget) -> str:
    """Computes the lowercase SHA-256 hex digest of ``bundle`` in metered 64 KiB chunks."""
    hasher = hashlib.sha256()
    view = memoryview(bundle)
    for offset in range(0, len(view), _CHUNK_BYTES):
        if offset > 0:
            budget.charge(1)
        hasher.update(view[offset : offset + _CHUNK_BYTES])
    return hasher.hexdigest()


def _write_slice(fd: int, data: memoryview) -> None:
    sent = 0
    size = len(data)
    while sent < size:
        written = os.write(fd, data[sent:])
        if written <= 0:
            raise OSError(errno.EIO, "short write while staging blob")
        sent += written


def _unlink_non_dir(dir_fd: int, name: str) -> None:
    try:
        st = os.lstat(name, dir_fd=dir_fd)
    except FileNotFoundError:
        return
    if stat.S_ISDIR(st.st_mode):
        return
    with suppress(FileNotFoundError):
        os.unlink(name, dir_fd=dir_fd)


def _sweep_dir_entries(dir_path: Path, keep_names: frozenset[str]) -> None:
    try:
        dir_fd = os.open(dir_path, _DIR_OPEN_FLAGS)
    except OSError:
        return
    try:
        victims = [name for name in os.listdir(dir_fd) if name not in keep_names]
        for name in victims:
            _unlink_non_dir(dir_fd, name)
    finally:
        os.close(dir_fd)


class _BlobStore:
    """Content-addressed blob storage rooted at a locked private directory."""

    __slots__ = ("_blobs_dir", "_root", "_tmp_dir")

    def __init__(self, root: Path, blobs_dir: Path, tmp_dir: Path) -> None:
        self._root = root
        self._blobs_dir = blobs_dir
        self._tmp_dir = tmp_dir

    @property
    def root(self) -> Path:
        return self._root

    @property
    def db_path(self) -> Path:
        return self._root / "index.sqlite3"

    def open_for_read(self, sha256: str, expected_size: int) -> tuple[int, tuple[int, int]]:
        _validate_sha256(sha256)
        shard_path = self._blobs_dir / sha256[:2]
        try:
            shard_fd = os.open(shard_path, _DIR_OPEN_FLAGS)
        except OSError as err:
            raise _BlobCorruptError(f"cannot open shard {sha256[:2]}") from err
        try:
            _check_owned_dir(os.fstat(shard_fd), shard_path)
            fd = os.open(f"{sha256}.bin", _BLOB_READ_FLAGS, dir_fd=shard_fd)
        except OSError as err:
            raise _BlobCorruptError(f"cannot open blob {sha256}") from err
        finally:
            os.close(shard_fd)
        return _verify_blob_fd(fd, expected_size)

    def current_blob_identity(self, sha256: str) -> tuple[int, int] | None:
        try:
            _validate_sha256(sha256)
            shard_fd = os.open(self._blobs_dir / sha256[:2], _DIR_OPEN_FLAGS)
        except (_BlobCorruptError, OSError):
            return None
        try:
            _check_owned_dir(os.fstat(shard_fd), self._blobs_dir / sha256[:2])
            fd = os.open(f"{sha256}.bin", _BLOB_READ_FLAGS, dir_fd=shard_fd)
        except OSError:
            return None
        finally:
            os.close(shard_fd)
        try:
            st = os.fstat(fd)
            if stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_uid == os.geteuid():
                return (st.st_dev, st.st_ino)
            return None
        except OSError:
            return None
        finally:
            os.close(fd)

    def stage_blob(self, sha256: str, bundle: Bundle, budget: Budget) -> Path:
        _validate_sha256(sha256)
        tmp_path = self._tmp_dir / f"{sha256}.{os.getpid()}.{secrets.token_hex(8)}.tmp"
        fd = os.open(tmp_path, _STAGE_OPEN_FLAGS, _FILE_MODE)
        fd_open = True
        try:
            view = memoryview(bundle)
            for offset in range(0, len(view), _CHUNK_BYTES):
                budget.charge(1 if offset > 0 else 0)
                _write_slice(fd, view[offset : offset + _CHUNK_BYTES])
            os.fchmod(fd, _FILE_MODE)
            os.fsync(fd)
            os.close(fd)
            fd_open = False
        except BaseException:
            if fd_open:
                os.close(fd)
            with suppress(FileNotFoundError):
                os.unlink(tmp_path)
            raise
        return tmp_path

    def publish_blob(self, tmp_path: Path, sha256: str) -> None:
        _validate_sha256(sha256)
        shard_dir = self._blobs_dir / sha256[:2]
        created = False
        try:
            os.mkdir(shard_dir, _DIR_MODE)
            created = True
        except FileExistsError:
            pass
        try:
            if created:
                _fsync_dir(self._blobs_dir)
            self._replace_into_shard(tmp_path, shard_dir, f"{sha256}.bin")
        except BaseException:
            with suppress(FileNotFoundError):
                os.unlink(tmp_path)
            raise

    def _replace_into_shard(self, tmp_path: Path, shard_dir: Path, filename: str) -> None:
        shard_fd = os.open(shard_dir, _DIR_OPEN_FLAGS)
        try:
            _check_owned_dir(os.fstat(shard_fd), shard_dir)
            os.fchmod(shard_fd, _DIR_MODE)
            os.replace(tmp_path, filename, dst_dir_fd=shard_fd)
            os.fsync(shard_fd)
        finally:
            os.close(shard_fd)

    def unlink_blob(self, sha256: str) -> None:
        _validate_sha256(sha256)
        shard_path = self._blobs_dir / sha256[:2]
        try:
            shard_fd = os.open(shard_path, _DIR_OPEN_FLAGS)
        except OSError:
            return
        try:
            _unlink_non_dir(shard_fd, f"{sha256}.bin")
        finally:
            os.close(shard_fd)

    def unlink_blobs(self, sha256s: Iterable[str]) -> None:
        for sha256 in sha256s:
            self.unlink_blob(sha256)

    def sweep_orphans(self, live_sha256s: frozenset[str]) -> None:
        _sweep_dir_entries(self._tmp_dir, frozenset())
        live_by_shard: dict[str, set[str]] = {}
        for sha256 in live_sha256s:
            live_by_shard.setdefault(sha256[:2], set()).add(f"{sha256}.bin")
        blobs_fd = os.open(self._blobs_dir, _DIR_OPEN_FLAGS)
        try:
            for name in os.listdir(blobs_fd):
                self._sweep_blobs_entry(blobs_fd, name, live_by_shard)
            os.fsync(blobs_fd)
        finally:
            os.close(blobs_fd)

    def _sweep_blobs_entry(
        self, blobs_fd: int, name: str, live_by_shard: dict[str, set[str]]
    ) -> None:
        try:
            st = os.lstat(name, dir_fd=blobs_fd)
        except FileNotFoundError:
            return
        if not stat.S_ISDIR(st.st_mode):
            with suppress(FileNotFoundError):
                os.unlink(name, dir_fd=blobs_fd)
            return
        if not _SHARD_RE.fullmatch(name):
            return
        keep = frozenset(live_by_shard.get(name, ()))
        _sweep_dir_entries(self._blobs_dir / name, keep)
        if not keep:
            with suppress(OSError):
                os.rmdir(name, dir_fd=blobs_fd)


def prepare_storage_root(root: Path | str) -> tuple[_BlobStore, int]:
    """Validates ``root``, acquires its exclusive ``.lock``, and prepares subdirs."""
    raw_root = _validate_root_path(root)
    resolved_root = _ensure_private_dir(raw_root, create_parents=True)
    lock_fd = _acquire_lock_file(resolved_root)
    try:
        blobs_dir = _ensure_private_dir(resolved_root / "blobs", create_parents=False)
        tmp_dir = _ensure_private_dir(resolved_root / "tmp", create_parents=False)
        _validate_sqlite_files(resolved_root)
    except BaseException:
        os.close(lock_fd)
        raise
    return _BlobStore(resolved_root, blobs_dir, tmp_dir), lock_fd
