"""Ephemeral ``0o700`` workspace staging and ``O_NOFOLLOW`` / ``O_NONBLOCK`` I/O.

Pure filesystem helper layer with zero Lean role or wire-protocol coupling.
Provides ``_Workspace`` (yielding an immutable single-slot ``_WorkspaceDirs``
handle), ``make_private_tempdir`` / ``make_private_dir`` / ``cleanup_owned_dir``
(shared with ``_toolchain``), ``write_new_file``, read-only/writable tree
helpers, and ``O_NOFOLLOW`` / ``O_NONBLOCK`` regular-file readers.
"""

import contextlib
import hashlib
import os
import shutil
import stat
import tempfile
from dataclasses import dataclass
from pathlib import Path
from types import TracebackType
from typing import Final

from ..budget import Budget
from ._paths import is_valid_olean_header

_STREAM_CHUNK_BYTES: Final[int] = 64 * 1024
_MAX_TYPE_REPR_BYTES: Final[int] = 64 * 1024 * 1024
_O_NOFOLLOW: Final[int] = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK: Final[int] = getattr(os, "O_NONBLOCK", 0)

_WORKSPACE_SUBDIRS: Final[tuple[str, ...]] = (
    "ro_src",
    "ro_deps",
    "ro_self",
    "out",
    "target_deps",
    "target_self",
    "sealed_staging",
    "checker_work",
    "home",
    "tmp",
)


class _UntrustedFileError(Exception):
    """Raised when reading an untrusted output violates safety, magic, or size caps."""

    __slots__ = ("cause", "is_limit")

    def __init__(self, cause: str, *, is_limit: bool) -> None:
        self.cause = cause
        self.is_limit = is_limit
        super().__init__(cause)


@dataclass(frozen=True, slots=True)
class _WorkspaceDirs:
    """Immutable single-slot handle to an active ``0o700`` check workspace."""

    root: Path

    @property
    def ro_src(self) -> Path:
        return self.root / "ro_src"

    @property
    def ro_deps(self) -> Path:
        return self.root / "ro_deps"

    @property
    def ro_self(self) -> Path:
        return self.root / "ro_self"

    @property
    def out(self) -> Path:
        return self.root / "out"

    @property
    def target_deps(self) -> Path:
        return self.root / "target_deps"

    @property
    def target_self(self) -> Path:
        return self.root / "target_self"

    @property
    def sealed_staging(self) -> Path:
        return self.root / "sealed_staging"

    @property
    def checker_work(self) -> Path:
        return self.root / "checker_work"

    @property
    def home(self) -> Path:
        return self.root / "home"

    @property
    def tmp(self) -> Path:
        return self.root / "tmp"


def make_private_dir(path: Path) -> None:
    """Creates ``path`` and any missing parents with explicit ``0o700`` permissions."""
    if path.exists():
        return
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


def make_private_tempdir(prefix: str, *, base_dir: Path | None = None) -> Path:
    """Creates and returns a resolved ``0o700`` temporary directory."""
    raw = tempfile.mkdtemp(prefix=prefix, dir=str(base_dir) if base_dir is not None else None)
    root = Path(raw).resolve()
    os.chmod(root, 0o700)
    return root


def write_new_file(path: Path, data: bytes | memoryview) -> None:
    """Writes ``data`` to a brand-new ``0o600`` regular file using ``O_EXCL | O_NOFOLLOW``."""
    make_private_dir(path.parent)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW, 0o600)
    try:
        view = memoryview(data)
        written = 0
        while written < len(view):
            written += os.write(fd, view[written:])
    finally:
        os.close(fd)


def _chmod_if_not_symlink(target: Path, mode: int) -> None:
    if target.is_symlink():
        return
    with contextlib.suppress(OSError):
        os.chmod(target, mode)


def _chmod_readonly_entry(fpath: Path, preserve_executable: bool) -> None:
    if fpath.is_symlink():
        return
    mode = 0o555 if preserve_executable and (fpath.stat().st_mode & 0o111) else 0o444
    os.chmod(fpath, mode)


def set_tree_readonly(root: Path, *, preserve_executable: bool = False) -> None:
    """Makes all regular files and directories under ``root`` read-only without following links."""
    if not root.exists():
        return
    for dirpath, _dirnames, filenames in os.walk(root, topdown=False, followlinks=False):
        base = Path(dirpath)
        for name in filenames:
            _chmod_readonly_entry(base / name, preserve_executable)
        os.chmod(base, 0o555)


def set_tree_writable(root: Path) -> None:
    """Restores owner write bits across ``root`` so ``rmtree`` succeeds cleanly."""
    if not root.exists():
        return
    with contextlib.suppress(OSError):
        os.chmod(root, 0o700)
    for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        base = Path(dirpath)
        with contextlib.suppress(OSError):
            os.chmod(base, 0o700)
        for name in dirnames:
            _chmod_if_not_symlink(base / name, 0o700)
        for name in filenames:
            _chmod_if_not_symlink(base / name, 0o600)


def cleanup_owned_dir(path: Path) -> None:
    """Restores write permissions on ``path`` and recursively deletes it."""
    set_tree_writable(path)
    shutil.rmtree(path, ignore_errors=True)


def _open_regular_nofollow(path: Path, root_dir: Path) -> tuple[int, int]:
    try:
        fd = os.open(path, os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK)
    except OSError as err:
        raise _UntrustedFileError("invalid_module", is_limit=False) from err
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or not path.resolve().is_relative_to(root_dir.resolve()):
            raise _UntrustedFileError("invalid_module", is_limit=False)
    except BaseException:
        os.close(fd)
        raise
    return fd, st.st_size


def _read_fd_chunks(fd: int, max_bytes: int, budget: Budget) -> bytearray:
    buf = bytearray()
    while True:
        budget.charge(1)
        chunk = os.read(fd, _STREAM_CHUNK_BYTES)
        if not chunk:
            return buf
        if len(buf) + len(chunk) > max_bytes:
            raise _UntrustedFileError("olean_size_limit", is_limit=True)
        buf.extend(chunk)


def read_untrusted_file_nofollow(
    path: Path,
    *,
    root_dir: Path,
    max_bytes: int,
    budget: Budget,
    require_olean_magic: bool = False,
) -> bytes:
    """Reads a regular file under ``root_dir`` via ``O_NOFOLLOW | O_NONBLOCK`` with hard caps."""
    budget.check()
    fd, st_size = _open_regular_nofollow(path, root_dir)
    try:
        if st_size > max_bytes:
            raise _UntrustedFileError("olean_size_limit", is_limit=True)
        with budget.reserve(st_size):
            buf = _read_fd_chunks(fd, max_bytes, budget)
        if require_olean_magic and not is_valid_olean_header(buf):
            raise _UntrustedFileError("invalid_module", is_limit=False)
        return bytes(buf)
    finally:
        os.close(fd)


def _hash_fd_chunks(fd: int, prefix: bytes, budget: Budget) -> bytes:
    hasher = hashlib.sha256(prefix)
    total = 0
    while True:
        budget.charge(1)
        chunk = os.read(fd, _STREAM_CHUNK_BYTES)
        if not chunk:
            return hasher.digest()
        total += len(chunk)
        if total > _MAX_TYPE_REPR_BYTES:
            raise _UntrustedFileError("output_limit", is_limit=True)
        hasher.update(chunk)


def stream_type_repr_digest(path: Path, *, root_dir: Path, prefix: bytes, budget: Budget) -> bytes:
    """Streams ``type_repr`` output through SHA-256 via ``O_NOFOLLOW`` without full buffering."""
    budget.check()
    fd, st_size = _open_regular_nofollow(path, root_dir)
    try:
        if st_size > _MAX_TYPE_REPR_BYTES:
            raise _UntrustedFileError("output_limit", is_limit=True)
        return _hash_fd_chunks(fd, prefix, budget)
    finally:
        os.close(fd)


class _Workspace:
    """Context manager creating and cleaning up an isolated ``0o700`` check workspace."""

    __slots__ = ("_base_dir", "_root")

    def __init__(self, base_dir: Path | None = None) -> None:
        self._base_dir = base_dir
        self._root: Path | None = None

    def __enter__(self) -> _WorkspaceDirs:
        root = make_private_tempdir("dn_v2_ws_", base_dir=self._base_dir)
        self._root = root
        for name in _WORKSPACE_SUBDIRS:
            sub = root / name
            sub.mkdir(mode=0o700)
            os.chmod(sub, 0o700)
        return _WorkspaceDirs(root=root)

    def __exit__(
        self,
        _exc_type: type[BaseException] | None,
        _exc_val: BaseException | None,
        _exc_tb: TracebackType | None,
    ) -> None:
        if self._root is not None:
            cleanup_owned_dir(self._root)
            self._root = None
