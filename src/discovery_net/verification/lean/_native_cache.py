"""Persists one native Lean checker build for a trusted local user.

The cache holds non-executable data in an owner-only directory. A checksum
binds the bytes to the caller's build key and detects corruption. The user
and the configured cache location must be trusted, just like the toolchain.
Only the restored copy in the checker's private workspace can be executed.

Missing, stale or inaccessible entries are cache misses. Atomic replacement
allows concurrent builders without a lock or an eviction policy.
"""

import hashlib
import os
import secrets
import stat
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager, suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from ..budget import Budget, BudgetExceeded
from ._workspace import write_new_file

_ENTRY: Final = "native-v1"
_DIGEST_SIZE: Final = hashlib.sha256().digest_size
_MAX_BYTES: Final = 16 * 1024 * 1024


@contextmanager
def _optional_cache_io() -> Iterator[None]:
    """Skips cache I/O under memory pressure while preserving deadlines and work limits."""
    try:
        yield
    except OSError:
        return
    except BudgetExceeded as err:
        if err.cause != "transient_bytes":
            raise


@contextmanager
def _private_directory(root: Path) -> Iterator[int]:
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise PermissionError("checker cache must be private to the current user")
        yield fd
    finally:
        os.close(fd)


@contextmanager
def _open_entry(root: Path) -> Iterator[tuple[int, int]]:
    """Opens a private regular file and bounds the payload before allocation."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with _private_directory(root) as directory:
        fd = os.open(_ENTRY, flags, dir_fd=directory)
    try:
        info = os.fstat(fd)
        size = info.st_size - _DIGEST_SIZE
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or info.st_mode & 0o177
            or info.st_nlink != 1
            or not 0 < size <= _MAX_BYTES
        ):
            raise OSError("invalid native checker cache entry")
        yield fd, size
    finally:
        os.close(fd)


@dataclass(frozen=True, slots=True)
class NativeCheckerCache:
    """One local build identified by its source, toolchain and compiler options."""

    root: Path
    key: bytes

    def _digest(self, payload: bytes) -> bytes:
        digest = hashlib.sha256(self.key)
        digest.update(payload)
        return digest.digest()

    def _read_payload(self, stack: ExitStack, budget: Budget) -> bytes | None:
        with _optional_cache_io():
            fd, size = stack.enter_context(_open_entry(self.root))
            stack.enter_context(budget.reserve(size))
            checksum = os.read(fd, _DIGEST_SIZE)
            payload = os.read(fd, size)
            if len(payload) == size and self._digest(payload) == checksum:
                return payload
        return None

    def restore(self, destination: Path, budget: Budget) -> bool:
        """Keeps the payload reservation until the private workspace copy is complete."""
        with ExitStack() as stack:
            payload = self._read_payload(stack, budget)
            if payload is None:
                return False
            write_new_file(destination, payload)
            destination.chmod(0o700)
            return True

    def store(self, executable: Path, budget: Budget) -> None:
        """Publishes a probed build. Cache I/O failures leave the fresh build usable."""
        with _optional_cache_io():
            size = executable.stat().st_size
            if not 0 < size <= _MAX_BYTES:
                return
            with (
                budget.reserve(size),
                executable.open("rb") as stream,
                _private_directory(self.root) as directory,
            ):
                self._publish(directory, stream.read(size))

    def _publish(self, directory: int, payload: bytes) -> None:
        name = f".build-{secrets.token_hex(12)}"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        fd = os.open(name, flags, 0o600, dir_fd=directory)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(self._digest(payload))
                stream.write(payload)
            os.replace(name, _ENTRY, src_dir_fd=directory, dst_dir_fd=directory)
        finally:
            with suppress(FileNotFoundError):
                os.unlink(name, dir_fd=directory)
