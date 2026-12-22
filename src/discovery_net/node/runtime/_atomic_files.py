"""Publish runtime files atomically and sync their directory entries."""

from __future__ import annotations

import os
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path


def replace_file(path: Path, content: bytes, *, mode: int) -> None:
    with _staged_file(path, content, mode) as staged:
        os.replace(staged, path)


def create_file(path: Path, content: bytes, *, mode: int, exists_message: str) -> None:
    with _staged_file(path, content, mode) as staged:
        try:
            os.link(staged, path)
        except FileExistsError:
            raise FileExistsError(exists_message) from None


@contextmanager
def _staged_file(path: Path, content: bytes, mode: int) -> Iterator[Path]:
    """Stage beside the destination and sync its parent after successful publication."""
    descriptor, temporary_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    temporary_path = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "wb") as output:
            output.write(content)
            output.flush()
            os.fsync(output.fileno())
        temporary_path.chmod(mode)
        yield temporary_path
        sync_path(path.parent)
    finally:
        temporary_path.unlink(missing_ok=True)


def sync_path(path: Path) -> None:
    """Sync a file or directory by name."""
    descriptor = os.open(path, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
