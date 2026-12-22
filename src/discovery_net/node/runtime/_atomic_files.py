"""Atomic file creation and replacement for the node runtime.

Callers prepare the parent directory and choose the final permission bits.
Use ``create_file`` to protect an existing file or ``replace_file`` to allow
overwrites.

Both operations sync the file contents before publishing the new file and
the parent directory afterward. If the directory sync raises ``OSError``,
the new file may already be visible.

Typical usage example:
    create_file(path, content, mode=0o644, exists_message=f"genesis already exists: {path}")
"""

from __future__ import annotations

import os
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path


def replace_file(path: Path, content: bytes, *, mode: int) -> None:
    """Atomically creates or replaces ``path`` with ``content``.

    The new file takes its permissions from ``mode`` even when ``path`` exists.
    """
    with _staged_file(path, content, mode) as staged:
        os.replace(staged, path)


def create_file(path: Path, content: bytes, *, mode: int, exists_message: str) -> None:
    """Creates ``path`` atomically without overwriting an existing entry.

    Raises:
        FileExistsError: With ``exists_message`` if ``path`` already exists,
            even if another writer created it during this call.
    """
    with _staged_file(path, content, mode) as staged:
        try:
            os.link(staged, path)
        except FileExistsError:
            raise FileExistsError(exists_message) from None


@contextmanager
def _staged_file(path: Path, content: bytes, mode: int) -> Iterator[Path]:
    """Yields a temporary path and syncs the parent on successful exit."""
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
    """Syncs a file's contents or a directory's entries to storage.

    To persist a new file and its name, sync the file first and then its
    parent directory.
    """
    descriptor = os.open(path, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
