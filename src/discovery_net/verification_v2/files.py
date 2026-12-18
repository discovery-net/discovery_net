"""Read only bounded regular files from isolated subprocess outputs."""

import os
import stat
from pathlib import Path

from .model import FailureKind, Incomplete, Rejected

MAX_CHECKER_RESPONSE_BYTES = 1024 * 1024


class OleanSizeLimitError(Incomplete):
    def __init__(self, message: str) -> None:
        super().__init__(message, FailureKind.OLEAN_SIZE_LIMIT)


class OleanIntegrityError(Rejected):
    """An invalid output from the compiler."""


def read_module(root: Path, path: Path, limit: int) -> bytes:
    """Collect immutable bytes after exit, disallowing symlinks in every component."""
    if path.resolve() != path or not path.is_relative_to(root) or not path.is_file():
        raise OleanIntegrityError(f"expected a regular olean in output directory for {path.name}")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(path, flags), "rb") as reader:
        info = os.fstat(reader.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise OleanIntegrityError("invalid olean file type")
        if info.st_size > limit:
            raise OleanSizeLimitError(f"compiled olean '{path.name}' exceeds limit {limit}")
        data = reader.read(info.st_size + 1)
    if len(data) != info.st_size:
        raise OleanIntegrityError("compiled olean changed while reading")
    if path.suffix == ".olean" and not data.startswith(b"olean"):
        raise OleanIntegrityError("invalid olean magic header")
    return data


def read_bounded_text(path: Path, *, max_bytes: int = MAX_CHECKER_RESPONSE_BYTES) -> str:
    """Read a bounded, UTF-8 encoded checker response."""
    with path.open("rb") as handle:
        data = handle.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise OleanSizeLimitError(f"response file '{path.name}' exceeded maximum size")
    return data.decode("utf-8")
