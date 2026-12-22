"""Ed25519 private key file loading with symlink, permission, and size hygiene."""

from __future__ import annotations

import errno
import os
import shlex
import stat
from pathlib import Path
from typing import Final

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import load_pem_private_key

_MAX_PRIVATE_KEY_BYTES: Final[int] = 64 * 1024


def load_ed25519_private_key(path: Path) -> Ed25519PrivateKey:
    """Load and validate an unencrypted Ed25519 PEM key with symlink and permission checks."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except OSError as error:
        if error.errno == errno.ELOOP:
            raise ValueError(f"private key path must not be a symlink: {path}") from error
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"private key path must be a regular file: {path}")
        if os.name == "posix" and (st.st_mode & 0o077) != 0:
            mode = oct(st.st_mode & 0o777)
            raise ValueError(
                f"private key file {path} has overly permissive permissions ({mode}); "
                f"restrict it with: chmod 600 {shlex.quote(str(path))}"
            )
        if st.st_size > _MAX_PRIVATE_KEY_BYTES:
            raise ValueError(f"private key file exceeds {_MAX_PRIVATE_KEY_BYTES} bytes: {path}")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            encoded = stream.read(_MAX_PRIVATE_KEY_BYTES + 1)
    finally:
        os.close(fd)
    if len(encoded) > _MAX_PRIVATE_KEY_BYTES:
        raise ValueError(f"private key file exceeds {_MAX_PRIVATE_KEY_BYTES} bytes: {path}")
    return _decode_ed25519_pem(encoded)


def _decode_ed25519_pem(encoded: bytes) -> Ed25519PrivateKey:
    try:
        private_key = load_pem_private_key(encoded, password=None)
    except (TypeError, ValueError) as error:
        raise ValueError(
            "private key file must contain an unencrypted Ed25519 PEM private key"
        ) from error
    if not isinstance(private_key, Ed25519PrivateKey):
        raise ValueError("private key file must contain an Ed25519 private key")
    return private_key
