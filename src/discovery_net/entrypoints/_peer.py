"""Persist peer identity and operator choices separately from CometBFT-managed files.

The role is fixed when the peer is created. Only successful installation
supplies a trust anchor. A restart must never derive trust from the local
genesis file it is about to verify.
"""

from __future__ import annotations

import fcntl
import os
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Annotated, Self

from pydantic import AfterValidator, BaseModel

from discovery_net.node.runtime import GenesisTrustAnchor, replace_file
from discovery_net.node.runtime.peer_address import normalize_node_id


class Peer(BaseModel, extra="forbid", strict=True, frozen=True, hide_input_in_errors=True):
    """Public node identity, role and any trust established during installation."""

    node_id: Annotated[str, AfterValidator(normalize_node_id)]
    validator: bool
    trust: GenesisTrustAnchor | None = None

    @classmethod
    def load(cls, home: Path) -> Self:
        """Read an existing peer without creating any missing state."""
        try:
            return cls.model_validate_json((home / "peer.json").read_bytes())
        except FileNotFoundError as error:
            raise ValueError(f"peer is not initialized: {home}") from error

    def save(self, home: Path) -> None:
        """Publish a complete peer record in the private home directory."""
        replace_file(home / "peer.json", self.model_dump_json(indent=2).encode(), mode=0o600)


@contextmanager
def locked_directory(home: Path, mode: int) -> Iterator[int]:
    """Lock the peer home without waiting or creating any files."""
    try:
        directory = os.open(home, os.O_RDONLY | os.O_DIRECTORY)
    except (FileNotFoundError, NotADirectoryError) as error:
        raise ValueError(f"peer is not initialized: {home}") from error
    try:
        fcntl.flock(directory, mode | fcntl.LOCK_NB)
    except BlockingIOError as error:
        raise BlockingIOError(f"peer home is in use: {home}") from error
    else:
        yield directory
    finally:
        os.close(directory)
