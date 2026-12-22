"""Persist the operator's choices separately from CometBFT-managed files.

The role is fixed when the peer is created. Only successful installation
supplies a trust anchor. A restart must never derive trust from the local
genesis file it is about to verify.
"""

from __future__ import annotations

from pathlib import Path
from typing import Self

from pydantic import BaseModel

from discovery_net.node.runtime import GenesisTrustAnchor, replace_file


class Peer(BaseModel, extra="forbid", strict=True, frozen=True, hide_input_in_errors=True):
    """Operator inputs for an initialized peer, before or after installation."""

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
