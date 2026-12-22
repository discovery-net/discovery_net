"""Persist the operator's choices separately from CometBFT-managed files.

The role is fixed when the peer is created. Only successful installation
supplies a trust anchor. A restart must never derive trust from the local
genesis file it is about to verify.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Self

from pydantic import BaseModel, Field

from discovery_net.node.runtime import Endpoint, GenesisTrustAnchor, PeerAddress, replace_file


class Network(BaseModel, extra="forbid", frozen=True):
    """Network choices for one peer. Unspecified CLI flags retain their saved values."""

    rpc_port: int = Field(default=26657, ge=1, le=65535)
    p2p_listen: Endpoint = Endpoint(host="127.0.0.1", port=26656)
    p2p_advertised: Endpoint | None = None
    peers: tuple[PeerAddress, ...] = ()


class Peer(BaseModel, extra="forbid", strict=True, frozen=True, hide_input_in_errors=True):
    """Operator inputs for an initialized peer, before or after installation."""

    validator: bool
    trust: GenesisTrustAnchor | None = None
    network: Network = Network()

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
def launch_settings(home: Path, network: Network) -> Iterator[tuple[GenesisTrustAnchor, Network]]:
    """Apply overrides under the peer lock and restore prior settings on failure.

    Keep the runtime authoritative for validation. A rejected launch, including
    a port bind error, must leave plain start usable with the previous options.
    """
    peer = Peer.load(home)
    if peer.trust is None:
        raise ValueError(f"install genesis before starting the peer: {home}")
    if not (home / "artifact-ledger.sqlite").is_file():
        raise ValueError(f"peer ledger is missing: {home}")
    if not (home / "cometbft/config/genesis.json").is_file():
        raise ValueError(f"installed genesis is missing: {home}")

    settings = Network.model_validate(
        peer.network.model_dump() | network.model_dump(exclude_unset=True)
    )
    if settings == peer.network:
        yield peer.trust, settings
        return
    peer.model_copy(update={"network": settings}).save(home)
    try:
        yield peer.trust, settings
    except BaseException:
        peer.save(home)
        raise
