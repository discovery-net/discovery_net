"""Persist peer identity and operator choices separately from CometBFT-managed files.

An unbound peer has no voting role. Its validator flag records the expected
role for scripted installation. Once bound, the flag records membership in
the trusted genesis. A restart must never derive trust from the local file.
"""

from __future__ import annotations

import fcntl
import os
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Annotated, Self

from pydantic import AfterValidator, BaseModel, Field, ValidationError

from discovery_net.node.runtime import Endpoint, GenesisTrustAnchor, PeerAddress, replace_file
from discovery_net.node.runtime.peer_address import normalize_node_id


class Network(BaseModel, extra="forbid", frozen=True):
    """Network choices for one peer. Unspecified CLI flags retain their saved values."""

    rpc_port: int = Field(default=26657, ge=1, le=65535)
    p2p_listen: Endpoint = Endpoint(host="127.0.0.1", port=26656)
    p2p_advertised: Endpoint | None = None
    peers: tuple[PeerAddress, ...] = ()


class Peer(BaseModel, extra="forbid", strict=True, frozen=True, hide_input_in_errors=True):
    """Public node identity, installation settings and established trust."""

    node_id: Annotated[str, AfterValidator(normalize_node_id)]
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
        except ValidationError as error:
            raise ValueError(f"invalid peer configuration: {home / 'peer.json'}") from error

    def for_launch(self, home: Path, overrides: Network) -> Self:
        """Check local prerequisites and combine saved settings with explicit flags."""
        if not (home / "artifact-ledger.sqlite").is_file():
            raise ValueError(f"peer ledger is missing: {home}")
        if not (home / "cometbft/config/genesis.json").is_file():
            raise ValueError(f"installed genesis is missing: {home}")
        network = Network.model_validate(
            self.network.model_dump() | overrides.model_dump(exclude_unset=True)
        )
        return self.model_copy(update={"network": network})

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
