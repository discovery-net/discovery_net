"""Inputs for joining a running chain with a fresh, non-voting Docker node.

The operator supplies the trusted genesis and peer. A joining node cannot
request validator formation, seeding, or a different genesis on restart.
"""

from __future__ import annotations

import re

from pydantic import BaseModel, field_validator

from discovery_net.node.runtime import Endpoint, GenesisTrustAnchor, PeerAddress
from discovery_net.setup.spec import ChainIdStr, DockerBackend, MonikerStr, SafePath


class JoinSpec(BaseModel, frozen=True, extra="forbid"):
    """Describe a peer's local storage, trust anchor and Docker network."""

    chain_id: ChainIdStr
    moniker: MonikerStr
    data_dir: SafePath
    backend: DockerBackend
    genesis: SafePath
    genesis_sha256: str
    peer: PeerAddress
    advertise: str
    p2p_network: MonikerStr
    egress: bool

    @field_validator("advertise")
    @classmethod
    def _advertised_host(cls, value: str) -> str:
        _check_host(value)
        if Endpoint.parse(f"{value}:26656").is_unspecified:
            raise ValueError("advertised host must be dialable")
        return value

    @field_validator("peer")
    @classmethod
    def _peer_address(cls, value: PeerAddress) -> PeerAddress:
        _check_host(value.endpoint.host)
        return value

    def verify_genesis(self) -> None:
        """Reject an incorrect trust anchor before writing any node state."""
        anchor = GenesisTrustAnchor(
            expected_chain_id=self.chain_id, expected_sha256=self.genesis_sha256
        )
        anchor.verify_file(self.genesis)


def _check_host(host: str) -> None:
    # Compose interpolates dollar expressions and CometBFT splits peer lists on commas.
    if not re.fullmatch(r"[a-zA-Z0-9._:\[\]-]+", host):
        raise ValueError("invalid Docker peer host")
