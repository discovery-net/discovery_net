"""Form peers and chains offline through the public CometBFT runtime.

A peer owns one CometBFT home and one SQLite ledger. Its P2P node ID is
used for dialing. Only a validator's public descriptor goes into genesis.
Contributor signing keys remain independent of both identities.
"""

from __future__ import annotations

import fcntl
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

from pydantic import ValidationError

from discovery_net.entrypoints._peer import Peer, locked_directory
from discovery_net.node import SQLiteArtifactLedgerStore
from discovery_net.node.runtime import (
    CometBFTGenesisWriter,
    CometBFTValidatorProvisioner,
    GenesisTrustAnchor,
    GenesisValidator,
    ValidatorIdentity,
)


def initialize_peer(home: Path, *, binary: Path, validator: bool = False) -> str:
    """Publish a fresh peer directory and return its public P2P node ID."""
    with staged_peer(home, validator=validator, binary=binary) as (_, node_id):
        return node_id


@contextmanager
def staged_peer(home: Path, *, validator: bool, binary: Path) -> Iterator[tuple[Path, str]]:
    """Yield the private staging directory and node ID before publishing the home.

    A caller can install genesis here. Only a successful exit makes the new
    peer visible at the requested path.
    """
    if home.exists() or home.is_symlink():
        raise FileExistsError(f"peer home already exists: {home}")
    home.parent.mkdir(parents=True, exist_ok=True)
    provisioner = CometBFTValidatorProvisioner(binary=binary)
    with tempfile.TemporaryDirectory(dir=home.parent, prefix=f".{home.name}.") as directory:
        staging = Path(directory)
        identity = provisioner.initialize_home(home=staging / "cometbft")
        peer = Peer(validator=validator, node_id=provisioner.node_id(identity))
        if validator:
            descriptor = local_validator(staging, name=home.name)
            (staging / "validator.json").write_text(descriptor.model_dump_json(indent=2))
        SQLiteArtifactLedgerStore(path=staging / "artifact-ledger.sqlite")
        peer.save(staging)
        yield staging, peer.node_id
        staging.rename(home)


def local_validator(home: Path, *, name: str) -> GenesisValidator:
    """Build a public descriptor from the selected node without changing its home."""
    return CometBFTValidatorProvisioner().genesis_validator(
        ValidatorIdentity(directory=home / "cometbft"), name=name, voting_power=10
    )


def read_validator(path: Path) -> GenesisValidator:
    """Load an externally supplied descriptor without echoing invalid key material."""
    try:
        return GenesisValidator.model_validate_json(path.read_bytes())
    except ValidationError as error:
        raise ValueError("invalid public validator descriptor") from error


def create_chain(
    output: Path, *, chain_id: str, validators: tuple[GenesisValidator, ...], binary: Path
) -> GenesisTrustAnchor:
    """Write one genesis using only public descriptors and return its trust anchor."""
    return CometBFTGenesisWriter(binary=binary).write(
        path=output,
        chain_id=chain_id,
        genesis_time=datetime.now(UTC),
        validators=validators,
    )


def is_genesis_validator(home: Path, *, genesis: Path, trust: GenesisTrustAnchor) -> bool:
    """Preview the node's role in this exact genesis before asking for confirmation."""
    return CometBFTValidatorProvisioner().is_genesis_validator(
        identity=ValidatorIdentity(directory=home / "cometbft"),
        genesis_path=genesis,
        genesis_trust_anchor=trust,
    )


def install_genesis(
    home: Path,
    *,
    genesis: Path,
    trust: GenesisTrustAnchor,
    confirmed_validator: bool | None = None,
) -> None:
    """Require the role confirmed by the operator or the scripted setup expectation."""
    with locked_directory(home, fcntl.LOCK_EX):
        peer = Peer.load(home)
        if peer.trust is not None and peer.trust != trust:
            raise ValueError("peer is already bound to another genesis")
        validator = peer.validator if confirmed_validator is None else confirmed_validator
        # Recheck the supplied bytes and installed home even on an identical retry.
        CometBFTValidatorProvisioner().install_genesis(
            identity=ValidatorIdentity(directory=home / "cometbft"),
            genesis_path=genesis,
            genesis_trust_anchor=trust,
            as_validator=validator,
        )
        if peer.trust is None:
            peer.model_copy(update={"trust": trust, "validator": validator}).save(home)
