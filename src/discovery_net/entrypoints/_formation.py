"""Form peers and chains offline through the public CometBFT runtime.

A peer owns one CometBFT home and one SQLite ledger. Its P2P node ID is
used for dialing. Only a validator's public descriptor goes into genesis.
Contributor signing keys remain independent of both identities.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import tempfile
from datetime import UTC, datetime
from pathlib import Path

from pydantic import ValidationError

from discovery_net.entrypoints._peer import Peer
from discovery_net.node import SQLiteArtifactLedgerStore
from discovery_net.node.runtime import (
    CometBFTGenesisWriter,
    CometBFTValidatorProvisioner,
    GenesisTrustAnchor,
    GenesisValidator,
    ValidatorIdentity,
)


def run_formation(arguments: argparse.Namespace) -> int:
    """Translate CLI input once and report only public formation results."""
    match arguments.command:
        case "init-peer":
            node_id = initialize_peer(
                arguments.home, validator=arguments.validator, binary=arguments.cometbft_binary
            )
            result = {"home": str(arguments.home), "node_id": node_id}
            if arguments.validator:
                result["validator"] = str(arguments.home / "validator.json")
        case "create-chain":
            trust = create_chain(
                arguments.output,
                chain_id=arguments.chain_id,
                validators=tuple(arguments.validator),
                binary=arguments.cometbft_binary,
            )
            result = {
                "chain_id": trust.expected_chain_id,
                "genesis": str(arguments.output),
                "sha256": trust.expected_sha256,
            }
        case "install-genesis":
            trust = GenesisTrustAnchor(
                expected_chain_id=arguments.chain_id, expected_sha256=arguments.sha256
            )
            install_genesis(arguments.home, genesis=arguments.genesis, trust=trust)
            result = {"home": str(arguments.home), "chain_id": trust.expected_chain_id}
        case _:
            raise ValueError("unrecognized peer command")
    print(json.dumps(result))
    return 0


def initialize_peer(home: Path, *, validator: bool, binary: Path) -> str:
    """Publish a fresh peer directory and return its public P2P node ID.

    Build in a private sibling directory so interrupted initialization never
    leaves a partially usable home. Existing peer directories are preserved.
    """
    if home.exists() or home.is_symlink():
        raise FileExistsError(f"peer home already exists: {home}")
    home.parent.mkdir(parents=True, exist_ok=True)
    provisioner = CometBFTValidatorProvisioner(binary=binary)
    with tempfile.TemporaryDirectory(dir=home.parent, prefix=f".{home.name}.") as directory:
        staging = Path(directory)
        identity = provisioner.initialize_home(home=staging / "cometbft")
        node_id = _node_id(binary, identity.directory)
        if validator:
            descriptor = provisioner.genesis_validator(identity, name=home.name, voting_power=10)
            (staging / "validator.json").write_text(descriptor.model_dump_json(indent=2))
        SQLiteArtifactLedgerStore(path=staging / "artifact-ledger.sqlite")
        Peer(validator=validator).save(staging)
        staging.rename(home)
    return node_id


def _node_id(binary: Path, home: Path) -> str:
    try:
        result = subprocess.run(
            (binary, "show-node-id", "--home", home),
            timeout=30,
            capture_output=True,
            check=True,
            text=True,
        )
    except subprocess.SubprocessError as error:
        raise RuntimeError("could not read CometBFT node ID") from error
    return result.stdout.strip()


def create_chain(
    output: Path, *, chain_id: str, validators: tuple[Path, ...], binary: Path
) -> GenesisTrustAnchor:
    """Write one genesis using only public descriptors and return its trust anchor."""
    try:
        descriptors = tuple(
            GenesisValidator.model_validate_json(p.read_bytes()) for p in validators
        )
    except ValidationError as error:
        # A mistaken input may be a private key file. Never echo its contents.
        raise ValueError("invalid public validator descriptor") from error
    return CometBFTGenesisWriter(binary=binary).write(
        path=output,
        chain_id=chain_id,
        genesis_time=datetime.now(UTC),
        validators=descriptors,
    )


def install_genesis(home: Path, *, genesis: Path, trust: GenesisTrustAnchor) -> None:
    """Bind the peer with its original role and retain the verified trust inputs."""
    peer = Peer.load(home)
    if peer.trust is not None and peer.trust != trust:
        raise ValueError("peer is already bound to another genesis")
    CometBFTValidatorProvisioner().install_genesis(
        identity=ValidatorIdentity(directory=home / "cometbft"),
        genesis_path=genesis,
        genesis_trust_anchor=trust,
        as_validator=peer.validator,
    )
    peer.model_copy(update={"trust": trust}).save(home)
