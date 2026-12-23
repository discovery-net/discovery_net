"""Exercise offline formation with real node IDs, keys and trusted genesis bytes."""

import hashlib
import json
from pathlib import Path

import pytest

from discovery_net.entrypoints._formation import create_chain, initialize_peer, install_genesis
from discovery_net.entrypoints._peer import Peer
from discovery_net.entrypoints.cli import main
from discovery_net.node.runtime import GenesisValidator


def test_form_chain_and_bind_both_roles(
    tmp_path: Path, cometbft_binary: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    binary = ("--cometbft-binary", str(cometbft_binary))
    alice, bob = tmp_path / "alice", tmp_path / "bob"
    assert main(("init-peer", "--home", str(alice), "--validator", *binary)) == 0
    validator = json.loads(capsys.readouterr().out)
    descriptor = Path(validator["validator"])
    GenesisValidator.model_validate_json(descriptor.read_bytes())
    assert main(("init-peer", "--home", str(bob), *binary)) == 0
    peer = json.loads(capsys.readouterr().out)
    assert peer["node_id"] != validator["node_id"]
    assert Peer.load(bob).node_id == peer["node_id"]
    assert not (bob / "validator.json").exists()
    assert main(("init-peer", "--home", str(bob), *binary)) == 1

    genesis = tmp_path / "chain.json"
    chain = ("--chain-id", "pilot")
    create = ("create-chain", *chain, "--validator", str(descriptor), "--output", str(genesis))
    assert main((*create, *binary)) == 0
    digest = json.loads(capsys.readouterr().out)["sha256"]
    assert hashlib.sha256(genesis.read_bytes()).hexdigest() == digest
    install = ("install-genesis", *chain, "--genesis", str(genesis), "--sha256")
    assert main((*install, "0" * 64, "--home", str(bob))) == 1
    assert "SHA-256" in capsys.readouterr().err
    assert Peer.load(bob).trust is None
    assert main(("status", "--home", str(bob))) == 0
    assert json.loads(capsys.readouterr().out) == {"state": "unbound"}

    for home in (alice, bob):
        assert main((*install, digest, "--home", str(home))) == 0
        assert (home / "artifact-ledger.sqlite").is_file()
        assert (home / "cometbft/config/genesis.json").read_bytes() == genesis.read_bytes()
        trust = Peer.load(home).trust
        assert trust is not None and trust.expected_sha256 == digest


def test_install_retry_reverifies_genesis_without_replacing_peer_record(
    tmp_path: Path, cometbft_binary: Path
) -> None:
    home = tmp_path / "alice"
    genesis = tmp_path / "genesis.json"
    initialize_peer(home, validator=True, binary=cometbft_binary)
    trust = create_chain(
        genesis, chain_id="pilot", validators=(home / "validator.json",), binary=cometbft_binary
    )
    install_genesis(home, genesis=genesis, trust=trust)
    record = home / "peer.json"
    original = record.stat()
    install_genesis(home, genesis=genesis, trust=trust)
    assert record.stat().st_ino == original.st_ino

    genesis.write_bytes(genesis.read_bytes() + b"\n")
    with pytest.raises(ValueError, match="SHA-256"):
        install_genesis(home, genesis=genesis, trust=trust)
