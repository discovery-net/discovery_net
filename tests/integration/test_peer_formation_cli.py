"""Exercise offline formation with real node IDs, keys and trusted genesis bytes."""

import hashlib
import json
import re
import shlex
import socket
import subprocess
import sys
from pathlib import Path

import pytest

from discovery_net.entrypoints import _setup_ui
from discovery_net.entrypoints._formation import (
    create_chain,
    initialize_peer,
    install_genesis,
    is_genesis_validator,
    local_validator,
    read_validator,
)
from discovery_net.entrypoints._peer import Peer
from discovery_net.entrypoints._setup import run_setup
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
        genesis,
        chain_id="pilot",
        validators=(read_validator(home / "validator.json"),),
        binary=cometbft_binary,
    )
    install_genesis(home, genesis=genesis, trust=trust)
    record = home / "peer.json"
    original = record.stat()
    install_genesis(home, genesis=genesis, trust=trust)
    assert record.stat().st_ino == original.st_ino

    genesis.write_bytes(genesis.read_bytes() + b"\n")
    with pytest.raises(ValueError, match="SHA-256"):
        install_genesis(home, genesis=genesis, trust=trust)


def test_quick_join_retries_bad_genesis_and_preserves_home_on_launch_failure(
    tmp_path: Path, cometbft_binary: Path
) -> None:
    alice, bob = tmp_path / "alice", tmp_path / "bob"
    node_id = initialize_peer(alice, validator=True, binary=cometbft_binary)
    genesis = tmp_path / "genesis.json"
    trust = create_chain(
        genesis,
        chain_id="pilot",
        validators=(read_validator(alice / "validator.json"),),
        binary=cometbft_binary,
    )
    follower = ("--home", str(bob), "--cometbft-binary", str(cometbft_binary))
    source = ("--chain-id", "pilot", "--peer", f"{node_id}@127.0.0.1:26656")
    join = ("quick-join", *follower, *source, "--genesis", str(genesis), "--sha256")
    assert main((*join, "0" * 64)) == 1
    assert not bob.exists()

    with socket.socket() as occupied:
        occupied.bind(("127.0.0.1", 0))
        occupied.listen()
        launch = (*join, trust.expected_sha256, "--rpc-port", str(occupied.getsockname()[1]))
        failed = subprocess.run(
            (sys.executable, "-m", "discovery_net.entrypoints.cli", *launch),
            capture_output=True,
            text=True,
            timeout=20,
        )
    assert failed.returncode == 1
    assert f"discovery-net start --home {shlex.quote(str(bob))}" in failed.stderr
    peer = Peer.load(bob)
    assert peer.trust == trust
    assert peer.node_id == json.loads(failed.stdout.splitlines()[0])["node_id"]
    assert main((*join, trust.expected_sha256)) == 1
    assert Peer.load(bob) == peer


def test_binding_uses_the_signing_key_and_rechecks_the_confirmed_role(
    tmp_path: Path, cometbft_binary: Path
) -> None:
    alice, bob = tmp_path / "alice", tmp_path / "bob"
    for home in (alice, bob):
        initialize_peer(home, binary=cometbft_binary)
    genesis = tmp_path / "pilot.json"
    trust = create_chain(
        genesis,
        chain_id="pilot",
        validators=(local_validator(alice, name="bob"),),
        binary=cometbft_binary,
    )
    assert is_genesis_validator(alice, genesis=genesis, trust=trust)
    assert not is_genesis_validator(bob, genesis=genesis, trust=trust)
    with pytest.raises(ValueError, match="not a member"):
        install_genesis(bob, genesis=genesis, trust=trust, confirmed_validator=True)
    assert Peer.load(bob).trust is None
    install_genesis(bob, genesis=genesis, trust=trust, confirmed_validator=False)
    peer = Peer.load(bob)
    assert peer.trust == trust and not peer.validator


def test_setup_binds_a_named_node_to_the_suggested_chain(
    tmp_path: Path, cometbft_binary: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    selections = iter(
        [
            "My Nodes",
            "Create node",
            "My Nodes",
            "Back",
            "My Chains",
            "alice",
            "Continue",
            "Create chain",
            "Bind now",
            "alice",
            "Bind node",
            "Exit",
        ]
    )

    def select(message: str, *choices: str) -> str:
        if message == "My Nodes":
            assert "alice  ·  Unbound" in choices
        answer = next(selections)
        assert answer in choices
        return answer

    def field(label: str, default: str) -> str:
        assert re.fullmatch(r"[a-z]+-[a-z]+-[0-9]+", default)
        return "alice" if label == "Node name" else default

    monkeypatch.setattr(_setup_ui, "select", select)
    monkeypatch.setattr(_setup_ui, "field", field)
    assert run_setup(binary=cometbft_binary) == 0
    peer = Peer.load(tmp_path / "run/alice")
    assert peer.trust is not None and peer.validator
    assert not (tmp_path / "run/alice/validator.json").exists()
    genesis = tmp_path / "run/chains" / f"{peer.trust.expected_chain_id}.json"
    assert peer.trust.expected_sha256 == hashlib.sha256(genesis.read_bytes()).hexdigest()
