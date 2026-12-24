"""Translate native peer commands into typed operations and print public results."""

from __future__ import annotations

import argparse
import json
import shlex
import sys
from pathlib import Path

from discovery_net.entrypoints._formation import (
    create_chain,
    initialize_peer,
    install_genesis,
    read_validator,
    staged_peer,
)
from discovery_net.entrypoints._lifecycle import live_status, peer_is_running, run_peer, stop_peer
from discovery_net.entrypoints._peer import Network, Peer
from discovery_net.node.runtime import Endpoint, GenesisTrustAnchor, PeerAddress
from discovery_net.node.runtime.peer_address import require_distinct_peers


def run_peer_command(arguments: argparse.Namespace) -> int:
    """Convert CLI flags at the boundary and compose the same typed peer operations."""
    result: dict[str, object]
    match arguments.command:
        case "setup":
            return _setup(arguments.cometbft_binary)
        case "start" | "quick-start" | "quick-join":
            return _run_foreground(arguments)
        case "init-peer":
            home: Path = arguments.home
            validator: bool = arguments.validator
            node_id = initialize_peer(home, validator=validator, binary=arguments.cometbft_binary)
            result = {"home": str(home), "node_id": node_id}
            if validator:
                result["validator"] = str(home / "validator.json")
        case "create-chain":
            output: Path = arguments.output
            trust = create_chain(
                output,
                chain_id=arguments.chain_id,
                validators=tuple(read_validator(path) for path in arguments.validator),
                binary=arguments.cometbft_binary,
            )
            result = _chain_details(output, trust)
        case "install-genesis":
            trust = _trust(arguments)
            install_genesis(arguments.home, genesis=arguments.genesis, trust=trust)
            result = {"home": str(arguments.home), "chain_id": trust.expected_chain_id}
        case "stop":
            return stop_peer(arguments.home)
        case "status":
            result = _status(arguments.home)
        case _:
            raise ValueError("unrecognized peer command")
    print(json.dumps(result))
    return 0


def _setup(binary: Path) -> int:
    """Load interactive dependencies only for an operator at a terminal."""
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        raise ValueError("setup requires an interactive terminal")
    try:
        from discovery_net.entrypoints._setup import run_setup
    except ModuleNotFoundError as error:
        if error.name != "questionary":
            raise
        raise ValueError(
            "install the interactive extra with pip install 'discovery-net[setup]'"
        ) from error
    return run_setup(binary=binary)


def _trust(arguments: argparse.Namespace) -> GenesisTrustAnchor:
    return GenesisTrustAnchor(
        expected_chain_id=arguments.chain_id, expected_sha256=arguments.sha256
    )


def _chain_details(genesis: Path, trust: GenesisTrustAnchor) -> dict[str, object]:
    return {
        "chain_id": trust.expected_chain_id,
        "genesis": str(genesis),
        "sha256": trust.expected_sha256,
    }


def _status(home: Path) -> dict[str, object]:
    """Report local formation state and live observations for the current owner."""
    peer = Peer.load(home)
    if peer.trust is None:
        return {"state": "unbound"}
    chain_id = peer.trust.expected_chain_id
    if not peer_is_running(home):
        return {"state": "stopped", "chain_id": chain_id}

    node = live_status(peer)
    if not node.listening:
        raise ValueError(f"peer is not yet listening: {home}")
    connected = {remote.node_id for remote in node.peers}
    return {
        "state": "running",
        "chain_id": chain_id,
        "node_id": node.node_id,
        "height": node.latest_height,
        "catching_up": node.catching_up,
        "peer_count": len(connected),
        "connected_peers": sorted(connected),
        "disconnected_peers": [
            str(address) for address in peer.network.peers if address.node_id not in connected
        ],
    }


def _run_foreground(arguments: argparse.Namespace) -> int:
    home: Path = arguments.home
    binary: Path = arguments.cometbft_binary
    network = _network(arguments)
    match arguments.command:
        case "quick-start":
            _quick_start(home, chain_id=arguments.chain_id, binary=binary)
        case "quick-join":
            return _quick_join(
                home,
                genesis=arguments.genesis,
                trust=_trust(arguments),
                network=network,
                binary=binary,
            )
    return run_peer(home, network=network, binary=binary)


def _quick_start(home: Path, *, chain_id: str, binary: Path) -> None:
    node_id = initialize_peer(home, validator=True, binary=binary)
    genesis = home / "genesis.json"
    trust = create_chain(
        genesis,
        chain_id=chain_id,
        validators=(read_validator(home / "validator.json"),),
        binary=binary,
    )
    install_genesis(home, genesis=genesis, trust=trust)
    print(json.dumps({"node_id": node_id, **_chain_details(genesis, trust)}), flush=True)


def _quick_join(
    home: Path, *, genesis: Path, trust: GenesisTrustAnchor, network: Network, binary: Path
) -> int:
    with staged_peer(home, validator=False, binary=binary) as (staging, node_id):
        install_genesis(staging, genesis=genesis, trust=trust)
    print(json.dumps({"node_id": node_id, "chain_id": trust.expected_chain_id}), flush=True)
    result = 1
    try:
        result = run_peer(home, network=network, binary=binary)
        return result
    finally:
        if result:
            print(
                "Genesis installed. Resume with "
                f"discovery-net start --home {shlex.quote(str(home))} "
                "with corrected --peer and network flags. Repeat --cometbft-binary if used.",
                file=sys.stderr,
            )


def _network(arguments: argparse.Namespace) -> Network:
    supplied = vars(arguments)
    options = {name: supplied[name] for name in Network.model_fields if name in supplied}
    for name, flag in (("p2p_listen", "--p2p-listen"), ("p2p_advertised", "--p2p-advertise")):
        if name not in options:
            continue
        try:
            options[name] = Endpoint.parse(options[name])
        except ValueError as error:
            raise ValueError(f"{flag}: {error}") from error
    if "peers" in options:
        try:
            options["peers"] = tuple(PeerAddress.parse(peer) for peer in options["peers"])
            require_distinct_peers(options["peers"])
        except ValueError as error:
            raise ValueError(f"--peer: {error}") from error
    # Endpoints and peer addresses are already parsed. Only the RPC port is still raw.
    try:
        network = Network.model_validate(options)
    except ValueError as error:
        raise ValueError("--rpc-port must be an integer between 1 and 65535") from error
    if network.p2p_advertised is not None and network.p2p_advertised.is_unspecified:
        raise ValueError("--p2p-advertise must be dialable (host:port)")
    return network
