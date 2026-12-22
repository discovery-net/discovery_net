"""Compose native peer commands from the same offline and foreground operations.

Only the two quick commands create a new home before starting. After the
first launch, use start on that home to resume with the same keys and ledger.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from discovery_net.entrypoints._formation import (
    create_chain,
    initialize_peer,
    install_genesis,
    run_formation,
)
from discovery_net.entrypoints._lifecycle import peer_is_running, run_peer, stop_peer
from discovery_net.entrypoints._peer import Network, Peer
from discovery_net.inspector import CometBFTObservationSource
from discovery_net.node.runtime import Endpoint, GenesisTrustAnchor, PeerAddress


def run_peer_command(arguments: argparse.Namespace) -> int:
    """Dispatch a native command, parsing network flags before creating any files."""
    if arguments.command in ("init-peer", "create-chain", "install-genesis"):
        return run_formation(arguments)
    if arguments.command == "status":
        print(json.dumps(_status(arguments.home)))
        return 0
    if arguments.command == "stop":
        return stop_peer(arguments.home)

    home: Path = arguments.home
    binary: Path = arguments.cometbft_binary
    network = _network(arguments)
    match arguments.command:
        case "quick-start":
            _quick_start(home, chain_id=arguments.chain_id, binary=binary)
        case "quick-join":
            trust = GenesisTrustAnchor(
                expected_chain_id=arguments.chain_id, expected_sha256=arguments.sha256
            )
            node_id = initialize_peer(home, validator=False, binary=binary)
            install_genesis(home, genesis=arguments.genesis, trust=trust)
            print(json.dumps({"node_id": node_id, "chain_id": trust.expected_chain_id}), flush=True)
        case "start":
            pass
        case _:
            raise ValueError("unrecognized peer command")
    return run_peer(home, network=network, binary=binary)


def _status(home: Path) -> dict[str, object]:
    """Report local formation state and live observations for the current owner."""
    peer = Peer.load(home)
    if peer.trust is None:
        return {"state": "unbound"}
    chain_id = peer.trust.expected_chain_id
    if not peer_is_running(home):
        return {"state": "stopped", "chain_id": chain_id}

    url = f"http://127.0.0.1:{peer.network.rpc_port}"
    node = CometBFTObservationSource(url=url).observe()
    if node.chain_id != chain_id or node.moniker != home.absolute().name:
        raise ValueError(f"RPC at {url} does not match the peer at {home}")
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


def _quick_start(home: Path, *, chain_id: str, binary: Path) -> None:
    node_id = initialize_peer(home, validator=True, binary=binary)
    genesis = home / "genesis.json"
    trust = create_chain(
        genesis, chain_id=chain_id, validators=(home / "validator.json",), binary=binary
    )
    install_genesis(home, genesis=genesis, trust=trust)
    print(
        json.dumps(
            {
                "node_id": node_id,
                "chain_id": chain_id,
                "genesis": str(genesis),
                "sha256": trust.expected_sha256,
            }
        ),
        flush=True,
    )


def _network(arguments: argparse.Namespace) -> Network:
    supplied = vars(arguments)
    options = {name: supplied[name] for name in Network.model_fields if name in supplied}
    for name in ("p2p_listen", "p2p_advertised"):
        if name in options:
            options[name] = Endpoint.parse(options[name])
    if "peers" in options:
        options["peers"] = tuple(PeerAddress.parse(peer) for peer in options["peers"])
    return Network.model_validate(options)
