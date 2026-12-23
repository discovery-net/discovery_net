"""Translate native peer commands into typed operations and print public results."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from discovery_net.entrypoints._formation import create_chain, initialize_peer, install_genesis
from discovery_net.node.runtime import GenesisTrustAnchor


def run_peer_command(arguments: argparse.Namespace) -> int:
    """Translate CLI input once and report only public formation results."""
    match arguments.command:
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
                validators=tuple(arguments.validator),
                binary=arguments.cometbft_binary,
            )
            result = {
                "chain_id": trust.expected_chain_id,
                "genesis": str(output),
                "sha256": trust.expected_sha256,
            }
        case "install-genesis":
            home = arguments.home
            trust = GenesisTrustAnchor(
                expected_chain_id=arguments.chain_id, expected_sha256=arguments.sha256
            )
            install_genesis(home, genesis=arguments.genesis, trust=trust)
            result = {"home": str(home), "chain_id": trust.expected_chain_id}
        case _:
            raise ValueError("unrecognized peer command")
    print(json.dumps(result))
    return 0
