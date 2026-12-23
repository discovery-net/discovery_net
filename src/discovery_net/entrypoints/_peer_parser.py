"""Register peer commands without loading the native runtime on other CLI paths."""

from __future__ import annotations

import argparse
from pathlib import Path


def add_peer_commands(commands: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    """Add offline peer and chain operations to the existing CLI."""
    initialize = commands.add_parser("init-peer", help="create keys and an empty local ledger")
    initialize.add_argument("--home", required=True, type=Path)
    initialize.add_argument(
        "--validator", action="store_true", help="export a public genesis validator descriptor"
    )
    initialize.add_argument("--cometbft-binary", type=_binary, default=Path("cometbft"))

    create = commands.add_parser("create-chain", help="write genesis from public validators")
    create.add_argument("--chain-id", required=True)
    create.add_argument(
        "--validator", action="append", type=Path, required=True, help="descriptor file, repeatable"
    )
    create.add_argument("--output", type=Path, default=Path("genesis.json"))
    create.add_argument("--cometbft-binary", type=_binary, default=Path("cometbft"))

    install = commands.add_parser("install-genesis", help="bind an initialized peer to a chain")
    install.add_argument("--home", required=True, type=Path)
    install.add_argument("--genesis", required=True, type=Path)
    install.add_argument("--chain-id", required=True)
    install.add_argument("--sha256", required=True, help="independently trusted genesis SHA-256")


def _binary(value: str) -> Path:
    # Preserve explicit ./cometbft instead of searching PATH for the same name.
    return Path(value).absolute() if "/" in value else Path(value)
