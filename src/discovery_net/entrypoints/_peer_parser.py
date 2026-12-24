"""Register peer commands without loading the native runtime on other CLI paths."""

from __future__ import annotations

import argparse
from pathlib import Path


def add_peer_commands(commands: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    """Add offline formation, lifecycle and convenience commands."""
    setup = commands.add_parser("setup", help="prepare nodes and genesis interactively")
    setup.add_argument("--cometbft-binary", type=_binary, default=Path("cometbft"))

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
    _add_trust(install)

    start = commands.add_parser("start", help="run a prepared peer in the foreground")
    _add_start(start)
    status = commands.add_parser(
        "status", help="show local peer state, connections and sync progress"
    )
    status.add_argument("--home", required=True, type=Path)
    stop = commands.add_parser("stop", help="stop the foreground owner of a peer")
    stop.add_argument("--home", required=True, type=Path)

    quick = commands.add_parser("quick-start", help="create a one-validator chain and start it")
    quick.add_argument("--chain-id", required=True)
    _add_start(quick)
    join = commands.add_parser("quick-join", help="create a nonvoting peer and start syncing")
    _add_trust(join)
    _add_start(join, require_peer=True)


def _add_trust(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--genesis", required=True, type=Path)
    parser.add_argument("--chain-id", required=True)
    parser.add_argument("--sha256", required=True, help="independently trusted genesis SHA-256")


def _add_start(parser: argparse.ArgumentParser, *, require_peer: bool = False) -> None:
    parser.add_argument("--home", required=True, type=Path)
    parser.add_argument("--cometbft-binary", type=_binary, default=Path("cometbft"))
    parser.add_argument(
        "--rpc-port", type=int, default=argparse.SUPPRESS, help="loopback RPC port (default 26657)"
    )
    parser.add_argument(
        "--p2p-listen", default=argparse.SUPPRESS, help="listen address (default 127.0.0.1:26656)"
    )
    parser.add_argument(
        "--p2p-advertise",
        dest="p2p_advertised",
        default=argparse.SUPPRESS,
        help="dialable P2P host:port to advertise",
    )
    parser.add_argument(
        "--peer",
        dest="peers",
        action="append",
        default=argparse.SUPPRESS,
        required=require_peer,
        help="node_id@host:port, repeat for each persistent peer",
    )


def _binary(value: str) -> Path:
    # Preserve explicit ./cometbft instead of searching PATH for the same name.
    return Path(value).absolute() if "/" in value else Path(value)
