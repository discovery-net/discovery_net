"""Join one Docker node to an existing Discovery Net chain.

The command waits for the local RPC to report the expected chain. Peer
discovery and ledger synchronization continue after the command returns.
"""

from __future__ import annotations

import argparse
import shlex
from pathlib import Path

from discovery_net.node.runtime import PeerAddress
from discovery_net.setup.docker import DockerProvisioner
from discovery_net.setup.interfaces import ProvisioningInterruptedError, SetupError
from discovery_net.setup.join import JoinSpec
from discovery_net.setup.preflight import probe_environment
from discovery_net.setup.spec import DockerBackend, default_p2p_network


def add_join_command(commands: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    """Register the operator inputs for a new non-voting peer."""
    join = commands.add_parser("join", allow_abbrev=False, help="join an existing chain as a peer")
    join.add_argument("--chain-id", required=True, help="trusted chain ID")
    join.add_argument("--moniker", required=True, help="unique local node name")
    join.add_argument("--peer", required=True, type=PeerAddress.parse, metavar="ID@HOST:PORT")
    join.add_argument("--genesis", required=True, type=Path, help="trusted genesis.json path")
    join.add_argument("--genesis-sha256", required=True, help="trusted genesis SHA-256 digest")
    join.add_argument("--data-dir", type=Path, help="node storage root (default: run/<chain-id>)")
    join.add_argument(
        "--rpc-port", type=int, default=26667, help="loopback RPC port (default: 26667)"
    )
    join.add_argument("--compose-file", type=Path, help="override deploy/docker/compose.yaml")
    join.add_argument("--p2p-network", help="Docker network shared with the bootstrap peer")
    join.add_argument("--advertise", metavar="HOST", help="advertised host (default: moniker)")
    join.add_argument("--egress", action="store_true", help="allow outbound P2P for a remote peer")


def run_join(arguments: argparse.Namespace) -> int:
    """Start a fresh peer, reporting the exact stop command even on partial startup."""
    spec = JoinSpec(
        chain_id=arguments.chain_id,
        moniker=arguments.moniker,
        data_dir=arguments.data_dir or Path("run") / arguments.chain_id,
        backend=DockerBackend(rpc_port=arguments.rpc_port),
        genesis=arguments.genesis.resolve(),
        genesis_sha256=arguments.genesis_sha256,
        peer=arguments.peer,
        advertise=arguments.advertise or arguments.moniker,
        p2p_network=arguments.p2p_network or default_p2p_network(arguments.chain_id),
        egress=arguments.egress,
    )
    env = probe_environment(compose_file=arguments.compose_file, rpc_port=spec.backend.rpc_port)
    provisioner = DockerProvisioner(compose_file=env.compose_file)
    issues = provisioner.check_ready(spec, env)
    if issues:
        raise SetupError("\n".join(issues))
    if not env.rpc_port_available:
        raise SetupError(f"RPC port {spec.backend.rpc_port} is busy. Choose another --rpc-port.")
    try:
        chain = provisioner.provision(spec)
    except ProvisioningInterruptedError as error:
        if error.state.stop_command:
            raise SetupError(
                f"{error}\nStop node: {shlex.join(error.state.stop_command)}"
            ) from error
        raise
    print(f"Peer RPC ready at {chain.rpc_url}. Check /status for sync progress.")
    print(f"Ledger: {chain.ledger_path}\nCompose env: {chain.env_file}")
    if chain.stop_command:
        print(f"Stop node: {shlex.join(chain.stop_command)}")
    return 0
