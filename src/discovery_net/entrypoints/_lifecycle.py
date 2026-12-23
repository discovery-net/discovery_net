"""Supervise one foreground peer and let a local operator stop it safely.

The application owns the ABCI listener. Its only child replaces itself with
CometBFT. The stop command waits for both to close before reporting success.
"""

from __future__ import annotations

import fcntl
import signal
import socket
import subprocess
import sys
from collections.abc import Callable, Iterator
from contextlib import ExitStack, chdir, contextmanager
from pathlib import Path
from types import FrameType

from discovery_net.entrypoints._peer import Network, Peer, locked_directory
from discovery_net.inspector import CometBFTObservationSource
from discovery_net.inspector.models import NodeStatus
from discovery_net.node import (
    ABCIGRPCServer,
    CometBFTABCIAdapter,
    CometBFTCallbackHandler,
    SQLiteArtifactLedgerStore,
    TransactionValidator,
)
from discovery_net.node.runtime import GenesisTrustAnchor

_STOP_SOCKET = ".stop.sock"
_SHUTDOWN_SECONDS = 15


def run_peer(home: Path, *, network: Network, binary: Path) -> int:
    """Serve the installed chain until stop, an interrupt or a child exit."""
    home = home.absolute()
    with ExitStack() as owner:
        try:
            directory = owner.enter_context(locked_directory(home, fcntl.LOCK_EX))
        except BlockingIOError as error:
            raise ValueError(f"peer already running: {home}") from error
        saved = Peer.load(home)
        if saved.trust is None:
            raise ValueError(f"install genesis before starting the peer: {home}")
        peer = saved.for_launch(home, network)
        control = owner.enter_context(_control_socket(home))
        server = owner.enter_context(_application(home, saved.trust))
        command = _command(home, saved.trust, peer.network, binary, server.bound_port)

        def save_when_ready(child: subprocess.Popen[bytes]) -> bool:
            if peer.network == saved.network:
                return True
            try:
                node = live_status(peer)
            except OSError:
                return False  # RPC may still be starting.
            if not node.listening or child.poll() is not None:
                return False
            peer.save(home)
            return True

        return _supervise(owner, command, control, directory, save_when_ready)


def peer_is_running(home: Path) -> bool:
    """Check for an exclusive owner without connecting to the shutdown socket."""
    try:
        with locked_directory(home, fcntl.LOCK_SH):
            return False
    except BlockingIOError:
        return True


def stop_peer(home: Path) -> int:
    """Request graceful shutdown from the foreground owner of this peer."""
    Peer.load(home)
    try:
        with socket.socket(socket.AF_UNIX) as client:
            client.settimeout(_SHUTDOWN_SECONDS + 5)
            with chdir(home):
                client.connect(_STOP_SOCKET)
            if client.recv(1) != b"1":
                raise RuntimeError("peer shutdown was not confirmed")
    except (FileNotFoundError, ConnectionRefusedError) as error:
        raise ValueError(f"peer is not running: {home}") from error
    return 0


def live_status(peer: Peer) -> NodeStatus:
    """Read a local node only if it matches the installed chain and public P2P ID."""
    url = f"http://127.0.0.1:{peer.network.rpc_port}"
    node = CometBFTObservationSource(url=url).status()
    if (
        peer.trust is None
        or node.chain_id != peer.trust.expected_chain_id
        or node.node_id != peer.node_id
    ):
        raise ValueError(f"RPC at {url} does not match the configured peer")
    return node


@contextmanager
def _control_socket(home: Path) -> Iterator[socket.socket]:
    with ExitStack() as resources:
        control = resources.enter_context(socket.socket(socket.AF_UNIX))
        path = home / _STOP_SOCKET
        if path.is_socket():
            path.unlink()
        # AF_UNIX limits the path length. Bind before starting any server threads.
        with chdir(home):
            control.bind(_STOP_SOCKET)
        resources.callback(path.unlink, missing_ok=True)
        path.chmod(0o600)
        control.listen(1)
        control.settimeout(0.2)
        yield control


def _application(home: Path, trust: GenesisTrustAnchor) -> ABCIGRPCServer:
    handler = CometBFTCallbackHandler(
        validator=TransactionValidator(expected_chain_id=trust.expected_chain_id),
        store=SQLiteArtifactLedgerStore(path=home / "artifact-ledger.sqlite"),
    )
    return ABCIGRPCServer(
        adapter=CometBFTABCIAdapter(handler=handler), listen_address="127.0.0.1:0"
    )


def _command(
    home: Path,
    trust: GenesisTrustAnchor,
    network: Network,
    binary: Path,
    abci_port: int,
) -> list[str]:
    comet = home / "cometbft"
    command = [
        sys.executable,
        "-m",
        "discovery_net.node.runtime.process",
        f"--home={comet}",
        f"--moniker={home.name}",
        f"--genesis={comet / 'config' / 'genesis.json'}",
        f"--genesis-sha256={trust.expected_sha256}",
        f"--chain-id={trust.expected_chain_id}",
        f"--abci-endpoint=127.0.0.1:{abci_port}",
        f"--rpc-listen-endpoint=127.0.0.1:{network.rpc_port}",
        f"--p2p-listen-endpoint={network.p2p_listen}",
        f"--persistent-peers={','.join(map(str, network.peers))}",
        f"--cometbft-binary={binary}",
    ]
    if network.p2p_advertised is not None:
        command.append(f"--p2p-advertised-endpoint={network.p2p_advertised}")
    if network.p2p_listen.host in {"127.0.0.1", "::1", "localhost"}:
        command.extend(("--no-address-book-strict", "--allow-duplicate-ip"))
    return command


def _supervise(
    owner: ExitStack,
    command: list[str],
    control: socket.socket,
    directory: int,
    save_when_ready: Callable[[subprocess.Popen[bytes]], bool],
) -> int:
    stopping = False

    def request_stop(_signal: int, _frame: FrameType | None) -> None:
        nonlocal stopping
        stopping = True

    for sig in (signal.SIGINT, signal.SIGTERM):
        previous = signal.signal(sig, request_stop)
        owner.callback(signal.signal, sig, previous)

    # Inherit the peer lock across parent death and reserve stdout for quick-command JSON.
    child = owner.enter_context(
        subprocess.Popen(command, start_new_session=True, pass_fds=(directory,), stdout=2)
    )
    owner.callback(_shutdown, child)
    ready = False
    while child.poll() is None:
        if stopping:
            return 0
        if not ready:
            ready = save_when_ready(child)
        try:
            client, _ = control.accept()
        except TimeoutError:
            continue
        with client:
            owner.close()  # Release the peer lock before acknowledging, for immediate restart.
            client.sendall(b"1")
        return 0
    # Both the launcher and CometBFT report their own errors on inherited stderr.
    if child.returncode < 0:
        raise RuntimeError(f"CometBFT terminated by signal {-child.returncode}")
    return 1 if child.returncode else 0


def _shutdown(child: subprocess.Popen[bytes]) -> None:
    if child.poll() is None:
        child.terminate()
        try:
            child.wait(timeout=_SHUTDOWN_SECONDS)
        except subprocess.TimeoutExpired as error:
            child.kill()
            raise RuntimeError("CometBFT did not shut down gracefully") from error
