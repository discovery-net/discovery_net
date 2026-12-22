"""Supervise one foreground peer and let a local operator stop it safely.

The application owns the ABCI listener. Its only child replaces itself with
CometBFT. The stop command waits for both to close before reporting success.
"""

from __future__ import annotations

import fcntl
import os
import signal
import socket
import subprocess
import sys
from collections.abc import Iterator
from contextlib import ExitStack, chdir, contextmanager
from pathlib import Path
from types import FrameType

from discovery_net.entrypoints._peer import Network, Peer, launch_settings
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
            directory = owner.enter_context(_locked_directory(home, fcntl.LOCK_EX))
        except BlockingIOError as error:
            raise ValueError(f"peer already running: {home}") from error
        trust, settings = owner.enter_context(launch_settings(home, network))
        control = owner.enter_context(_control_socket(home))
        server = owner.enter_context(_application(home, trust))
        command = _command(home, trust, settings, binary, server.bound_port)
        client = _supervise(owner, command, control, directory)
        if client is None:
            return 0
        with client:
            # Acknowledge only after releasing the peer lock, so restart can be immediate.
            owner.close()
            client.sendall(b"1")
    return 0


def peer_is_running(home: Path) -> bool:
    """Check for an exclusive owner without connecting to the shutdown socket."""
    try:
        with _locked_directory(home, fcntl.LOCK_SH):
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


@contextmanager
def _locked_directory(home: Path, mode: int) -> Iterator[int]:
    directory = os.open(home, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(directory, mode | fcntl.LOCK_NB)
        yield directory
    finally:
        os.close(directory)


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
    owner: ExitStack, command: list[str], control: socket.socket, directory: int
) -> socket.socket | None:
    stopping = False

    def request_stop(_signal: int, _frame: FrameType | None) -> None:
        nonlocal stopping
        stopping = True

    for sig in (signal.SIGINT, signal.SIGTERM):
        previous = signal.signal(sig, request_stop)
        owner.callback(signal.signal, sig, previous)

    # Keep the peer locked if the parent dies while CometBFT is still running.
    child = owner.enter_context(
        subprocess.Popen(command, start_new_session=True, pass_fds=(directory,))
    )
    owner.callback(_shutdown, child)
    while child.poll() is None:
        if stopping:
            return None
        try:
            client, _ = control.accept()
        except TimeoutError:
            continue
        return client
    if child.returncode:
        raise RuntimeError(f"CometBFT exited with code {child.returncode}")
    return None


def _shutdown(child: subprocess.Popen[bytes]) -> None:
    if child.poll() is None:
        child.terminate()
        try:
            child.wait(timeout=_SHUTDOWN_SECONDS)
        except subprocess.TimeoutExpired as error:
            child.kill()
            raise RuntimeError("CometBFT did not shut down gracefully") from error
