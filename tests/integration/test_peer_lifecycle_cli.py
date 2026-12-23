"""Run a two-peer chain through the native CLI and resume a stopped peer."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest

from tests.integration._background_process import BackgroundProcess
from tests.integration._cometbft_rpc_client import CometBFTRPCClient, object_field, string_field
from tests.integration._integration_network import _available_ports
from tests.integration._transactions import signed_transaction

_CLI = (sys.executable, "-m", "discovery_net.entrypoints.cli")


@contextmanager
def _running(home: Path, command: str, *arguments: str) -> Iterator[BackgroundProcess]:
    process = BackgroundProcess(
        command=(*_CLI, command, "--home", str(home), *arguments),
        log_path=home.parent / f"{home.name}-{command}.log",
    )
    try:
        yield process
        subprocess.run((*_CLI, "stop", "--home", str(home)), check=True, timeout=25)
        assert process.wait_for_exit(timeout_seconds=5), process.output()
    finally:
        process.stop()


def _wait_for_height(process: BackgroundProcess, rpc: CometBFTRPCClient, height: int) -> str:
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        process.assert_running()
        try:
            status = rpc.status()
        except OSError:
            time.sleep(0.1)
            continue
        sync = object_field(status, "sync_info")
        if int(string_field(sync, "latest_block_height")) >= height and not sync["catching_up"]:
            return string_field(object_field(status, "node_info"), "id")
        time.sleep(0.1)
    raise AssertionError(f"peer did not reach height {height}\n{process.output()}")


def test_join_sync_stop_and_resume(
    tmp_path: Path, cometbft_binary: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "cometbft").symlink_to(cometbft_binary.resolve())
    monkeypatch.setenv("PATH", str(tmp_path) + os.pathsep + os.environ["PATH"])
    alice, bob = tmp_path / "alice", tmp_path / "bob"
    rpc_a, p2p_a, rpc_b, p2p_b, unused = _available_ports(5)
    unreachable = f"{'1' * 40}@127.0.0.1:{unused}"
    # The public node ID identifies the peer even through a differently named path.
    alias = tmp_path / "follower"
    alias.symlink_to(bob, target_is_directory=True)
    status = (*_CLI, "status", "--home", str(alias))
    source = CometBFTRPCClient(url=f"http://127.0.0.1:{rpc_a}")
    follower = CometBFTRPCClient(url=f"http://127.0.0.1:{rpc_b}")
    ports = ("--rpc-port", str(rpc_a), "--p2p-listen", f"127.0.0.1:{p2p_a}")
    with _running(alice, "quick-start", "--chain-id", "pilot", *ports) as owner:
        node_id = _wait_for_height(owner, source, 1)
        public = json.loads(owner.output().splitlines()[0])
        assert public["node_id"] == node_id
        first = source.broadcast_commit(signed_transaction("pilot", "Before join"))
        join = (
            "--chain-id",
            public["chain_id"],
            "--genesis",
            public["genesis"],
            "--sha256",
            public["sha256"],
            "--peer",
            f"{node_id}@127.0.0.1:{p2p_a}",
            "--peer",
            unreachable,
            "--rpc-port",
            str(rpc_b),
            "--p2p-listen",
            f"127.0.0.1:{p2p_b}",
        )
        with _running(bob, "quick-join", *join) as peer:
            original = _wait_for_height(peer, follower, first)
            assert source.block_app_hash(height=first) == follower.block_app_hash(height=first)
            live = json.loads(subprocess.check_output(status, timeout=10))
            assert live["state"] == "running" and live["node_id"] == original
            assert live["height"] >= first and not live["catching_up"]
            assert live["peer_count"] == 1 and live["connected_peers"] == [node_id]
            assert live["disconnected_peers"] == [unreachable]
            duplicate = subprocess.run(
                (*_CLI, "start", "--home", str(bob)), capture_output=True, timeout=10
            )
            assert duplicate.returncode != 0 and b"already running" in duplicate.stderr

        stopped = json.loads(subprocess.check_output(status, timeout=10))
        assert stopped == {"state": "stopped", "chain_id": "pilot"}
        start = (*_CLI, "start", "--home", str(bob), "--rpc-port", str(unused))
        failed = subprocess.run(
            (*start, "--cometbft-binary", str(tmp_path / "missing-cometbft")),
            capture_output=True,
            timeout=10,
        )
        assert failed.returncode == 1 and failed.stdout == b""
        assert b"missing-cometbft" in failed.stderr and b"Traceback" not in failed.stderr
        assert failed.stderr.count(b"error: ") == 1
        Path(public["genesis"]).unlink()
        second = source.broadcast_commit(signed_transaction("pilot", "While peer is offline"))
        with _running(bob, "start") as restarted:
            assert _wait_for_height(restarted, follower, second) == original
            assert source.block_app_hash(height=second) == follower.block_app_hash(height=second)
