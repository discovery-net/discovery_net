"""Offline checks for the join CLI's trust boundary and Docker network policy."""

from __future__ import annotations

import hashlib
import subprocess
from pathlib import Path

import pytest

from discovery_net.entrypoints.cli import main
from tests._setup_fakes import COMPOSE_FILE


@pytest.fixture
def join_args(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Prepare a trusted genesis and keep the CLI independent of local Docker tools."""
    monkeypatch.setattr(
        "discovery_net.setup.docker.require_docker_compose", lambda _path: COMPOSE_FILE
    )
    monkeypatch.setattr("discovery_net.entrypoints._join.require_free_rpc_port", lambda _port: None)
    genesis = tmp_path / "genesis.json"
    genesis.write_text('{"chain_id":"demo"}', encoding="utf-8")
    return [
        "join",
        "--moniker=node-b",
        "--chain-id=demo",
        f"--data-dir={tmp_path}",
        f"--peer={'a' * 40}@node-a:26656",
        f"--genesis={genesis}",
        f"--genesis-sha256={hashlib.sha256(genesis.read_bytes()).hexdigest()}",
    ]


@pytest.mark.parametrize(
    ("flag", "reason"),
    [
        ("--chain-id=other", "chain ID does not match"),
        ("--genesis-sha256=" + "0" * 64, "SHA-256 does not match"),
        ("--advertise=bad\nRPC_PORT=9999", "invalid Docker peer host"),
    ],
)
def test_join_rejects_invalid_inputs_before_writing(
    tmp_path: Path, join_args: list[str], capsys: pytest.CaptureFixture[str], flag: str, reason: str
) -> None:
    assert main([*join_args, flag]) == 1
    assert reason in capsys.readouterr().err
    assert not (tmp_path / "node-b").exists()
    assert not (tmp_path / "node-b.env").exists()


def test_join_preserves_existing_node(tmp_path: Path, join_args: list[str]) -> None:
    env = tmp_path / "node-b.env"
    env.write_text("existing", encoding="utf-8")
    assert main(join_args) == 1
    assert env.read_text(encoding="utf-8") == "existing"


def test_remote_join_uses_supplied_identity_and_explicit_egress(
    tmp_path: Path,
    join_args: list[str],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    commands: list[list[str]] = []

    def record(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        commands.append(cmd)
        if cmd[:2] == ["docker", "compose"]:
            env = kwargs["env"]
            assert isinstance(env, dict)
            assert env["COMPOSE_PROJECT_NAME"] == "discovery-demo-node-b"
            assert env["PERSISTENT_PEERS"] == peer
        missing = cmd[:3] == ["docker", "network", "inspect"]
        return subprocess.CompletedProcess(cmd, int(missing), stdout="", stderr="")

    monkeypatch.setenv("COMPOSE_PROJECT_NAME", "unrelated-project")
    monkeypatch.setenv("PERSISTENT_PEERS", "unrelated-peer")
    monkeypatch.setattr("discovery_net.setup.docker.subprocess.run", record)
    monkeypatch.setattr(
        "discovery_net.setup.docker.CometBFTRPCClient.fetch_chain_id", lambda _self: "demo"
    )
    peer = f"{'b' * 40}@peer.example.com:26656"
    remote = ["--egress", "--p2p-network=outbound", "--advertise=203.0.113.8", f"--peer={peer}"]
    assert main([*join_args, *remote]) == 0
    assert "docker compose -p discovery-demo-node-b " in capsys.readouterr().out
    assert ["docker", "network", "create", "outbound"] in commands
    assert all("discovery-network" not in cmd for cmd in commands)
    env = (tmp_path / "node-b.env").read_text(encoding="utf-8").splitlines()
    assert f"PERSISTENT_PEERS={peer}" in env
    assert "P2P_ADVERTISED=203.0.113.8" in env
    assert "P2P_NETWORK=outbound" in env
