"""Provision a validator or a joining peer through the shared Docker Compose stack.

Only a new chain runs validator formation. Both paths use the same image,
environment, network isolation checks and RPC readiness check.
"""

from __future__ import annotations

import hashlib
import os
import subprocess
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

from discovery_net.setup.interfaces import (
    PartialProvisionState,
    ProvisionedChain,
    ProvisioningInterruptedError,
    SetupError,
)
from discovery_net.setup.join import JoinSpec
from discovery_net.setup.preflight import EnvironmentReport, docker_unavailability_reasons
from discovery_net.setup.spec import (
    ChainSetupSpec,
    compose_project_name,
)
from discovery_net.submission import CometBFTRPCClient, SubmissionError

type _NodeSpec = ChainSetupSpec | JoinSpec
_DEFAULT_IMAGE = "discovery-net-node:local"
_DEFAULT_RPC_READY_TIMEOUT_SECONDS: Final[float] = 120.0
_RPC_POLL_INTERVAL_SECONDS: Final[float] = 1.0


@dataclass(slots=True)
class _ProvisionRun:
    spec: _NodeSpec
    data_dir: Path
    compose_file: Path
    env_file: Path
    project: str
    on_progress: Callable[[str], None] | None
    partial: PartialProvisionState


def host_uid_gid() -> tuple[int, int]:
    """Return host ``(uid, gid)`` on POSIX, falling back to ``(1000, 1000)`` elsewhere."""
    getuid = getattr(os, "getuid", None)
    getgid = getattr(os, "getgid", None)
    if callable(getuid) and callable(getgid):
        uid_val = getuid()
        gid_val = getgid()
        if isinstance(uid_val, int) and isinstance(gid_val, int):
            return uid_val, gid_val
    return 1000, 1000


def compose_environment(
    spec: _NodeSpec,
    *,
    genesis_path: Path,
    genesis_sha256: str,
    uid: int,
    gid: int,
) -> dict[str, str]:
    """Build one set of Compose values for the launch and the saved node environment."""
    moniker = spec.moniker
    node = spec.data_dir.resolve() / moniker
    match spec:
        case JoinSpec():
            advertised, peers = spec.advertise, str(spec.peer)
        case ChainSetupSpec():
            advertised, peers = moniker, ""
    return {
        "COMPOSE_PROJECT_NAME": compose_project_name(spec.chain_id, moniker),
        "DISCOVERY_NET_IMAGE": _DEFAULT_IMAGE,
        "DISCOVERY_NET_UID": str(uid),
        "DISCOVERY_NET_GID": str(gid),
        "NODE_NAME": moniker,
        "CHAIN_ID": spec.chain_id,
        "GENESIS_FILE": str(genesis_path.resolve()),
        "GENESIS_SHA256": genesis_sha256,
        "COMETBFT_DATA_DIRECTORY": str(node / "cometbft-data"),
        "LEDGER_DATA_DIRECTORY": str(node / "ledger-data"),
        "P2P_NETWORK": spec.p2p_network,
        "P2P_ALIAS": moniker,
        "P2P_ADVERTISED": advertised,
        "PERSISTENT_PEERS": peers,
        "RPC_PORT": str(spec.backend.rpc_port),
    }


def compose_down_command(
    env_file: Path,
    compose_file: Path,
    *,
    remove_volumes: bool = False,
) -> tuple[str, ...]:
    """Build the exact ``docker compose ... down`` command for a provisioned node."""
    cmd = [
        "docker",
        "compose",
        "--env-file",
        str(env_file.resolve()),
        "-f",
        str(compose_file.resolve()),
        "down",
    ]
    if remove_volumes:
        cmd.append("-v")
    return tuple(cmd)


class DockerProvisioner:
    """Start a validator or peer using the deployment in ``deploy/docker/``."""

    def __init__(
        self,
        *,
        compose_file: Path | None = None,
        rpc_ready_timeout_seconds: float = _DEFAULT_RPC_READY_TIMEOUT_SECONDS,
    ) -> None:
        self._compose_file = compose_file.resolve() if compose_file is not None else None
        self._rpc_ready_timeout_seconds = rpc_ready_timeout_seconds

    def check_ready(self, spec: _NodeSpec, env: EnvironmentReport) -> tuple[str, ...]:
        """Verify Docker, Docker Compose v2, and ``deploy/docker/compose.yaml`` are available."""
        del spec
        compose_path = self._compose_file or env.compose_file
        return docker_unavailability_reasons(
            env,
            compose_file=compose_path,
            include_recheck_hint=False,
        )

    def provision(
        self,
        spec: _NodeSpec,
        *,
        on_progress: Callable[[str], None] | None = None,
    ) -> ProvisionedChain:
        """Prepare a new chain or validate a join, then start the node and check its RPC."""
        compose_file = self._require_compose_file()
        data_dir = spec.data_dir.resolve()
        run = _ProvisionRun(
            spec=spec,
            data_dir=data_dir,
            compose_file=compose_file,
            env_file=data_dir / f"{spec.moniker}.env",
            project=compose_project_name(spec.chain_id, spec.moniker),
            on_progress=on_progress,
            partial=PartialProvisionState(
                data_dir=data_dir,
                compose_file=compose_file,
            ),
        )
        try:
            return self._execute_provision(run)
        except KeyboardInterrupt as error:
            raise ProvisioningInterruptedError(
                "Provisioning interrupted by user.",
                state=run.partial,
                interrupted=True,
            ) from error
        except (OSError, SetupError) as error:
            raise ProvisioningInterruptedError(
                str(error),
                state=run.partial,
                interrupted=False,
            ) from error

    def _execute_provision(self, run: _ProvisionRun) -> ProvisionedChain:
        uid, gid = host_uid_gid()
        genesis_path, genesis_sha = _prepare_node(run, uid=uid, gid=gid)
        values = compose_environment(
            run.spec, genesis_path=genesis_path, genesis_sha256=genesis_sha, uid=uid, gid=gid
        )
        run.env_file.write_text(
            "".join(f"{key}={value}\n" for key, value in values.items()), encoding="utf-8"
        )
        stop_cmd = compose_down_command(run.env_file, run.compose_file)
        run.partial = PartialProvisionState(
            data_dir=run.data_dir,
            env_file=run.env_file,
            compose_file=run.compose_file,
            stop_command=stop_cmd,
        )
        rpc_url = self._start_and_wait(run, values, stop_command=stop_cmd)
        return ProvisionedChain(
            chain_id=run.spec.chain_id,
            data_dir=run.data_dir,
            rpc_url=rpc_url,
            ledger_path=run.data_dir / run.spec.moniker / "ledger-data" / "artifact-ledger.sqlite",
            env_file=run.env_file,
            compose_file=run.compose_file,
            stop_command=stop_cmd,
        )

    def _start_and_wait(
        self,
        run: _ProvisionRun,
        values: dict[str, str],
        *,
        stop_command: tuple[str, ...],
    ) -> str:
        rpc_url = f"http://127.0.0.1:{run.spec.backend.rpc_port}"
        compose_up = [
            "docker",
            "compose",
            "--env-file",
            str(run.env_file),
            "-f",
            str(run.compose_file),
            "up",
            "-d",
        ]
        _emit(run.on_progress, f"Starting Docker Compose stack ({run.project})...")
        # Compose gives exported shell variables precedence over --env-file.
        _run_cmd(compose_up, env={**os.environ, **values})
        run.partial = PartialProvisionState(
            data_dir=run.data_dir,
            env_file=run.env_file,
            compose_file=run.compose_file,
            containers_started=True,
            stop_command=stop_command,
        )
        _wait_for_rpc_ready(
            rpc_url=rpc_url,
            expected_chain_id=run.spec.chain_id,
            timeout_seconds=self._rpc_ready_timeout_seconds,
            on_progress=run.on_progress,
        )
        return rpc_url

    def _require_compose_file(self) -> Path:
        if self._compose_file is None or not self._compose_file.is_file():
            raise FileNotFoundError("deploy/docker/compose.yaml is required for DockerProvisioner")
        return self._compose_file


def _prepare_node(run: _ProvisionRun, *, uid: int, gid: int) -> tuple[Path, str]:
    """Resolve genesis before the shared Compose launch, forming a validator only for init."""
    match run.spec:
        case JoinSpec() as peer:
            peer.verify_genesis()
            _require_fresh_peer(run)
            _ensure_p2p_network(peer.p2p_network, egress=peer.egress)
            _prepare_workspace(run, allow_existing=False)
            return peer.genesis, peer.genesis_sha256
        case ChainSetupSpec() as chain:
            _prepare_workspace(run, allow_existing=True)
            genesis = _run_container_formation(run, uid=uid, gid=gid)
            _ensure_p2p_network(chain.p2p_network)
            return genesis


def _prepare_workspace(run: _ProvisionRun, *, allow_existing: bool) -> None:
    _ensure_image(run)
    node = run.data_dir / run.spec.moniker
    node.mkdir(parents=True, exist_ok=allow_existing)
    for directory in ("cometbft-data", "ledger-data"):
        (node / directory).mkdir(exist_ok=allow_existing)


def _require_fresh_peer(run: _ProvisionRun) -> None:
    if run.env_file.exists() or (run.data_dir / run.spec.moniker).exists():
        raise SetupError(
            "Node state already exists. Restart with Docker Compose or use a fresh moniker."
        )
    containers = _run_cmd(
        ["docker", "ps", "-aq", "--filter", f"label=com.docker.compose.project={run.project}"]
    )
    if containers.strip():
        raise SetupError(f"Compose project {run.project} already exists. Use a fresh moniker.")


def _ensure_image(run: _ProvisionRun) -> None:
    check = subprocess.run(
        ["docker", "image", "inspect", _DEFAULT_IMAGE], capture_output=True, text=True, check=False
    )
    if check.returncode == 0:
        return
    dockerfile = run.compose_file.parent / "Dockerfile"
    repo_root = dockerfile.parent.parent.parent
    _emit(run.on_progress, f"Building Docker image {_DEFAULT_IMAGE}...")
    _run_cmd(["docker", "build", "-t", _DEFAULT_IMAGE, "-f", str(dockerfile), str(repo_root)])


def _run_container_formation(run: _ProvisionRun, *, uid: int, gid: int) -> tuple[Path, str]:
    moniker = run.spec.moniker
    container_home = f"/work/{moniker}/cometbft-data/cometbft"
    host_home = run.data_dir / moniker / "cometbft-data" / "cometbft"
    genesis_path = run.data_dir / "genesis.json"
    base_cmd = [
        "docker",
        "run",
        "--rm",
        "--user",
        f"{uid}:{gid}",
        "--mount",
        f"type=bind,source={run.data_dir},target=/work",
        _DEFAULT_IMAGE,
    ]
    _ensure_validator_formed(base_cmd, host_home, container_home, run)
    _ensure_genesis_created(base_cmd, genesis_path, run)
    genesis_sha = hashlib.sha256(genesis_path.read_bytes()).hexdigest()
    _run_cmd(
        [
            *base_cmd,
            "discovery-network",
            "install-genesis",
            "--home",
            container_home,
            "--genesis",
            "/work/genesis.json",
            "--chain-id",
            run.spec.chain_id,
            "--genesis-sha256",
            genesis_sha,
        ]
    )
    return genesis_path, genesis_sha


def _ensure_validator_formed(
    base_cmd: list[str], host_home: Path, container_home: str, run: _ProvisionRun
) -> None:
    if host_home.is_dir():
        return
    moniker = run.spec.moniker
    _emit(run.on_progress, f"Initializing validator identity ({moniker})...")
    _run_cmd([*base_cmd, "discovery-network", "initialize-validator", "--home", container_home])
    _run_cmd(
        [
            *base_cmd,
            "discovery-network",
            "export-validator",
            "--home",
            container_home,
            "--output",
            f"/work/validator-{moniker}.json",
            "--name",
            f"validator-{moniker}",
        ]
    )


def _ensure_genesis_created(base_cmd: list[str], genesis_path: Path, run: _ProvisionRun) -> None:
    if genesis_path.is_file():
        return
    _emit(run.on_progress, f"Creating genesis.json for chain {run.spec.chain_id!r}...")
    genesis_time = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    _run_cmd(
        [
            *base_cmd,
            "discovery-network",
            "create-genesis",
            "--output",
            "/work/genesis.json",
            "--chain-id",
            run.spec.chain_id,
            "--genesis-time",
            genesis_time,
            "--validator",
            f"/work/validator-{run.spec.moniker}.json",
        ]
    )


def _ensure_p2p_network(network_name: str, *, egress: bool = False) -> None:
    expected = "false" if egress else "true"
    inspect = subprocess.run(
        ["docker", "network", "inspect", "-f", "{{.Internal}}", network_name],
        capture_output=True,
        text=True,
        check=False,
    )
    if inspect.returncode == 0:
        have_internal = inspect.stdout.strip().lower()
        if have_internal != expected:
            raise SetupError(
                f"Docker P2P network {network_name!r} has Internal={have_internal}, "
                f"but this node requires Internal={expected}. Stop nodes on it "
                f"and run: docker network rm {network_name}"
            )
        return
    flags = [] if egress else ["--internal"]
    _run_cmd(["docker", "network", "create", *flags, network_name])


def _poll_chain_id(client: CometBFTRPCClient) -> str | None:
    try:
        return client.fetch_chain_id()
    except SubmissionError:
        return None


def _wait_for_rpc_ready(
    *,
    rpc_url: str,
    expected_chain_id: str,
    timeout_seconds: float,
    on_progress: Callable[[str], None] | None,
) -> None:
    _emit(
        on_progress,
        f"Waiting for CometBFT RPC at {rpc_url} (CometBFT v0.40 ABCI DNS warmup takes ~40s)...",
    )
    client = CometBFTRPCClient(url=rpc_url)
    deadline = time.monotonic() + timeout_seconds
    while True:
        reported = _poll_chain_id(client)
        if reported is not None:
            _verify_reported_chain_id(reported, expected_chain_id, rpc_url)
            return
        if time.monotonic() >= deadline:
            raise SetupError(
                f"Timed out after {int(timeout_seconds)}s waiting for CometBFT RPC at {rpc_url}"
            )
        time.sleep(_RPC_POLL_INTERVAL_SECONDS)


def _verify_reported_chain_id(reported: str, expected: str, rpc_url: str) -> None:
    if reported != expected:
        raise SetupError(
            f"CometBFT RPC at {rpc_url} reported chain_id {reported!r}, expected {expected!r}"
        )


def _run_cmd(command: list[str], *, env: Mapping[str, str] = os.environ) -> str:
    completed = subprocess.run(command, capture_output=True, text=True, check=False, env=env)
    if completed.returncode != 0:
        detail = (
            completed.stderr.strip() or completed.stdout.strip() or f"exit {completed.returncode}"
        )
        raise SetupError(f"command failed ({' '.join(command[:4])}): {detail}")
    return completed.stdout


def _emit(on_progress: Callable[[str], None] | None, message: str) -> None:
    if on_progress is not None:
        on_progress(message)
