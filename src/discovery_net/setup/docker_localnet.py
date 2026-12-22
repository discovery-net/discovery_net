"""Docker Compose single-validator localnet ``ChainProvisioner``.

Drives ``localnet/Dockerfile`` and ``localnet/compose.yaml`` directly using
``subprocess.run(..., shell=False)`` and polls CometBFT RPC readiness through
``CometBFTRPCClient``. Every chain receives distinct ``COMPOSE_PROJECT_NAME``,
``P2P_NETWORK``, and resolved absolute paths in ``<data_dir>/<moniker>.env``.
"""

from __future__ import annotations

import hashlib
import os
import subprocess
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

from discovery_net.setup.interfaces import (
    PartialProvisionState,
    ProvisionedChain,
    ProvisioningInterruptedError,
)
from discovery_net.setup.preflight import EnvironmentReport
from discovery_net.setup.spec import (
    ChainSetupSpec,
    compose_project_name,
    default_p2p_network,
)
from discovery_net.submission import CometBFTRPCClient, SubmissionError

_DEFAULT_RPC_READY_TIMEOUT_SECONDS: Final[float] = 120.0
_RPC_POLL_INTERVAL_SECONDS: Final[float] = 1.0


@dataclass(frozen=True, slots=True, kw_only=True)
class ComposeEnvContext:
    """Resolved values rendered into ``<data_dir>/<moniker>.env``."""

    spec: ChainSetupSpec
    data_dir: Path
    genesis_path: Path
    genesis_sha256: str
    compose_project: str
    p2p_network: str
    uid: int
    gid: int


@dataclass(frozen=True, slots=True)
class _FormationOutput:
    genesis_path: Path
    genesis_sha256: str
    bootstrap_peer: str | None


@dataclass(slots=True)
class _ProvisionRun:
    spec: ChainSetupSpec
    data_dir: Path
    compose_file: Path
    env_file: Path
    project: str
    p2p_network: str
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


def render_compose_env(context: ComposeEnvContext) -> str:
    """Render absolute, multi-chain-safe ``.env`` contents for ``localnet/compose.yaml``."""
    data_dir = context.data_dir.resolve()
    moniker = context.spec.moniker
    cometbft_dir = (data_dir / moniker / "cometbft-data").resolve()
    ledger_dir = (data_dir / moniker / "ledger-data").resolve()
    genesis_abs = context.genesis_path.resolve()
    return "\n".join(
        (
            f"COMPOSE_PROJECT_NAME={context.compose_project}",
            f"DISCOVERY_NET_IMAGE={context.spec.backend.image}",
            f"DISCOVERY_NET_UID={context.uid}",
            f"DISCOVERY_NET_GID={context.gid}",
            "",
            f"NODE_NAME={moniker}",
            f"CHAIN_ID={context.spec.chain_id}",
            f"GENESIS_FILE={genesis_abs}",
            f"GENESIS_SHA256={context.genesis_sha256}",
            "",
            f"COMETBFT_DATA_DIRECTORY={cometbft_dir}",
            f"LEDGER_DATA_DIRECTORY={ledger_dir}",
            "",
            f"P2P_NETWORK={context.p2p_network}",
            f"P2P_ALIAS={moniker}",
            f"P2P_ADVERTISED={moniker}",
            "PERSISTENT_PEERS=",
            "",
            f"RPC_PORT={context.spec.backend.rpc_port}",
            "",
        )
    )


def compose_down_command(
    env_file: Path,
    compose_file: Path,
    *,
    remove_volumes: bool = False,
) -> list[str]:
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
    return cmd


def run_compose_down(
    env_file: Path,
    compose_file: Path,
    *,
    remove_volumes: bool = False,
) -> None:
    """Tear down a provisioned localnet stack via ``docker compose down``."""
    _run_cmd(compose_down_command(env_file, compose_file, remove_volumes=remove_volumes))


class DockerLocalnetProvisioner:
    """``ChainProvisioner`` backed by ``localnet/Dockerfile`` and ``localnet/compose.yaml``."""

    def __init__(
        self,
        *,
        compose_file: Path | None = None,
        rpc_ready_timeout_seconds: float = _DEFAULT_RPC_READY_TIMEOUT_SECONDS,
    ) -> None:
        self._compose_file = compose_file.resolve() if compose_file is not None else None
        self._rpc_ready_timeout_seconds = rpc_ready_timeout_seconds

    def check_ready(self, spec: ChainSetupSpec, env: EnvironmentReport) -> tuple[str, ...]:
        """Verify Docker, Docker Compose v2, and ``localnet/compose.yaml`` are available."""
        del spec
        issues: list[str] = []
        if not env.docker.available:
            issues.append(f"Docker daemon is not available: {env.docker.detail}")
        if not env.docker_compose.available:
            issues.append(f"Docker Compose v2 is not available: {env.docker_compose.detail}")
        compose_path = self._compose_file or env.compose_file
        if compose_path is None or not compose_path.is_file():
            issues.append(
                "localnet/compose.yaml was not found; run from a repository checkout "
                "or pass --compose-file"
            )
        return tuple(issues)

    def provision(
        self,
        spec: ChainSetupSpec,
        *,
        on_progress: Callable[[str], None] | None = None,
    ) -> ProvisionedChain:
        """Build image if needed, form validator/genesis in container, and launch Compose."""
        compose_file = self._require_compose_file()
        data_dir = spec.data_dir.resolve()
        p2p_network = spec.backend.p2p_network or default_p2p_network(spec.chain_id)
        run = _ProvisionRun(
            spec=spec,
            data_dir=data_dir,
            compose_file=compose_file,
            env_file=data_dir / f"{spec.moniker}.env",
            project=compose_project_name(spec.chain_id, spec.moniker),
            p2p_network=p2p_network,
            on_progress=on_progress,
            partial=PartialProvisionState(
                data_dir=data_dir,
                compose_file=compose_file,
                p2p_network=p2p_network,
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

    def _execute_provision(self, run: _ProvisionRun) -> ProvisionedChain:
        uid, gid = host_uid_gid()
        moniker_dir = run.data_dir / run.spec.moniker
        (moniker_dir / "cometbft-data").mkdir(parents=True, exist_ok=True)
        (moniker_dir / "ledger-data").mkdir(parents=True, exist_ok=True)
        self._ensure_image(run.spec.backend.image, run.compose_file, run.on_progress)
        formation = _run_container_formation(run, uid=uid, gid=gid)
        created_net = _ensure_p2p_network(run.p2p_network, egress=run.spec.backend.egress)
        run.partial = PartialProvisionState(
            data_dir=run.data_dir,
            env_file=run.env_file,
            compose_file=run.compose_file,
            p2p_network=run.p2p_network,
            created_network=created_net,
        )
        run.env_file.write_text(
            render_compose_env(
                ComposeEnvContext(
                    spec=run.spec,
                    data_dir=run.data_dir,
                    genesis_path=formation.genesis_path,
                    genesis_sha256=formation.genesis_sha256,
                    compose_project=run.project,
                    p2p_network=run.p2p_network,
                    uid=uid,
                    gid=gid,
                )
            ),
            encoding="utf-8",
        )
        rpc_url = self._start_and_wait(run, created_network=created_net)
        return _build_provisioned_chain(run, formation, rpc_url)

    def _start_and_wait(self, run: _ProvisionRun, *, created_network: bool) -> str:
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
        try:
            _emit(run.on_progress, f"Starting Docker Compose stack ({run.project})...")
            _run_cmd(compose_up)
            run.partial = PartialProvisionState(
                data_dir=run.data_dir,
                env_file=run.env_file,
                compose_file=run.compose_file,
                p2p_network=run.p2p_network,
                containers_started=True,
                created_network=created_network,
            )
            _wait_for_rpc_ready(
                rpc_url=rpc_url,
                expected_chain_id=run.spec.chain_id,
                timeout_seconds=self._rpc_ready_timeout_seconds,
                on_progress=run.on_progress,
            )
        except KeyboardInterrupt as error:
            raise ProvisioningInterruptedError(
                "Provisioning interrupted while starting containers.",
                state=run.partial,
                interrupted=True,
            ) from error
        except RuntimeError as error:
            raise ProvisioningInterruptedError(
                str(error), state=run.partial, interrupted=False
            ) from error
        return rpc_url

    def _require_compose_file(self) -> Path:
        if self._compose_file is None or not self._compose_file.is_file():
            raise FileNotFoundError(
                "localnet/compose.yaml is required for DockerLocalnetProvisioner"
            )
        return self._compose_file

    def _ensure_image(
        self,
        image: str,
        compose_file: Path,
        on_progress: Callable[[str], None] | None,
    ) -> None:
        check = subprocess.run(
            ["docker", "image", "inspect", image],
            capture_output=True,
            text=True,
            check=False,
        )
        if check.returncode == 0:
            return
        dockerfile = compose_file.parent / "Dockerfile"
        repo_root = compose_file.parent.parent
        _emit(on_progress, f"Building Docker image {image} (first build may take a few minutes)...")
        _run_cmd(["docker", "build", "-t", image, "-f", str(dockerfile), str(repo_root)])


def _build_provisioned_chain(
    run: _ProvisionRun, formation: _FormationOutput, rpc_url: str
) -> ProvisionedChain:
    return ProvisionedChain(
        chain_id=run.spec.chain_id,
        moniker=run.spec.moniker,
        data_dir=run.data_dir,
        rpc_url=rpc_url,
        ledger_path=run.data_dir / run.spec.moniker / "ledger-data" / "artifact-ledger.sqlite",
        genesis_path=formation.genesis_path,
        genesis_sha256=formation.genesis_sha256,
        env_file=run.env_file,
        compose_file=run.compose_file,
        compose_project_name=run.project,
        p2p_network=run.p2p_network,
        bootstrap_peer=formation.bootstrap_peer,
    )


def _run_container_formation(run: _ProvisionRun, *, uid: int, gid: int) -> _FormationOutput:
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
        run.spec.backend.image,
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
    node_id = _run_cmd([*base_cmd, "cometbft", "show-node-id", "--home", container_home]).strip()
    return _FormationOutput(
        genesis_path=genesis_path,
        genesis_sha256=genesis_sha,
        bootstrap_peer=f"{node_id}@{moniker}:26656" if node_id else None,
    )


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


def _ensure_p2p_network(network_name: str, *, egress: bool) -> bool:
    want_internal = "false" if egress else "true"
    inspect = subprocess.run(
        ["docker", "network", "inspect", "-f", "{{.Internal}}", network_name],
        capture_output=True,
        text=True,
        check=False,
    )
    if inspect.returncode == 0:
        have_internal = inspect.stdout.strip().lower()
        if have_internal != want_internal:
            raise RuntimeError(
                f"Docker P2P network {network_name!r} has Internal={have_internal}, "
                f"but this chain requires Internal={want_internal}. Stop nodes on it "
                f"and run: docker network rm {network_name}"
            )
        return False
    cmd = ["docker", "network", "create"]
    if not egress:
        cmd.append("--internal")
    cmd.append(network_name)
    _run_cmd(cmd)
    return True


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
            raise RuntimeError(
                f"Timed out after {int(timeout_seconds)}s waiting for CometBFT RPC at {rpc_url}"
            )
        time.sleep(_RPC_POLL_INTERVAL_SECONDS)


def _verify_reported_chain_id(reported: str, expected: str, rpc_url: str) -> None:
    if reported != expected:
        raise RuntimeError(
            f"CometBFT RPC at {rpc_url} reported chain_id {reported!r}, expected {expected!r}"
        )


def _run_cmd(command: list[str]) -> str:
    completed = subprocess.run(command, capture_output=True, text=True, check=False)
    if completed.returncode != 0:
        detail = (
            completed.stderr.strip() or completed.stdout.strip() or f"exit {completed.returncode}"
        )
        raise RuntimeError(f"command failed ({' '.join(command[:4])}): {detail}")
    return completed.stdout


def _emit(on_progress: Callable[[str], None] | None, message: str) -> None:
    if on_progress is not None:
        on_progress(message)
