"""Shared in-memory test doubles for ``test_setup_{cli,runner,tui}.py``."""

from __future__ import annotations

import os
from collections.abc import Callable, Mapping
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

from discovery_net.seeding import (
    ExistingArtifacts,
    LogicalId,
    Ref,
    SeedEdge,
    SeedNode,
    SeedPack,
    SubmitCommitted,
    SubmitRejected,
    SubmitResult,
)
from discovery_net.setup.docker import compose_down_command
from discovery_net.setup.interfaces import ProvisionedChain
from discovery_net.setup.preflight import EnvironmentReport, ToolStatus
from discovery_net.setup.runner import ProvisionOutcome
from discovery_net.setup.spec import ChainSetupSpec

REPO_ROOT = Path(__file__).resolve().parent.parent
PACKS_ROOT = REPO_ROOT / "seed" / "packs"
COMPOSE_FILE = REPO_ROOT / "deploy" / "docker" / "compose.yaml"


def ready_env(
    *,
    docker: bool = True,
    compose_file: Path | None = COMPOSE_FILE,
    stopped_detail: str = "not running",
) -> EnvironmentReport:
    """Build a synthetic ``EnvironmentReport`` for offline setup and TUI tests."""
    return EnvironmentReport(
        docker=ToolStatus(available=docker, detail="27.0" if docker else stopped_detail),
        docker_compose=ToolStatus(available=docker, detail="v2.29" if docker else "missing"),
        free_disk_bytes=80 * 1024**3,
        rpc_port_available=True,
        inspector_port_available=True,
        packs_dir=PACKS_ROOT,
        compose_file=compose_file if docker else None,
    )


def fake_chain(spec: ChainSetupSpec) -> ProvisionedChain:
    """Build synthetic ``ProvisionedChain`` coordinates matching ``spec``."""
    data_dir = spec.data_dir.resolve()
    env_file = data_dir / f"{spec.moniker}.env"
    return ProvisionedChain(
        chain_id=spec.chain_id,
        data_dir=data_dir,
        rpc_url=f"http://127.0.0.1:{spec.backend.rpc_port}",
        ledger_path=data_dir / spec.moniker / "ledger-data" / "artifact-ledger.sqlite",
        env_file=env_file,
        compose_file=COMPOSE_FILE,
        stop_command=compose_down_command(env_file, COMPOSE_FILE),
    )


def fake_outcome(
    spec: ChainSetupSpec,
    *,
    seeded_packs: tuple[str, ...] = (),
    seed_licenses: tuple[str, ...] = (),
    has_lean_packs: bool = False,
) -> ProvisionOutcome:
    """Build a synthetic live ``ProvisionOutcome`` for CLI and TUI outcome tests."""
    return ProvisionOutcome(
        spec=spec,
        config_path=spec.data_dir / "chain-setup.json",
        dry_run=False,
        chain=fake_chain(spec),
        seeded_packs=seeded_packs,
        seed_licenses=seed_licenses,
        nodes_to_submit=len(seeded_packs) * 2,
        edges_to_submit=0,
        skipped_nodes=0,
        skipped_edges=0,
        transactions_committed=int(bool(seeded_packs)),
        has_lean_packs=has_lean_packs,
    )


def write_pem(path: Path, *, mode: int = 0o600) -> Path:
    """Write a generated Ed25519 PEM private key to ``path`` with POSIX permissions."""
    key = Ed25519PrivateKey.generate()
    path.write_bytes(key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
    if os.name == "posix":
        os.chmod(path, mode)
    return path


class FakeProvisioner:
    """In-memory ``ChainProvisioner`` recording calls without invoking Docker."""

    def __init__(
        self,
        *,
        ready_issues: tuple[str, ...] = (),
        error: Exception | None = None,
        progress_message: str | None = None,
    ) -> None:
        self.ready_issues = ready_issues
        self.error = error
        self.progress_message = progress_message
        self.provision_calls: list[ChainSetupSpec] = []

    def check_ready(self, spec: ChainSetupSpec, env: EnvironmentReport) -> tuple[str, ...]:
        del spec, env
        return self.ready_issues

    def provision(
        self,
        spec: ChainSetupSpec,
        *,
        on_progress: Callable[[str], None] | None = None,
    ) -> ProvisionedChain:
        self.provision_calls.append(spec)
        if self.error is not None:
            raise self.error
        if on_progress is not None:
            on_progress(self.progress_message or f"fake provisioned {spec.chain_id}")
        return fake_chain(spec)


class FakeSeedTarget:
    """In-memory ``SeedTarget`` recording submissions or simulating failures."""

    def __init__(
        self,
        *,
        fail_interrupt: bool = False,
        reject: bool = False,
        error: Exception | None = None,
    ) -> None:
        self.fail_interrupt = fail_interrupt
        self.reject = reject
        self.error = error
        self.submitted_nodes = 0

    def resolve_existing(self, pack: SeedPack) -> ExistingArtifacts:
        del pack
        return ExistingArtifacts(nodes={}, edges=frozenset())

    def submit(
        self,
        nodes: tuple[SeedNode, ...],
        edges: tuple[SeedEdge, ...],
        *,
        resolved: Mapping[LogicalId, Ref],
    ) -> SubmitResult:
        del edges, resolved
        if self.error is not None:
            raise self.error
        if self.fail_interrupt:
            raise KeyboardInterrupt
        if self.reject:
            return SubmitRejected(code=7, reason="rejected by test")
        self.submitted_nodes += len(nodes)
        refs = {n.logical_id: Ref(f"ref:{n.logical_id}") for n in nodes}
        return SubmitCommitted(tx_hash="f" * 64, node_refs=refs)
