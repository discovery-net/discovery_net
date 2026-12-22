"""In-memory provisioner and seed target for node setup tests."""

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
from discovery_net.setup.spec import ChainSetupSpec, compose_project_name

REPO_ROOT = Path(__file__).resolve().parent.parent
PACKS_ROOT = REPO_ROOT / "seed" / "packs"
COMPOSE_FILE = REPO_ROOT / "deploy" / "docker" / "compose.yaml"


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
        stop_command=compose_down_command(
            env_file, COMPOSE_FILE, project=compose_project_name(spec.chain_id, spec.moniker)
        ),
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

    def __init__(self) -> None:
        self.provision_calls: list[ChainSetupSpec] = []

    def provision(
        self,
        spec: ChainSetupSpec,
        *,
        on_progress: Callable[[str], None] | None = None,
    ) -> ProvisionedChain:
        self.provision_calls.append(spec)
        if on_progress is not None:
            on_progress(f"fake provisioned {spec.chain_id}")
        return fake_chain(spec)


class FakeSeedTarget:
    """In-memory ``SeedTarget`` recording submissions or simulating failures."""

    def __init__(
        self,
        *,
        fail_interrupt: bool = False,
        reject: bool = False,
    ) -> None:
        self.fail_interrupt = fail_interrupt
        self.reject = reject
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
        if self.fail_interrupt:
            raise KeyboardInterrupt
        if self.reject:
            return SubmitRejected(code=7, reason="rejected by test")
        self.submitted_nodes += len(nodes)
        refs = {n.logical_id: Ref(f"ref:{n.logical_id}") for n in nodes}
        return SubmitCommitted(tx_hash="f" * 64, node_refs=refs)
