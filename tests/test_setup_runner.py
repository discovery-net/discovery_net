"""Unit tests for ``provision_chain`` runner, key hygiene, no-clobber, and Docker env safety."""

from __future__ import annotations

import json
import os
import stat
from collections.abc import Callable, Mapping
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

from discovery_net.seeding import (
    ExistingArtifacts,
    LogicalId,
    Ref,
    SeedEdge,
    SeedNode,
    SeedPack,
    SubmitCommitted,
    SubmitResult,
)
from discovery_net.setup.docker_localnet import (
    ComposeEnvContext,
    DockerLocalnetProvisioner,
    _ensure_p2p_network,
    render_compose_env,
)
from discovery_net.setup.intent import SeedIntent
from discovery_net.setup.interfaces import ProvisionedChain, ProvisioningInterruptedError
from discovery_net.setup.preflight import EnvironmentReport, ToolStatus
from discovery_net.setup.runner import ProvisionOptions, provision_chain
from discovery_net.setup.spec import (
    ChainSetupSpec,
    DockerLocalnetBackend,
    KeyPolicy,
    SeedingSpec,
    compose_project_name,
    default_p2p_network,
)

_REPO_ROOT = Path(__file__).resolve().parent.parent
_PACKS_ROOT = _REPO_ROOT / "seed" / "packs"
_COMPOSE_FILE = _REPO_ROOT / "localnet" / "compose.yaml"


class FakeProvisioner:
    """In-memory ``ChainProvisioner`` recording calls without invoking Docker."""

    def __init__(self, *, ready_issues: tuple[str, ...] = ()) -> None:
        self.ready_issues = ready_issues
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
        if on_progress is not None:
            on_progress(f"fake provisioned {spec.chain_id}")
        data_dir = spec.data_dir.resolve()
        return ProvisionedChain(
            chain_id=spec.chain_id,
            moniker=spec.moniker,
            data_dir=data_dir,
            rpc_url=f"http://127.0.0.1:{spec.backend.rpc_port}",
            ledger_path=data_dir / spec.moniker / "ledger-data" / "artifact-ledger.sqlite",
            genesis_path=data_dir / "genesis.json",
            genesis_sha256="a" * 64,
            env_file=data_dir / f"{spec.moniker}.env",
            compose_file=_COMPOSE_FILE,
            compose_project_name=compose_project_name(spec.chain_id, spec.moniker),
            p2p_network=spec.backend.p2p_network or default_p2p_network(spec.chain_id),
        )


class _RecordingSeedTarget:
    def __init__(self, *, fail_interrupt: bool = False) -> None:
        self.fail_interrupt = fail_interrupt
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
        self.submitted_nodes += len(nodes)
        refs = {n.logical_id: Ref(f"ref:{n.logical_id}") for n in nodes}
        return SubmitCommitted(tx_hash="f" * 64, node_refs=refs)


def _ready_env() -> EnvironmentReport:
    return EnvironmentReport(
        docker=ToolStatus(available=True, detail="27.0"),
        docker_compose=ToolStatus(available=True, detail="2.29"),
        cometbft=ToolStatus(available=False, detail="absent"),
        lean=ToolStatus(available=False, detail="absent"),
        free_disk_bytes=10 * 1024**3,
        rpc_port_available=True,
        inspector_port_available=True,
        packs_dir=_PACKS_ROOT,
        compose_file=_COMPOSE_FILE,
        repo_root=_REPO_ROOT,
    )


def _write_pem(path: Path, *, mode: int) -> Path:
    key = Ed25519PrivateKey.generate()
    path.write_bytes(key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
    if os.name == "posix":
        os.chmod(path, mode)
    return path


def test_runner_no_clobber_and_reuse_existing(tmp_path: Path) -> None:
    data_dir = tmp_path / "chain-1"
    data_dir.mkdir()
    (data_dir / "existing.txt").write_text("do not overwrite", encoding="utf-8")
    spec = ChainSetupSpec(chain_id="chain-1", data_dir=data_dir)
    prov = FakeProvisioner()

    with pytest.raises(FileExistsError, match="--reuse-existing"):
        provision_chain(spec, provisioner=prov, env=_ready_env())
    assert prov.provision_calls == []

    outcome = provision_chain(
        spec,
        options=ProvisionOptions(reuse_existing=True),
        provisioner=prov,
        env=_ready_env(),
    )
    assert outcome.dry_run is False
    assert len(prov.provision_calls) == 1
    assert (data_dir / "existing.txt").read_text(encoding="utf-8") == "do not overwrite"
    assert outcome.config_path == (data_dir / "chain-setup.json").resolve()
    assert "accepted_licenses" not in json.loads(outcome.config_path.read_text(encoding="utf-8"))


def test_runner_rejects_unaccepted_non_cc0_and_permits_unified_acceptance(tmp_path: Path) -> None:
    spec = ChainSetupSpec(
        chain_id="seed-gate-1",
        data_dir=tmp_path / "chain",
        seeding=SeedingSpec(packs_dir=_PACKS_ROOT, pack_ids=("formal-conjectures-arxiv",)),
    )
    prov = FakeProvisioner()

    with pytest.raises(ValueError, match=r"Apache-2\.0 AND CC-BY-4\.0"):
        provision_chain(spec, provisioner=prov, env=_ready_env())
    assert prov.provision_calls == []
    assert not spec.data_dir.exists()

    with pytest.raises(ValueError, match=r"Apache-2\.0 AND CC-BY-4\.0"):
        provision_chain(
            spec,
            options=ProvisionOptions(accepted_licenses=frozenset({"Apache-2.0"})),
            provisioner=prov,
            env=_ready_env(),
        )
    assert prov.provision_calls == []

    target = _RecordingSeedTarget()
    outcome = provision_chain(
        spec,
        options=ProvisionOptions(accepted_licenses=frozenset({"Apache-2.0 AND CC-BY-4.0"})),
        provisioner=prov,
        env=_ready_env(),
        seed_target_factory=lambda _c, _k, _cb: target,
    )
    assert outcome.seeded_packs == ("formal-conjectures-arxiv",)
    assert outcome.has_lean_packs is True
    assert target.submitted_nodes == 2
    assert outcome.config_path is not None
    saved = json.loads(outcome.config_path.read_text(encoding="utf-8"))
    assert "accepted_licenses" not in saved and "accepted_licenses" not in saved["seeding"]


def test_runner_upfront_existing_pem_validation_and_generate_key_reuse(tmp_path: Path) -> None:
    loose = _write_pem(tmp_path / "loose.pem", mode=0o644)
    good = _write_pem(tmp_path / "good.pem", mode=0o600)
    symlink = tmp_path / "link.pem"
    symlink.symlink_to(good)
    prov = FakeProvisioner()

    if os.name == "posix":
        spec_loose = ChainSetupSpec(
            chain_id="k1",
            data_dir=tmp_path / "d1",
            seeding=SeedingSpec(
                packs_dir=_PACKS_ROOT,
                pack_ids=("arxiv-math",),
                key_policy=KeyPolicy.EXISTING,
                private_key_path=loose,
            ),
        )
        with pytest.raises(ValueError, match="chmod 600"):
            provision_chain(spec_loose, provisioner=prov, env=_ready_env())

        spec_link = spec_loose.model_copy(
            update={"seeding": spec_loose.seeding.model_copy(update={"private_key_path": symlink})}
        )
        with pytest.raises(ValueError, match="symlink"):
            provision_chain(spec_link, provisioner=prov, env=_ready_env())
        assert prov.provision_calls == []

    # KeyPolicy.GENERATE creates 0o700/0o600 key right before seeding and reuses on reuse_existing.
    seen_pubkeys: list[bytes] = []
    gen_spec = ChainSetupSpec(
        chain_id="gen-1",
        data_dir=tmp_path / "gen-run",
        seeding=SeedingSpec(
            packs_dir=_PACKS_ROOT, pack_ids=("arxiv-math",), key_policy=KeyPolicy.GENERATE
        ),
    )

    def _capture_key(
        _chain: ProvisionedChain,
        key: Ed25519PrivateKey,
        _cb: Callable[[int, int, str], None] | None,
    ) -> _RecordingSeedTarget:
        seen_pubkeys.append(key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
        return _RecordingSeedTarget()

    provision_chain(gen_spec, provisioner=prov, env=_ready_env(), seed_target_factory=_capture_key)
    key_file = gen_spec.data_dir / "keys" / "seeder.pem"
    assert key_file.is_file()
    if os.name == "posix":
        assert stat.S_IMODE(key_file.parent.stat().st_mode) == 0o700
        assert stat.S_IMODE(key_file.stat().st_mode) == 0o600

    provision_chain(
        gen_spec,
        options=ProvisionOptions(reuse_existing=True),
        provisioner=prov,
        env=_ready_env(),
        seed_target_factory=_capture_key,
    )
    assert len(seen_pubkeys) == 2
    assert seen_pubkeys[0] == seen_pubkeys[1]


def test_runner_dry_run_writes_zero_files_and_interruption_preserves_state(tmp_path: Path) -> None:
    data_dir = tmp_path / "dry"
    spec = ChainSetupSpec(
        chain_id="dry-1",
        data_dir=data_dir,
        seeding=SeedingSpec(packs_dir=_PACKS_ROOT, pack_ids=("arxiv-math",)),
    )
    prov = FakeProvisioner()
    outcome = provision_chain(
        spec, options=ProvisionOptions(dry_run=True), provisioner=prov, env=_ready_env()
    )
    assert outcome.dry_run is True
    assert outcome.config_path is None
    assert outcome.nodes_to_submit == 32
    assert not data_dir.exists()
    assert prov.provision_calls == []

    # Mid-seeding interruption keeps data_dir intact and carries non-CC0 runtime licenses.
    live_spec = ChainSetupSpec(
        chain_id="dry-1",
        data_dir=tmp_path / "interrupted",
        seeding=SeedingSpec(packs_dir=_PACKS_ROOT, pack_ids=("formal-conjectures-arxiv",)),
    )
    with pytest.raises(ProvisioningInterruptedError) as exc_info:
        provision_chain(
            live_spec,
            options=ProvisionOptions(accepted_licenses=frozenset({"Apache-2.0 AND CC-BY-4.0"})),
            provisioner=prov,
            env=_ready_env(),
            seed_target_factory=lambda _c, _k, _cb: _RecordingSeedTarget(fail_interrupt=True),
        )
    assert exc_info.value.interrupted is True
    assert exc_info.value.state.containers_started is True
    assert exc_info.value.state.chain is not None
    assert exc_info.value.state.pack_ids == ("formal-conjectures-arxiv",)
    assert exc_info.value.state.accepted_licenses == ("Apache-2.0 AND CC-BY-4.0",)
    assert exc_info.value.state.spec is not None
    assert live_spec.data_dir.is_dir()


def test_runner_fails_closed_on_missing_intent_pack_and_guards_dry_run_write_config(
    tmp_path: Path,
) -> None:
    empty_packs = tmp_path / "empty-packs"
    empty_packs.mkdir()
    missing_spec = ChainSetupSpec(
        chain_id="missing-1",
        data_dir=tmp_path / "missing-dir",
        seeding=SeedingSpec(packs_dir=empty_packs, intent=SeedIntent(taxonomy="msc2020_l2")),
    )
    prov = FakeProvisioner()
    with pytest.raises(FileNotFoundError, match="msc2020-l2"):
        provision_chain(missing_spec, provisioner=prov, env=_ready_env())
    assert prov.provision_calls == []
    assert not missing_spec.data_dir.exists()

    # Dry-run with write_config=True refuses to clobber existing non-empty data_dir.
    existing_dir = tmp_path / "existing-chain"
    existing_dir.mkdir()
    (existing_dir / "chain-setup.json").write_text('{"sentinel": true}\n', encoding="utf-8")
    clobber_spec = ChainSetupSpec(chain_id="dry-guard-1", data_dir=existing_dir)
    with pytest.raises(FileExistsError, match="--reuse-existing"):
        provision_chain(
            clobber_spec,
            options=ProvisionOptions(dry_run=True, write_config=True),
            provisioner=prov,
            env=_ready_env(),
        )
    assert json.loads((existing_dir / "chain-setup.json").read_text(encoding="utf-8")) == {
        "sentinel": True
    }
    # Pure dry-run (write_config=False) still succeeds without modifying anything.
    ok_preview = provision_chain(
        clobber_spec,
        options=ProvisionOptions(dry_run=True, write_config=False),
        provisioner=prov,
        env=_ready_env(),
    )
    assert ok_preview.config_path is None


def test_multi_chain_compose_env_distinct_and_p2p_internal_mismatch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    spec_a = ChainSetupSpec(
        chain_id="chain-alpha",
        moniker="node-a",
        data_dir=tmp_path / "a",
        backend=DockerLocalnetBackend(rpc_port=26657),
    )
    spec_b = ChainSetupSpec(
        chain_id="chain-beta",
        moniker="node-a",
        data_dir=tmp_path / "b",
        backend=DockerLocalnetBackend(rpc_port=26667),
    )
    env_a = render_compose_env(
        ComposeEnvContext(
            spec=spec_a,
            data_dir=spec_a.data_dir,
            genesis_path=spec_a.data_dir / "genesis.json",
            genesis_sha256="1" * 64,
            compose_project=compose_project_name(spec_a.chain_id, spec_a.moniker),
            p2p_network=default_p2p_network(spec_a.chain_id),
            uid=1000,
            gid=1000,
        )
    )
    env_b = render_compose_env(
        ComposeEnvContext(
            spec=spec_b,
            data_dir=spec_b.data_dir,
            genesis_path=spec_b.data_dir / "genesis.json",
            genesis_sha256="2" * 64,
            compose_project=compose_project_name(spec_b.chain_id, spec_b.moniker),
            p2p_network=default_p2p_network(spec_b.chain_id),
            uid=1000,
            gid=1000,
        )
    )
    parsed_a = dict(line.split("=", 1) for line in env_a.splitlines() if "=" in line)
    parsed_b = dict(line.split("=", 1) for line in env_b.splitlines() if "=" in line)
    assert parsed_a["COMPOSE_PROJECT_NAME"] != parsed_b["COMPOSE_PROJECT_NAME"]
    assert parsed_a["P2P_NETWORK"] != parsed_b["P2P_NETWORK"]
    assert Path(parsed_a["GENESIS_FILE"]).is_absolute()
    assert Path(parsed_a["LEDGER_DATA_DIRECTORY"]).is_absolute()
    assert Path(parsed_a["COMETBFT_DATA_DIRECTORY"]).is_absolute()

    prov = DockerLocalnetProvisioner(compose_file=tmp_path / "missing.yaml")
    issues = prov.check_ready(spec_a, _ready_env())
    assert any("compose.yaml" in msg for msg in issues)

    class _FakeCompleted:
        returncode = 0
        stdout = "false\n"
        stderr = ""

    monkeypatch.setattr(
        "discovery_net.setup.docker_localnet.subprocess.run", lambda *_a, **_kw: _FakeCompleted()
    )
    with pytest.raises(RuntimeError, match=r"Internal=false.*Internal=true"):
        _ensure_p2p_network("chain-alpha-p2p", egress=False)
