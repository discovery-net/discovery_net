"""Unit tests for ``provision_chain`` runner, key hygiene, no-clobber, and Docker provisioner."""

from __future__ import annotations

import json
import os
import subprocess
from collections.abc import Callable
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from discovery_net.setup.docker_localnet import (
    DockerLocalnetProvisioner,
    _ensure_p2p_network,
    compose_down_command,
    render_compose_env,
)
from discovery_net.setup.intent import SeedIntent
from discovery_net.setup.interfaces import (
    ProvisionedChain,
    ProvisionEvent,
    ProvisioningInterruptedError,
    ProvisionPhase,
    SetupError,
)
from discovery_net.setup.runner import ProvisionOptions, dir_is_non_empty, provision_chain
from discovery_net.setup.spec import (
    ChainSetupSpec,
    DockerLocalnetBackend,
    KeyPolicy,
    SeedingSpec,
)
from tests._setup_fakes import (
    COMPOSE_FILE,
    PACKS_ROOT,
    FakeProvisioner,
    FakeSeedTarget,
    ready_env,
    write_pem,
)


def _completed(
    returncode: int = 0, stdout: str = "", stderr: str = ""
) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(
        args=["docker"], returncode=returncode, stdout=stdout, stderr=stderr
    )


def test_dir_is_non_empty_and_no_clobber_and_reuse_existing(tmp_path: Path) -> None:
    empty = tmp_path / "empty"
    empty.mkdir()
    data_dir = tmp_path / "chain-1"
    data_dir.mkdir()
    existing_file = data_dir / "existing.txt"
    existing_file.write_text("do not overwrite", encoding="utf-8")

    assert dir_is_non_empty(tmp_path / "missing") is False
    assert dir_is_non_empty(empty) is False
    assert dir_is_non_empty(data_dir) is True
    assert dir_is_non_empty(existing_file) is True

    spec = ChainSetupSpec(chain_id="chain-1", data_dir=data_dir)
    prov = FakeProvisioner()
    with pytest.raises(FileExistsError, match="--reuse-existing"):
        provision_chain(spec, provisioner=prov, env=ready_env())
    assert prov.provision_calls == []

    events: list[ProvisionEvent] = []
    outcome = provision_chain(
        spec,
        options=ProvisionOptions(reuse_existing=True, on_event=events.append),
        provisioner=prov,
        env=ready_env(),
    )
    assert outcome.dry_run is False
    assert len(prov.provision_calls) == 1
    assert existing_file.read_text(encoding="utf-8") == "do not overwrite"
    assert outcome.config_path == (data_dir / "chain-setup.json").resolve()
    assert "accepted_licenses" not in json.loads(outcome.config_path.read_text(encoding="utf-8"))
    assert events[0].phase is ProvisionPhase.PREFLIGHT
    assert events[-1].phase is ProvisionPhase.READY


def test_runner_rejects_unaccepted_non_cc0_and_permits_unified_acceptance(tmp_path: Path) -> None:
    spec = ChainSetupSpec(
        chain_id="seed-gate-1",
        data_dir=tmp_path / "chain",
        seeding=SeedingSpec(
            packs_dir=PACKS_ROOT,
            intent=SeedIntent(include_formal_conjectures=True, include_arxiv_statements=True),
        ),
    )
    prov = FakeProvisioner()

    with pytest.raises(ValueError, match=r"Apache-2\.0 AND CC-BY-4\.0"):
        provision_chain(spec, provisioner=prov, env=ready_env())
    assert prov.provision_calls == []
    assert not spec.data_dir.exists()

    with pytest.raises(ValueError, match=r"Apache-2\.0 AND CC-BY-4\.0"):
        provision_chain(
            spec,
            options=ProvisionOptions(accepted_licenses=frozenset({"Apache-2.0"})),
            provisioner=prov,
            env=ready_env(),
        )
    assert prov.provision_calls == []

    target = FakeSeedTarget()
    outcome = provision_chain(
        spec,
        options=ProvisionOptions(accepted_licenses=frozenset({"Apache-2.0 AND CC-BY-4.0"})),
        provisioner=prov,
        env=ready_env(),
        seed_target_factory=lambda _c, _k, _cb: target,
    )
    assert set(outcome.seeded_packs) == {"formal-conjectures", "formal-conjectures-arxiv"}
    assert outcome.has_lean_packs is True
    assert target.submitted_nodes == 1846
    assert outcome.config_path is not None
    saved = json.loads(outcome.config_path.read_text(encoding="utf-8"))
    assert "accepted_licenses" not in saved and "accepted_licenses" not in saved["seeding"]


def test_runner_rejects_loose_and_symlink_existing_pem_upfront(tmp_path: Path) -> None:
    if os.name != "posix":
        pytest.skip("POSIX permission and symlink test")
    loose = write_pem(tmp_path / "loose.pem", mode=0o644)
    good = write_pem(tmp_path / "good.pem", mode=0o600)
    symlink = tmp_path / "link.pem"
    symlink.symlink_to(good)
    prov = FakeProvisioner()

    spec_loose = ChainSetupSpec(
        chain_id="k1",
        data_dir=tmp_path / "d1",
        seeding=SeedingSpec(
            packs_dir=PACKS_ROOT,
            intent=SeedIntent(taxonomy="arxiv"),
            key_policy=KeyPolicy.EXISTING,
            private_key_path=loose,
        ),
    )
    with pytest.raises(ValueError, match="chmod 600"):
        provision_chain(spec_loose, provisioner=prov, env=ready_env())

    spec_link = spec_loose.model_copy(
        update={"seeding": spec_loose.seeding.model_copy(update={"private_key_path": symlink})}
    )
    with pytest.raises(ValueError, match="symlink"):
        provision_chain(spec_link, provisioner=prov, env=ready_env())
    assert prov.provision_calls == []


def test_runner_uses_validated_existing_pem_key(tmp_path: Path) -> None:
    good = write_pem(tmp_path / "good.pem", mode=0o600)
    seen_pubkeys: list[bytes] = []
    good_spec = ChainSetupSpec(
        chain_id="k-ok",
        data_dir=tmp_path / "d-ok",
        seeding=SeedingSpec(
            packs_dir=PACKS_ROOT,
            intent=SeedIntent(taxonomy="arxiv"),
            key_policy=KeyPolicy.EXISTING,
            private_key_path=good,
        ),
    )

    def _capture_key(
        _chain: ProvisionedChain,
        key: Ed25519PrivateKey,
        _cb: Callable[[int, int, str], None] | None,
    ) -> FakeSeedTarget:
        seen_pubkeys.append(key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
        return FakeSeedTarget()

    provision_chain(
        good_spec,
        provisioner=FakeProvisioner(),
        env=ready_env(),
        seed_target_factory=_capture_key,
    )
    assert len(seen_pubkeys) == 1


def test_runner_dry_run_writes_zero_files_and_guards_write_config(tmp_path: Path) -> None:
    data_dir = tmp_path / "dry"
    spec = ChainSetupSpec(
        chain_id="dry-1",
        data_dir=data_dir,
        seeding=SeedingSpec(packs_dir=PACKS_ROOT, intent=SeedIntent(taxonomy="arxiv")),
    )
    prov = FakeProvisioner()
    outcome = provision_chain(
        spec, options=ProvisionOptions(dry_run=True), provisioner=prov, env=ready_env()
    )
    assert outcome.dry_run is True
    assert outcome.config_path is None
    assert outcome.nodes_to_submit == 32
    assert not data_dir.exists()
    assert prov.provision_calls == []

    existing_dir = tmp_path / "existing-chain"
    existing_dir.mkdir()
    (existing_dir / "chain-setup.json").write_text('{"sentinel": true}\n', encoding="utf-8")
    clobber_spec = ChainSetupSpec(chain_id="dry-guard-1", data_dir=existing_dir)
    with pytest.raises(FileExistsError, match="--reuse-existing"):
        provision_chain(
            clobber_spec,
            options=ProvisionOptions(dry_run=True, write_config=True),
            provisioner=prov,
            env=ready_env(),
        )
    assert json.loads((existing_dir / "chain-setup.json").read_text(encoding="utf-8")) == {
        "sentinel": True
    }
    ok_preview = provision_chain(
        clobber_spec,
        options=ProvisionOptions(dry_run=True, write_config=False),
        provisioner=prov,
        env=ready_env(),
    )
    assert ok_preview.config_path is None


def test_runner_seeding_interruption_and_rejection_preserve_state(tmp_path: Path) -> None:
    prov = FakeProvisioner()
    live_spec = ChainSetupSpec(
        chain_id="dry-1",
        data_dir=tmp_path / "interrupted",
        seeding=SeedingSpec(packs_dir=PACKS_ROOT, intent=SeedIntent(taxonomy="msc2020_l1")),
    )
    with pytest.raises(ProvisioningInterruptedError) as exc_info:
        provision_chain(
            live_spec,
            options=ProvisionOptions(accepted_licenses=frozenset({"CC-BY-NC-SA-4.0"})),
            provisioner=prov,
            env=ready_env(),
            seed_target_factory=lambda _c, _k, _cb: FakeSeedTarget(fail_interrupt=True),
        )
    assert exc_info.value.interrupted is True
    assert exc_info.value.state.containers_started is True
    assert exc_info.value.state.stop_command is not None
    assert exc_info.value.state.pack_ids == ("msc2020-l1",)
    assert exc_info.value.state.accepted_licenses == ("CC-BY-NC-SA-4.0",)
    assert live_spec.data_dir.is_dir()

    reject_spec = ChainSetupSpec(
        chain_id="rej-1",
        data_dir=tmp_path / "rejected",
        seeding=SeedingSpec(packs_dir=PACKS_ROOT, intent=SeedIntent(taxonomy="arxiv")),
    )
    with pytest.raises(ProvisioningInterruptedError, match="rejected by test") as rej_info:
        provision_chain(
            reject_spec,
            provisioner=prov,
            env=ready_env(),
            seed_target_factory=lambda _c, _k, _cb: FakeSeedTarget(reject=True),
        )
    assert rej_info.value.interrupted is False
    assert rej_info.value.state.stop_command is not None


def test_runner_fails_closed_on_missing_intent_and_not_ready(tmp_path: Path) -> None:
    empty_packs = tmp_path / "empty-packs"
    empty_packs.mkdir()
    missing_spec = ChainSetupSpec(
        chain_id="missing-1",
        data_dir=tmp_path / "missing-dir",
        seeding=SeedingSpec(packs_dir=empty_packs, intent=SeedIntent(taxonomy="msc2020_l2")),
    )
    prov = FakeProvisioner()
    with pytest.raises(FileNotFoundError, match="msc2020-l2"):
        provision_chain(missing_spec, provisioner=prov, env=ready_env())
    assert prov.provision_calls == []
    assert not missing_spec.data_dir.exists()

    not_ready_prov = FakeProvisioner(ready_issues=("Docker daemon is not running.",))
    with pytest.raises(SetupError, match="Docker daemon is not running"):
        provision_chain(
            ChainSetupSpec(chain_id="nr-1", data_dir=tmp_path / "nr"),
            provisioner=not_ready_prov,
            env=ready_env(),
        )


def test_multi_chain_compose_env_is_distinct_and_absolute(tmp_path: Path) -> None:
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
        spec_a,
        genesis_path=spec_a.data_dir / "genesis.json",
        genesis_sha256="1" * 64,
        uid=1000,
        gid=1000,
    )
    env_b = render_compose_env(
        spec_b,
        genesis_path=spec_b.data_dir / "genesis.json",
        genesis_sha256="2" * 64,
        uid=1000,
        gid=1000,
    )
    parsed_a = dict(line.split("=", 1) for line in env_a.splitlines() if "=" in line)
    parsed_b = dict(line.split("=", 1) for line in env_b.splitlines() if "=" in line)
    assert parsed_a["COMPOSE_PROJECT_NAME"] != parsed_b["COMPOSE_PROJECT_NAME"]
    assert parsed_a["P2P_NETWORK"] != parsed_b["P2P_NETWORK"]
    assert parsed_a["DISCOVERY_NET_IMAGE"] == "discovery-net-node:local"
    assert Path(parsed_a["GENESIS_FILE"]).is_absolute()
    assert Path(parsed_a["LEDGER_DATA_DIRECTORY"]).is_absolute()
    assert Path(parsed_a["COMETBFT_DATA_DIRECTORY"]).is_absolute()


def test_docker_provisioner_check_ready_and_p2p_internal_mismatch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    spec = ChainSetupSpec(chain_id="chain-alpha", data_dir=tmp_path / "a")
    prov = DockerLocalnetProvisioner(compose_file=tmp_path / "missing.yaml")
    issues = prov.check_ready(spec, ready_env())
    assert any("compose.yaml" in msg for msg in issues)

    monkeypatch.setattr(
        "discovery_net.setup.docker_localnet.subprocess.run",
        lambda *_a, **_kw: _completed(0, stdout="false\n"),
    )
    with pytest.raises(SetupError, match=r"Internal=false.*Internal=true"):
        _ensure_p2p_network("chain-alpha-p2p")


def test_setup_package_lazy_exports_and_dir() -> None:
    import discovery_net.setup as setup_pkg

    assert "SetupError" in dir(setup_pkg)
    assert setup_pkg.SetupError is SetupError
    with pytest.raises(AttributeError):
        setup_pkg.__getattr__("does_not_exist_symbol")


def test_docker_localnet_provisioner_provision_happy_path_mocked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    data_dir = tmp_path / "local-1"
    spec = ChainSetupSpec(
        chain_id="local-1",
        moniker="node-a",
        data_dir=data_dir,
        backend=DockerLocalnetBackend(rpc_port=26657),
    )
    commands: list[list[str]] = []

    def _fake_run(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        commands.append(cmd)
        if cmd[:3] == ["docker", "network", "inspect"]:
            return _completed(1, stderr="not found")
        if "create-genesis" in cmd:
            (data_dir / "genesis.json").write_text('{"chain_id":"local-1"}\n', encoding="utf-8")
        return _completed(0)

    monkeypatch.setattr("discovery_net.setup.docker_localnet.subprocess.run", _fake_run)
    monkeypatch.setattr(
        "discovery_net.setup.docker_localnet.CometBFTRPCClient.fetch_chain_id",
        lambda _self: "local-1",
    )

    progress: list[str] = []
    chain = DockerLocalnetProvisioner(compose_file=COMPOSE_FILE).provision(
        spec, on_progress=progress.append
    )
    assert chain.chain_id == "local-1"
    assert chain.rpc_url == "http://127.0.0.1:26657"
    assert chain.env_file.is_file()
    assert chain.stop_command == compose_down_command(chain.env_file, COMPOSE_FILE)
    assert any(cmd[:4] == ["docker", "network", "create", "--internal"] for cmd in commands)
    assert not any("show-node-id" in cmd for cmd in commands)
    assert progress


def test_docker_localnet_provisioner_mid_formation_failure_recovers_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mid_dir = tmp_path / "mid-fail"
    mid_spec = ChainSetupSpec(chain_id="mid-fail", data_dir=mid_dir)

    def _fail_formation(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        if "initialize-validator" in cmd:
            return _completed(1, stderr="container boom")
        return _completed(0)

    monkeypatch.setattr("discovery_net.setup.docker_localnet.subprocess.run", _fail_formation)
    with pytest.raises(ProvisioningInterruptedError, match="container boom") as mid_exc:
        DockerLocalnetProvisioner(compose_file=COMPOSE_FILE).provision(mid_spec)
    assert mid_exc.value.interrupted is False
    assert mid_exc.value.state.data_dir == mid_dir.resolve()
    assert mid_exc.value.state.compose_file == COMPOSE_FILE.resolve()
    assert mid_exc.value.state.containers_started is False
    assert mid_exc.value.state.stop_command is None


def test_docker_localnet_provisioner_rpc_mismatch_sets_stop_command(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rpc_dir = tmp_path / "rpc-fail"
    rpc_spec = ChainSetupSpec(chain_id="rpc-fail", data_dir=rpc_dir)

    def _succeed_until_rpc(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        if cmd[:3] == ["docker", "network", "inspect"]:
            return _completed(0, stdout="true\n")
        if "create-genesis" in cmd:
            (rpc_dir / "genesis.json").write_text('{"chain_id":"rpc-fail"}\n', encoding="utf-8")
        return _completed(0)

    monkeypatch.setattr("discovery_net.setup.docker_localnet.subprocess.run", _succeed_until_rpc)
    monkeypatch.setattr(
        "discovery_net.setup.docker_localnet.CometBFTRPCClient.fetch_chain_id",
        lambda _self: "wrong-chain",
    )
    with pytest.raises(ProvisioningInterruptedError, match="wrong-chain") as rpc_exc:
        DockerLocalnetProvisioner(compose_file=COMPOSE_FILE).provision(rpc_spec)
    assert rpc_exc.value.interrupted is False
    assert rpc_exc.value.state.containers_started is True
    assert rpc_exc.value.state.env_file == (rpc_dir / "node-a.env").resolve()
    assert rpc_exc.value.state.stop_command == compose_down_command(
        rpc_dir / "node-a.env", COMPOSE_FILE
    )
