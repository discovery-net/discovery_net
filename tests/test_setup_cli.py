"""CLI, intent-flag, error-boundary, preflight, and smoke tests for ``discovery-net init``."""

from __future__ import annotations

import json
import os
from functools import partial
from pathlib import Path

import pytest

from discovery_net.entrypoints._init import print_partial_state
from discovery_net.entrypoints.cli import main
from discovery_net.setup.intent import SeedIntent
from discovery_net.setup.interfaces import (
    PartialProvisionState,
    ProvisioningInterruptedError,
)
from discovery_net.setup.preflight import discover_packs_dir
from discovery_net.setup.runner import provision_chain
from discovery_net.setup.spec import ChainSetupSpec, SeedingSpec, write_setup_spec
from tests._setup_fakes import PACKS_ROOT, FakeProvisioner, FakeSeedTarget, fake_chain, write_pem


@pytest.mark.parametrize("flags", ([], ["--yes"], ["--chain-id", "demo"]))
def test_init_requires_confirmation_and_setup_inputs(
    flags: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["init", *flags]) == 2
    err = capsys.readouterr().err
    assert "--dry-run" in err and "--yes" in err and "--config" in err


@pytest.mark.parametrize(
    "removed_args",
    (
        ("--pack", "arxiv-math"),
        ("--seed", "arxiv-math"),
        ("--preset", "quickstart"),
        ("--egress",),
        ("--no-egress",),
        ("--p2p-network", "net-1"),
        ("--image", "custom:latest"),
        ("--no-inspector",),
        ("--serve-inspector",),
        ("--key-policy", "generate"),
    ),
)
def test_init_rejects_removed_flags_and_policies(
    removed_args: tuple[str, ...], capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["init", *removed_args])
    assert exc.value.code == 2
    capsys.readouterr()


def test_init_intent_dry_run_auto_links_and_writes_zero_files(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    data_dir = tmp_path / "intent-dry"
    code = main(
        [
            "init",
            "--taxonomy",
            "msc2020-l2",
            "--statements",
            "fc+sa",
            "--data-dir",
            str(data_dir),
            "--packs-dir",
            str(PACKS_ROOT),
            "--dry-run",
            "--json",
        ]
    )
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["dry_run"] is True
    assert "map-fc-msc2020-l1" in payload["packs"]
    assert "map-fc-sa-msc2020-l1" in payload["packs"]
    assert payload["nodes_to_submit"] == 63 + 534 + 1844 + 938
    assert payload["edges_to_submit"] == 534 + 2366 + 1121
    assert payload["config_path"] is None
    assert not data_dir.exists()


def test_init_dry_run_write_config_persists_intent_without_licenses(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    data_dir = tmp_path / "intent-write"
    code = main(
        [
            "init",
            "--taxonomy",
            "arxiv",
            "--statements",
            "fc+arxiv",
            "--data-dir",
            str(data_dir),
            "--packs-dir",
            str(PACKS_ROOT),
            "--dry-run",
            "--write-config",
            "--json",
        ]
    )
    assert code == 0
    capsys.readouterr()
    saved = json.loads((data_dir / "chain-setup.json").read_text(encoding="utf-8"))
    assert saved["seeding"]["intent"]["taxonomy"] == "arxiv"
    assert saved["seeding"]["intent"]["include_arxiv_statements"] is True
    assert "pack_ids" not in saved["seeding"]
    assert "accepted_licenses" not in saved and "accepted_licenses" not in saved["seeding"]


def test_init_license_gate_and_chain_summary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = write_setup_spec(
        ChainSetupSpec(chain_id="cli-test-1", data_dir=tmp_path / "state"),
        tmp_path / "chain-setup.json",
    )
    gate_args = [
        "init",
        "--config",
        str(cfg),
        "--packs-dir",
        str(PACKS_ROOT),
        "--taxonomy",
        "msc2020-l1",
        "--yes",
    ]
    assert main(gate_args) == 1
    assert "CC-BY-NC-SA-4.0" in capsys.readouterr().err

    offline = partial(
        provision_chain,
        provisioner=FakeProvisioner(),
        seed_target_factory=lambda _c, _k, _cb: FakeSeedTarget(),
    )
    monkeypatch.setattr("discovery_net.entrypoints._init.provision_chain", offline)
    live_args = [
        *gate_args,
        "--statements=fc",
        "--accept-license=CC-BY-NC-SA-4.0",
        "--accept-license=Apache-2.0 AND CC-BY-4.0",
    ]
    assert main(live_args) == 0
    out = capsys.readouterr().out
    assert "Chain ready + Next steps" in out and "map-fc-msc2020-l1" in out
    assert "Stop node:" in out and "docker compose" in out
    assert "contributions(last: 10)" in out
    assert "discovery-net verify" in out


@pytest.mark.parametrize("flag", ("--rpc-port", "--inspector-port"))
def test_init_rejects_port_zero(
    flag: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["init", "--dry-run", flag, "0", "--data-dir", str(tmp_path)]) == 1
    assert "error:" in capsys.readouterr().err


def test_init_conflicting_key_policy_ephemeral_and_private_key_fails_closed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    args = [
        "init",
        "--dry-run",
        "--key-policy",
        "ephemeral",
        "--private-key",
        str(tmp_path / "key.pem"),
        "--data-dir",
        str(tmp_path / "conflict"),
    ]
    assert main(args) == 1
    assert "private_key_path is only valid when key_policy is 'existing'" in capsys.readouterr().err


@pytest.mark.skipif(not hasattr(os, "O_NOFOLLOW"), reason="requires symlink protection")
def test_init_keeps_private_key_symlinks_visible_to_key_loader(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    key = tmp_path / "link.pem"
    key.symlink_to(write_pem(tmp_path / "key.pem"))
    data_dir = tmp_path / "state"
    assert main(["init", "--yes", "--private-key", str(key), "--data-dir", str(data_dir)]) == 1
    assert "symlink" in capsys.readouterr().err
    assert not data_dir.exists()


def test_init_rejects_invalid_config(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["init", "--dry-run", "--config", str(tmp_path / "missing.json")]) == 1
    assert "error:" in capsys.readouterr().err

    bad_toml = tmp_path / "setup.toml"
    bad_toml.write_text('chain_id = "toml-not-supported"\n', encoding="utf-8")
    assert main(["init", "--yes", "--config", str(bad_toml)]) == 1
    assert "error:" in capsys.readouterr().err


def test_init_partial_failure_resume_accepts_license_and_uses_stop_command(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    non_cc0_spec = ChainSetupSpec(
        chain_id="resume-1",
        data_dir=tmp_path / "resume-dir",
        seeding=SeedingSpec(
            intent=SeedIntent(
                taxonomy="msc2020_l1",
                include_formal_conjectures=True,
                include_arxiv_statements=True,
            )
        ),
    )
    chain = fake_chain(non_cc0_spec)
    err = ProvisioningInterruptedError(
        "Seeding failed",
        state=PartialProvisionState(
            data_dir=non_cc0_spec.data_dir,
            spec=non_cc0_spec,
            config_path=non_cc0_spec.data_dir / "chain-setup.json",
            chain=chain,
            containers_started=True,
            pack_ids=("formal-conjectures-arxiv",),
            accepted_licenses=("Apache-2.0 AND CC-BY-4.0",),
            stop_command=chain.stop_command,
        ),
    )
    print_partial_state(err)
    err_text = capsys.readouterr().err
    assert "Stop stack:" in err_text and "docker compose" in err_text
    assert "Resume setup:" in err_text and "--reuse-existing" in err_text
    assert "--taxonomy msc2020-l1" in err_text and "--statements fc+arxiv" in err_text
    assert "--accept-license 'Apache-2.0 AND CC-BY-4.0'" in err_text
    assert "discovery-net seed formal-conjectures-arxiv" in err_text


def test_discover_packs_dir() -> None:
    assert discover_packs_dir() == PACKS_ROOT.resolve()
