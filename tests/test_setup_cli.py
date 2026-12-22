"""CLI, intent-flag, error-boundary, preflight, and smoke tests for ``discovery-net init``."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest

from discovery_net.entrypoints._init import print_partial_state
from discovery_net.entrypoints.cli import main
from discovery_net.setup.intent import SeedIntent
from discovery_net.setup.interfaces import (
    PartialProvisionState,
    ProvisioningInterruptedError,
)
from discovery_net.setup.preflight import (
    EnvironmentReport,
    find_available_port,
    is_port_available,
    probe_environment,
)
from discovery_net.setup.runner import ProvisionOutcome
from discovery_net.setup.spec import ChainSetupSpec, SeedingSpec, write_setup_spec
from tests._setup_fakes import PACKS_ROOT, REPO_ROOT, fake_chain, fake_outcome, ready_env


def _force_tty(monkeypatch: pytest.MonkeyPatch, *, is_tty: bool) -> None:
    monkeypatch.setattr(sys.stdin, "isatty", lambda: is_tty)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: is_tty)


def test_init_non_tty_without_flags_and_bare_yes_exit_2(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _force_tty(monkeypatch, is_tty=False)
    assert main(["init"]) == 2
    err = capsys.readouterr().err
    assert "--config" in err
    assert "--preset" not in err
    assert "--pack" not in err

    assert main(["init", "--yes"]) == 2
    capsys.readouterr()

    _force_tty(monkeypatch, is_tty=True)
    assert main(["init", "--yes"]) == 2
    assert "--yes requires" in capsys.readouterr().err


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
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _force_tty(monkeypatch, is_tty=False)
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
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _force_tty(monkeypatch, is_tty=False)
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


def test_init_non_tty_yes_license_gate_and_chain_ready_card(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _force_tty(monkeypatch, is_tty=False)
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

    def _fake_provision(spec: ChainSetupSpec, **_kw: object) -> ProvisionOutcome:
        return fake_outcome(
            spec,
            seeded_packs=("formal-conjectures-arxiv",),
            seed_licenses=("Apache-2.0 AND CC-BY-4.0",),
            has_lean_packs=True,
        )

    monkeypatch.setattr("discovery_net.entrypoints._init.provision_chain", _fake_provision)
    live_args = ["init", "--chain-id", "standalone-1", "--data-dir", str(tmp_path / "s"), "--yes"]
    assert main(live_args) == 0
    out = capsys.readouterr().out
    assert "Chain ready + Next steps" in out
    assert "Stop node:" in out and "docker compose" in out
    assert "contributions(last: 10)" in out
    assert "discovery-net verify" in out


@pytest.mark.parametrize("is_tty", (False, True))
@pytest.mark.parametrize("flag", ("--rpc-port", "--inspector-port"))
def test_init_port_zero_fails_closed_in_both_modes(
    is_tty: bool,
    flag: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _force_tty(monkeypatch, is_tty=is_tty)
    args = ["init", flag, "0", "--data-dir", str(tmp_path / "p0")]
    if not is_tty:
        args.append("--dry-run")
    assert main(args) == 1
    assert "error:" in capsys.readouterr().err


@pytest.mark.parametrize("is_tty", (False, True))
def test_init_conflicting_key_policy_ephemeral_and_private_key_fails_closed(
    is_tty: bool,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _force_tty(monkeypatch, is_tty=is_tty)
    args = [
        "init",
        "--key-policy",
        "ephemeral",
        "--private-key",
        str(tmp_path / "key.pem"),
        "--data-dir",
        str(tmp_path / "conflict"),
    ]
    if not is_tty:
        args.append("--dry-run")
    assert main(args) == 1
    assert "private_key_path is only valid when key_policy is 'existing'" in capsys.readouterr().err


def test_init_tty_bad_config_dry_run_and_missing_textual(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _force_tty(monkeypatch, is_tty=True)

    assert main(["init", "--config", str(tmp_path / "missing.json")]) == 1
    assert "error:" in capsys.readouterr().err

    bad_toml = tmp_path / "setup.toml"
    bad_toml.write_text('chain_id = "toml-not-supported"\n', encoding="utf-8")
    assert main(["init", "--config", str(bad_toml)]) == 1
    assert "error:" in capsys.readouterr().err

    assert main(["init", "--dry-run", "--json", "--data-dir", str(tmp_path / "tty-dry")]) == 0
    assert json.loads(capsys.readouterr().out)["dry_run"] is True
    assert not (tmp_path / "tty-dry").exists()

    if "discovery_net.setup" in sys.modules:
        monkeypatch.delattr(sys.modules["discovery_net.setup"], "tui", raising=False)
    for mod in list(sys.modules):
        if mod == "textual" or mod.startswith(("textual.", "discovery_net.setup.tui")):
            monkeypatch.delitem(sys.modules, mod, raising=False)
    monkeypatch.setitem(sys.modules, "textual", None)
    assert main(["init"]) == 2
    assert "discovery-net[tui]" in capsys.readouterr().err


def test_init_tty_dispatches_tui_outcomes_and_standalone_flags(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from discovery_net.setup import tui

    _force_tty(monkeypatch, is_tty=True)
    monkeypatch.setattr(
        "discovery_net.entrypoints._init.probe_environment", lambda **_kw: ready_env()
    )
    data_dir = tmp_path / "tui-dir"
    interrupted = ProvisioningInterruptedError(
        "interrupted", state=PartialProvisionState(data_dir=data_dir), interrupted=True
    )
    outcomes: list[tui.TuiOutcome] = [
        tui.CancelledOutcome(),
        tui.FailedOutcome(message="preflight failed"),
        tui.InterruptedOutcome(error=interrupted),
    ]
    captured: list[ChainSetupSpec | None] = []

    def _fake_wizard(
        _env: EnvironmentReport, *, config: tui.TuiLaunchConfig | None = None
    ) -> tui.TuiOutcome:
        captured.append(config.initial_spec if config is not None else None)
        return outcomes.pop(0)

    monkeypatch.setattr("discovery_net.setup.tui.run_tui_wizard", _fake_wizard)
    assert main(["init", "--chain-id", "tui-flag-1", "--data-dir", str(data_dir)]) == 130
    assert "Cancelled." in capsys.readouterr().out
    assert captured[0] is not None and captured[0].chain_id == "tui-flag-1"
    assert main(["init"]) == 1 and "preflight failed" in capsys.readouterr().err
    assert main(["init"]) == 130 and "Partial state" in capsys.readouterr().err


def test_init_tty_completed_outcome_delegates_to_serve_inspector(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from discovery_net.setup import tui

    _force_tty(monkeypatch, is_tty=True)
    monkeypatch.setattr(
        "discovery_net.entrypoints._init.probe_environment", lambda **_kw: ready_env()
    )
    completed = fake_outcome(ChainSetupSpec(chain_id="tui-live-1", data_dir=tmp_path / "live"))
    monkeypatch.setattr(
        "discovery_net.setup.tui.run_tui_wizard",
        lambda _env, **_kw: tui.CompletedOutcome(outcome=completed, open_inspector=True),
    )
    served: list[dict[str, object]] = []

    def _fake_serve(**kwargs: object) -> None:
        served.append(kwargs)

    monkeypatch.setattr("discovery_net.entrypoints.inspector.serve_inspector", _fake_serve)
    assert main(["init"]) == 0 and completed.chain is not None
    assert served == [
        {
            "ledger_path": completed.chain.ledger_path,
            "cometbft_rpc_url": completed.chain.rpc_url,
            "listen_host": "127.0.0.1",
            "listen_port": 8765,
        }
    ]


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


def test_preflight_probe_and_ports() -> None:
    report = probe_environment(start_dir=REPO_ROOT)
    assert report.packs_dir == PACKS_ROOT.resolve()
    assert report.compose_file == (REPO_ROOT / "localnet" / "compose.yaml").resolve()
    assert is_port_available("127.0.0.1", find_available_port(41234)) is True


@pytest.mark.docker
@pytest.mark.skipif(
    os.environ.get("DISCOVERY_NET_RUN_DOCKER_TESTS") != "1",
    reason="live Docker smoke test requires DISCOVERY_NET_RUN_DOCKER_TESTS=1",
)
def test_init_live_docker_localnet_smoke(tmp_path: Path) -> None:
    data_dir = tmp_path / "smoke-chain"
    code = main(
        [
            "init",
            "--chain-id",
            "init-smoke-1",
            "--data-dir",
            str(data_dir),
            "--packs-dir",
            str(PACKS_ROOT),
            "--taxonomy",
            "arxiv",
            "--yes",
        ]
    )
    assert code == 0
    assert (data_dir / "chain-setup.json").is_file()
