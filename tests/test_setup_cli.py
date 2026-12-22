"""CLI, intent-flag, PlainStdinPrompter, and Docker smoke tests for ``discovery-net init``."""

from __future__ import annotations

import io
import json
import os
import sys
from pathlib import Path

import pytest

from discovery_net.entrypoints.cli import main
from discovery_net.setup.interfaces import Choice, ProvisionedChain, WizardCancelled
from discovery_net.setup.preflight import find_available_port, is_port_available, probe_environment
from discovery_net.setup.prompter_plain import PlainStdinPrompter
from discovery_net.setup.runner import ProvisionOutcome
from discovery_net.setup.spec import ChainSetupSpec, write_setup_spec

_REPO_ROOT = Path(__file__).resolve().parent.parent
_PACKS_ROOT = _REPO_ROOT / "seed" / "packs"


def _force_tty(monkeypatch: pytest.MonkeyPatch, *, is_tty: bool) -> None:
    monkeypatch.setattr(sys.stdin, "isatty", lambda: is_tty)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: is_tty)


def test_init_non_tty_without_flags_exits_2(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _force_tty(monkeypatch, is_tty=False)
    code = main(["init"])
    assert code == 2
    assert "--config" in capsys.readouterr().err


def test_init_intent_cli_flags_auto_link_and_dry_run_writes_zero_files(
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
            str(_PACKS_ROOT),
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

    code2 = main(
        [
            "init",
            "--taxonomy",
            "arxiv",
            "--statements",
            "fc+arxiv",
            "--data-dir",
            str(data_dir),
            "--packs-dir",
            str(_PACKS_ROOT),
            "--dry-run",
            "--write-config",
            "--json",
        ]
    )
    assert code2 == 0
    cfg_path = data_dir / "chain-setup.json"
    saved = json.loads(cfg_path.read_text(encoding="utf-8"))
    assert saved["seeding"]["intent"]["taxonomy"] == "arxiv"
    assert saved["seeding"]["intent"]["include_arxiv_statements"] is True
    assert "accepted_licenses" not in saved and "accepted_licenses" not in saved["seeding"]


def test_init_non_tty_yes_license_gate_and_non_blocking_inspector(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _force_tty(monkeypatch, is_tty=False)
    cfg = write_setup_spec(
        ChainSetupSpec(chain_id="cli-test-1", data_dir=tmp_path / "state"),
        tmp_path / "chain-setup.json",
    )
    code = main(
        [
            "init",
            "--config",
            str(cfg),
            "--packs-dir",
            str(_PACKS_ROOT),
            "--taxonomy",
            "msc2020-l1",
            "--yes",
        ]
    )
    assert code == 1
    assert "CC-BY-NC-SA-4.0" in capsys.readouterr().err

    inspector_called = False

    def _fake_serve(*_a: object, **_kw: object) -> None:
        nonlocal inspector_called
        inspector_called = True

    def _fake_provision(spec: ChainSetupSpec, **_kw: object) -> ProvisionOutcome:
        chain = ProvisionedChain(
            chain_id=spec.chain_id,
            moniker=spec.moniker,
            data_dir=spec.data_dir,
            rpc_url="http://127.0.0.1:26657",
            ledger_path=spec.data_dir / "node-a/ledger-data/artifact-ledger.sqlite",
            genesis_path=spec.data_dir / "genesis.json",
            genesis_sha256="0" * 64,
            env_file=spec.data_dir / "node-a.env",
            compose_file=_REPO_ROOT / "localnet/compose.yaml",
            compose_project_name="discovery-cli-test-1-node-a",
            p2p_network="cli-test-1-p2p",
        )
        return ProvisionOutcome(
            spec=spec,
            config_path=spec.data_dir / "chain-setup.json",
            dry_run=False,
            chain=chain,
            seeded_packs=("formal-conjectures-arxiv",),
            seed_licenses=("Apache-2.0 AND CC-BY-4.0",),
            nodes_to_submit=2,
            edges_to_submit=0,
            skipped_nodes=0,
            skipped_edges=0,
            transactions_committed=1,
            has_lean_packs=True,
        )

    monkeypatch.setattr("discovery_net.entrypoints._init.provision_chain", _fake_provision)
    monkeypatch.setattr("discovery_net.entrypoints._init.serve_live_inspector", _fake_serve)
    assert main(["init", "--config", str(cfg), "--yes"]) == 0
    out = capsys.readouterr().out
    assert "Chain ready + Next steps" in out
    assert "contributions(last: 10)" in out
    assert "discovery-net verify" in out
    assert inspector_called is False


def test_init_pack_override_clears_intent_uses_upward_packs_and_partial_resume_accepts_license(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _force_tty(monkeypatch, is_tty=False)
    # Run from a subdirectory without passing --packs-dir to verify upward discovery.
    monkeypatch.chdir(_REPO_ROOT / "tests")
    data_dir = tmp_path / "pack-only"
    code = main(
        [
            "init",
            "--pack",
            "arxiv-math",
            "--data-dir",
            str(data_dir),
            "--dry-run",
            "--write-config",
            "--json",
        ]
    )
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["packs"] == ["arxiv-math"]
    assert payload["nodes_to_submit"] == 32
    saved = json.loads((data_dir / "chain-setup.json").read_text(encoding="utf-8"))
    assert saved["seeding"]["intent"] is None
    assert saved["seeding"]["pack_ids"] == ["arxiv-math"]

    # Overriding a config that had intent with --pack clears intent and prints --pack in replay.
    cfg_with_intent = tmp_path / "intent.json"
    cfg_with_intent.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "chain_id": "c1",
                "moniker": "node-a",
                "data_dir": str(tmp_path / "override-out"),
                "seeding": {"intent": {"taxonomy": "msc2020_l1"}},
            }
        ),
        encoding="utf-8",
    )
    code2 = main(
        [
            "init",
            "--config",
            str(cfg_with_intent),
            "--pack",
            "arxiv-math",
            "--dry-run",
            "--write-config",
        ]
    )
    assert code2 == 0
    out2 = capsys.readouterr().out
    assert "--pack arxiv-math" in out2
    assert "--taxonomy" not in out2

    # Partial failure output carries --accept-license for non-CC0 packs in both Resume lines.
    from discovery_net.entrypoints._init_output import print_partial_state
    from discovery_net.setup.interfaces import PartialProvisionState, ProvisioningInterruptedError
    from discovery_net.setup.spec import SeedingSpec

    non_cc0_spec = ChainSetupSpec(
        chain_id="resume-1",
        data_dir=tmp_path / "resume-dir",
        seeding=SeedingSpec(pack_ids=("formal-conjectures-arxiv",)),
    )
    fake_chain = ProvisionedChain(
        chain_id="resume-1",
        moniker="node-a",
        data_dir=non_cc0_spec.data_dir,
        rpc_url="http://127.0.0.1:26657",
        ledger_path=non_cc0_spec.data_dir / "node-a/ledger-data/artifact-ledger.sqlite",
        genesis_path=non_cc0_spec.data_dir / "genesis.json",
        genesis_sha256="0" * 64,
        env_file=non_cc0_spec.data_dir / "node-a.env",
        compose_file=_REPO_ROOT / "localnet/compose.yaml",
        compose_project_name="discovery-resume-1-node-a",
        p2p_network="resume-1-p2p",
    )
    err = ProvisioningInterruptedError(
        "Seeding failed",
        state=PartialProvisionState(
            data_dir=non_cc0_spec.data_dir,
            spec=non_cc0_spec,
            config_path=non_cc0_spec.data_dir / "chain-setup.json",
            chain=fake_chain,
            containers_started=True,
            pack_ids=("formal-conjectures-arxiv",),
            accepted_licenses=("Apache-2.0 AND CC-BY-4.0",),
        ),
    )
    print_partial_state(err, prompter=None)
    err_text = capsys.readouterr().err
    assert "Resume setup:" in err_text
    assert "--accept-license 'Apache-2.0 AND CC-BY-4.0'" in err_text
    assert "discovery-net seed formal-conjectures-arxiv" in err_text


def test_plain_stdin_prompter_and_cancellation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    inp = io.StringIO("bad\nok-id\n99\n1\n2,1\ny\n")
    out = io.StringIO()
    prompter = PlainStdinPrompter(input_stream=inp, output_stream=out)
    prompter.banner("Title", "Sub")
    prompter.note("Card", "Line 1")
    assert (
        prompter.text("ID", validate=lambda v: None if v == "ok-id" else "must be ok-id") == "ok-id"
    )
    assert (
        prompter.select(
            "Pick",
            (Choice("a", "Alpha", group="G"), Choice("b", "Beta", disabled="locked", group="G")),
            default="a",
        )
        == "a"
    )
    assert prompter.multiselect("Many", (Choice("p1", "One"), Choice("p2", "Two"))) == ("p2", "p1")
    assert prompter.confirm("Go?", default=False) is True
    with prompter.status("Working"):
        pass

    with pytest.raises(WizardCancelled):
        PlainStdinPrompter(input_stream=io.StringIO(""), output_stream=io.StringIO()).confirm("Go?")

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.stdin", io.StringIO(""))
    _force_tty(monkeypatch, is_tty=True)
    assert main(["init", "--plain"]) == 130
    assert "No files were written" in capsys.readouterr().out
    assert list(tmp_path.iterdir()) == []

    report = probe_environment(start_dir=_REPO_ROOT)
    assert report.packs_dir == _PACKS_ROOT.resolve()
    assert report.compose_file == (_REPO_ROOT / "localnet" / "compose.yaml").resolve()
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
            "--preset",
            "quickstart",
            "--chain-id",
            "init-smoke-1",
            "--data-dir",
            str(data_dir),
            "--packs-dir",
            str(_PACKS_ROOT),
            "--taxonomy",
            "arxiv",
            "--yes",
        ]
    )
    assert code == 0
    assert (data_dir / "chain-setup.json").is_file()
