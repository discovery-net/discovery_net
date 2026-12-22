"""Headless Textual Pilot tests for the full-screen split-pane ``discovery-net init`` TUI."""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path

from textual.pilot import Pilot
from textual.widgets import Button, Collapsible, ContentSwitcher, Input, RadioSet, Static, Switch

from discovery_net.seeding import SeedPackSummary
from discovery_net.setup.intent import ResolvedSeedPlan, SeedIntent
from discovery_net.setup.interfaces import SetupError
from discovery_net.setup.preflight import EnvironmentReport
from discovery_net.setup.spec import ChainSetupSpec, SeedingSpec
from discovery_net.setup.tui import (
    CancelledOutcome,
    ChainSetupApp,
    CompletedOutcome,
    FailedOutcome,
    InterruptedOutcome,
    TuiLaunchConfig,
    TuiOutcome,
)
from discovery_net.setup.tui.steps import render_verbatim_notices
from tests._setup_fakes import (
    PACKS_ROOT,
    FakeProvisioner,
    FakeSeedTarget,
    ready_env,
    write_pem,
)


def _static_text(app: ChainSetupApp, selector: str) -> str:
    return str(app.query_one(selector, Static).render())


async def _wait_for_display(pilot: Pilot[TuiOutcome], app: ChainSetupApp, selector: str) -> None:
    for _ in range(40):
        await pilot.pause(0.05)
        if app.query_one(selector).display:
            return


async def _wait_for_button_enabled(
    pilot: Pilot[TuiOutcome], app: ChainSetupApp, selector: str
) -> None:
    for _ in range(40):
        await pilot.pause(0.05)
        if not app.query_one(selector, Button).disabled:
            return


async def _advance_to_review(pilot: Pilot[TuiOutcome], *, taxonomy_id: str | None = None) -> None:
    await pilot.click("#btn-next-mode")
    if taxonomy_id is not None:
        await pilot.click(taxonomy_id)
    await pilot.click("#btn-next-taxonomy")
    await pilot.click("#btn-next-statements")


def test_tui_live_preview_auto_linking_and_technical_toggle(tmp_path: Path) -> None:
    async def _run() -> None:
        app = ChainSetupApp(ready_env(), config=TuiLaunchConfig(cwd=tmp_path))
        async with app.run_test(size=(130, 42)) as pilot:
            env_body = _static_text(app, "#env-body")
            assert "Docker" in env_body and "Compose" in env_body
            assert "CometBFT" not in env_body and "Lean" not in env_body

            await pilot.click("#btn-next-mode")
            await pilot.click("#rb-tax-msc2020_l2")
            await pilot.pause()
            assert "597" in _static_text(app, "#preview-body")
            assert "CC-BY-NC-SA-4.0" in _static_text(app, "#license-body")
            assert "Needs confirmation" in _static_text(app, "#license-body")

            await pilot.click("#btn-next-taxonomy")
            assert app.query_one("#sw-sa", Switch).disabled is True
            await pilot.click("#sw-fc")
            await pilot.pause()
            assert app.query_one("#sw-sa", Switch).disabled is False
            await pilot.click("#sw-sa")
            await pilot.pause()

            preview = _static_text(app, "#preview-body")
            assert "2,782" in preview and "4,021" in preview and "Auto-linked" in preview
            assert "CC-BY-SA-4.0" in _static_text(app, "#license-body")

            collapsible = app.query_one("#tech-collapsible", Collapsible)
            assert collapsible.collapsed is True
            await pilot.press("d")
            await pilot.pause()
            assert collapsible.collapsed is False
            tech = _static_text(app, "#tech-body")
            assert "map-fc-msc2020-l1" in tech and "map-fc-sa-msc2020-l1" in tech
            assert "accepted_licenses" not in tech[tech.index("{") :]
            await pilot.press("d")
            assert collapsible.collapsed is True

    asyncio.run(_run())


def test_tui_license_gate_reset_and_quit_zero_writes(tmp_path: Path) -> None:
    async def _run() -> None:
        app = ChainSetupApp(ready_env(), config=TuiLaunchConfig(cwd=tmp_path))
        async with app.run_test(size=(130, 42)) as pilot:
            await pilot.click("#btn-next-mode")
            await pilot.click("#rb-tax-msc2020_l2")
            await pilot.click("#btn-next-taxonomy")
            await pilot.click("#sw-fc")
            await pilot.click("#btn-next-statements")
            assert app.query_one("#step-switcher", ContentSwitcher).current == "licenses"
            assert app.query_one("#btn-next-licenses", Button).disabled is True
            assert app.query_one("#btn-launch", Button).disabled is True

            await pilot.click("#chk-accept-licenses")
            await pilot.pause()
            assert app.query_one("#btn-next-licenses", Button).disabled is False
            assert "Confirmed" in _static_text(app, "#license-body")

            await pilot.click("#btn-next-licenses")
            assert app.query_one("#step-switcher", ContentSwitcher).current == "review"
            assert app.query_one("#btn-launch", Button).disabled is False

            await pilot.press("escape")
            await pilot.press("escape")
            assert app.query_one("#step-switcher", ContentSwitcher).current == "statements"
            await pilot.click("#sw-arxiv")
            await pilot.pause()
            assert app.query_one("#btn-launch", Button).disabled is True
            assert "per-paper license terms" in _static_text(app, "#notice-verbatim-body")

            await pilot.press("q")
        assert isinstance(app.return_value, CancelledOutcome)
        assert list(tmp_path.iterdir()) == []

    asyncio.run(_run())


def test_tui_execution_view_ready_card_and_open_inspector(tmp_path: Path) -> None:
    async def _run() -> None:
        prov = FakeProvisioner(progress_message="Waiting for CometBFT RPC warmup...")
        app = ChainSetupApp(
            ready_env(),
            config=TuiLaunchConfig(
                cwd=tmp_path,
                provisioner=prov,
                seed_target_factory=lambda _c, _k, _cb: FakeSeedTarget(),
            ),
        )
        async with app.run_test(size=(130, 40)) as pilot:
            await _advance_to_review(pilot, taxonomy_id="#rb-tax-arxiv")
            assert app.query_one("#step-switcher", ContentSwitcher).current == "review"
            await pilot.click("#btn-launch")
            await _wait_for_display(pilot, app, "#ready-card")
            assert app.query_one("#ready-card").display is True
            ready_text = _static_text(app, "#ready-body")
            assert "CHAIN READY" in ready_text
            assert "discovery-local-1" in ready_text
            assert "docker compose" in ready_text
            await pilot.click("#btn-open-inspector")

        assert isinstance(app.return_value, CompletedOutcome)
        assert app.return_value.open_inspector is True
        assert app.return_value.outcome.chain is not None
        assert len(prov.provision_calls) == 1
        cfg_file = tmp_path / "run" / "discovery-local-1" / "chain-setup.json"
        saved = json.loads(cfg_file.read_text(encoding="utf-8"))
        assert saved["seeding"]["intent"]["taxonomy"] == "arxiv"
        assert "pack_ids" not in saved["seeding"]
        assert "accepted_licenses" not in saved["seeding"]

    asyncio.run(_run())


def test_tui_post_completion_escape_and_quit_return_completed_outcome(tmp_path: Path) -> None:
    async def _run_exit_key(key: str, subdir: Path) -> None:
        app = ChainSetupApp(
            ready_env(),
            config=TuiLaunchConfig(
                cwd=subdir,
                provisioner=FakeProvisioner(progress_message="Waiting for CometBFT RPC warmup..."),
                seed_target_factory=lambda _c, _k, _cb: FakeSeedTarget(),
            ),
        )
        async with app.run_test(size=(130, 40)) as pilot:
            await _advance_to_review(pilot, taxonomy_id="#rb-tax-arxiv")
            await pilot.click("#btn-launch")
            await _wait_for_display(pilot, app, "#ready-card")
            assert app.query_one("#main-switcher", ContentSwitcher).current == "execution-pane"
            step_before = app.query_one("#step-switcher", ContentSwitcher).current
            await pilot.press(key)
            assert app.query_one("#step-switcher", ContentSwitcher).current == step_before

        assert isinstance(app.return_value, CompletedOutcome)
        assert app.return_value.open_inspector is False
        assert app.return_value.outcome.dry_run is False

    asyncio.run(_run_exit_key("escape", tmp_path / "esc"))
    asyncio.run(_run_exit_key("q", tmp_path / "quit"))


def test_tui_non_interrupted_worker_failure_returns_failed_outcome(tmp_path: Path) -> None:
    async def _run_case(error: Exception, exit_action: str, subdir: Path) -> None:
        app = ChainSetupApp(
            ready_env(),
            config=TuiLaunchConfig(
                cwd=subdir,
                provisioner=FakeProvisioner(error=error),
                seed_target_factory=lambda _c, _k, _cb: FakeSeedTarget(),
            ),
        )
        async with app.run_test(size=(130, 40)) as pilot:
            await _advance_to_review(pilot, taxonomy_id="#rb-tax-arxiv")
            await pilot.click("#btn-launch")
            await _wait_for_display(pilot, app, "#error-card")
            assert app._provisioning is False
            assert str(error) in _static_text(app, "#error-body")
            if exit_action == "done":
                await pilot.click("#btn-done")
            else:
                await pilot.press(exit_action)

        assert isinstance(app.return_value, FailedOutcome)
        assert str(error) in app.return_value.message

    asyncio.run(_run_case(SetupError("docker daemon refused"), "done", tmp_path / "setup-err"))
    asyncio.run(_run_case(RuntimeError("unexpected crash"), "q", tmp_path / "unexpected"))


def test_tui_prefilled_intent_and_interrupted_seeding_outcome(tmp_path: Path) -> None:
    seeding = SeedingSpec(
        packs_dir=PACKS_ROOT,
        intent=SeedIntent(
            taxonomy="msc2020_l1", include_formal_conjectures=True, include_arxiv_statements=True
        ),
    )
    initial = ChainSetupSpec(
        chain_id="prefilled-1", data_dir=tmp_path / "prefilled-dir", seeding=seeding
    )
    cfg = TuiLaunchConfig(
        cwd=tmp_path,
        initial_spec=initial,
        provisioner=FakeProvisioner(),
        seed_target_factory=lambda _c, _k, _cb: FakeSeedTarget(
            error=RuntimeError("boom during seeding")
        ),
    )

    async def _run() -> None:
        app = ChainSetupApp(ready_env(), config=cfg)
        async with app.run_test(size=(130, 42)) as pilot:
            await pilot.pause()
            assert app.query_one("#taxonomy-radio", RadioSet).pressed_index == 2
            assert app.query_one("#sw-fc", Switch).value is True
            assert app.query_one("#sw-arxiv", Switch).value is True
            await _advance_to_review(pilot)
            assert app.query_one("#step-switcher", ContentSwitcher).current == "licenses"
            await pilot.click("#chk-accept-licenses")
            await pilot.click("#btn-next-licenses")
            await pilot.click("#btn-launch")
            await _wait_for_display(pilot, app, "#error-card")
            err_body = _static_text(app, "#error-body")
            assert "--accept-license 'Apache-2.0 AND CC-BY-4.0'" in err_body
            assert "Stop stack:" in err_body and "discovery-net seed" in err_body
            await pilot.click("#btn-done")

        assert isinstance(app.return_value, InterruptedOutcome)
        assert app.return_value.error.state.stop_command is not None

    asyncio.run(_run())


def test_tui_custom_pem_validation_and_two_key_policies(tmp_path: Path) -> None:
    loose = write_pem(tmp_path / "loose.pem", mode=0o644)

    async def _run() -> None:
        app = ChainSetupApp(ready_env(), config=TuiLaunchConfig(cwd=tmp_path))
        async with app.run_test(size=(130, 42)) as pilot:
            await pilot.click("#rb-mode-custom")
            await _advance_to_review(pilot)
            assert app.query_one("#step-switcher", ContentSwitcher).current == "runtime"
            assert list(app.query("#rb-key-generate")) == []
            assert list(app.query("#sw-inspector")) == []
            app.query_one("#rb-key-existing").scroll_visible(animate=False)
            await pilot.pause()
            await pilot.click("#rb-key-existing")
            app.query_one("#in-key-path", Input).value = str(loose)
            await pilot.pause()
            await pilot.click("#btn-next-runtime")
            if os.name == "posix":
                assert app.query_one("#step-switcher", ContentSwitcher).current == "runtime"
                assert "chmod 600" in _static_text(app, "#runtime-error")
            await pilot.press("q")

        assert isinstance(app.return_value, CancelledOutcome)

    asyncio.run(_run())


def test_tui_save_config_execution_and_no_clobber(tmp_path: Path) -> None:
    async def _run_no_clobber() -> None:
        existing = tmp_path / "already-here"
        existing.mkdir()
        (existing / "keep.txt").write_text("x", encoding="utf-8")
        spec = ChainSetupSpec(chain_id="save-1", data_dir=existing)
        app = ChainSetupApp(ready_env(), config=TuiLaunchConfig(cwd=tmp_path, initial_spec=spec))
        async with app.run_test(size=(130, 40)) as pilot:
            await _advance_to_review(pilot)
            assert app.query_one("#btn-dry-run", Button).disabled is True
            assert app.query_one("#btn-launch", Button).disabled is True
            await pilot.click("#chk-reuse-review")
            await pilot.pause()
            assert app.query_one("#btn-dry-run", Button).disabled is False
            assert app.query_one("#btn-launch", Button).disabled is False

    async def _run_save() -> None:
        prov = FakeProvisioner()
        app = ChainSetupApp(
            ready_env(docker=False),
            config=TuiLaunchConfig(cwd=tmp_path / "clean", provisioner=prov),
        )
        async with app.run_test(size=(130, 40)) as pilot:
            await _advance_to_review(pilot, taxonomy_id="#rb-tax-arxiv")
            assert app.query_one("#btn-launch", Button).disabled is True
            assert app.query_one("#btn-dry-run", Button).disabled is False
            await pilot.click("#btn-dry-run")
            await _wait_for_display(pilot, app, "#ready-card")
            assert "CONFIG SAVED" in _static_text(app, "#ready-body")
            assert app.query_one("#btn-open-inspector").display is False
            await pilot.click("#btn-done")

        assert isinstance(app.return_value, CompletedOutcome)
        assert app.return_value.outcome.dry_run is True
        assert app.return_value.outcome.config_path is not None
        assert app.return_value.outcome.config_path.is_file()
        assert prov.provision_calls == []

    asyncio.run(_run_no_clobber())
    asyncio.run(_run_save())


def test_tui_missing_compose_file_disables_launch(tmp_path: Path) -> None:
    missing = tmp_path / "does-not-exist.yaml"

    async def _run() -> None:
        app = ChainSetupApp(
            ready_env(docker=True, compose_file=missing),
            config=TuiLaunchConfig(cwd=tmp_path, compose_file=missing),
        )
        async with app.run_test(size=(130, 40)) as pilot:
            assert list(app.query("#btn-demo")) == []
            step1 = _static_text(app, "#docker-missing-callout")
            assert "deploy/docker/compose.yaml was not found" in step1
            assert "discovery-inspector --demo" in step1
            await _advance_to_review(pilot)
            assert app.query_one("#btn-launch", Button).disabled is True
            assert "deploy/docker/compose.yaml was not found" in _static_text(
                app, "#review-blocker-callout"
            )

    asyncio.run(_run())


def test_tui_recheck_worker_exception_recovers_and_succeeds(tmp_path: Path) -> None:
    calls = 0

    def _probe() -> EnvironmentReport:
        nonlocal calls
        calls += 1
        if calls == 1:
            raise RuntimeError("transient docker probe failure")
        return ready_env(docker=True)

    async def _run() -> None:
        cfg = TuiLaunchConfig(cwd=tmp_path, env_prober=_probe)
        stopped_env = ready_env(docker=False, stopped_detail="Cannot connect to the Docker daemon")
        app = ChainSetupApp(stopped_env, config=cfg)
        async with app.run_test(size=(136, 42)) as pilot:
            await _advance_to_review(pilot)
            assert str(app.query_one("#btn-dry-run", Button).label) == "Save Config"
            assert app.query_one("#btn-launch", Button).disabled is True
            await pilot.click("#btn-recheck")
            await _wait_for_button_enabled(pilot, app, "#btn-recheck")
            assert calls == 1 and app._rechecking is False
            assert str(app.query_one("#btn-recheck", Button).label) == "↻ Re-check (r)"
            assert "transient docker probe failure" in _static_text(app, "#review-blocker-callout")
            await pilot.click("#btn-recheck")
            await _wait_for_button_enabled(pilot, app, "#btn-launch")
            assert calls == 2 and app.query_one("#btn-launch", Button).disabled is False
            assert app.query_one("#review-blocker-box").display is False
            assert "✓ Docker" in _static_text(app, "#env-body")
            for bid in ("#btn-edit", "#btn-back-statements", "#btn-back-taxonomy"):
                await pilot.click(bid)
            await pilot.click("#rb-mode-custom")
            await _advance_to_review(pilot)
            moniker = app.query_one("#in-moniker", Input)
            moniker.focus()
            await pilot.press("r")
            await pilot.pause()
            assert moniker.value.endswith("r") and calls == 2

    asyncio.run(_run())


def test_render_verbatim_notices_surfaces_unreadable_notice_error(tmp_path: Path) -> None:
    pack_dir = tmp_path / "broken-notice"
    pack_dir.mkdir()
    (pack_dir / "NOTICE").mkdir()  # directory at NOTICE path triggers IsADirectoryError
    summary = SeedPackSummary(
        pack_id="broken-notice",
        pack_dir=pack_dir,
        license="CC-BY-4.0",
        depends_on=(),
        group="statements",
        node_count=1,
        edge_count=0,
        total_bytes=64,
    )
    plan = ResolvedSeedPlan(
        pack_ids=("broken-notice",),
        auto_linked_map_ids=(),
        edge_count=0,
        area_count=0,
        statement_count=1,
        estimated_bytes=64,
        estimated_tx_count=1,
        required_licenses=("CC-BY-4.0",),
        non_cc0_packs=(summary,),
        warnings=(),
    )
    rendered = render_verbatim_notices(plan)
    assert "unable to read NOTICE file" in rendered
    assert "(no NOTICE file present)" not in rendered
