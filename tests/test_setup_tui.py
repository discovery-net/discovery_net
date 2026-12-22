"""Headless Textual Pilot tests for the full-screen split-pane ``discovery-net init`` TUI."""

from __future__ import annotations

import asyncio
import json
import os
from collections.abc import Callable, Mapping
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
from textual.widgets import Button, Collapsible, ContentSwitcher, Input, RadioSet, Static, Switch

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
from discovery_net.setup.intent import SeedIntent
from discovery_net.setup.interfaces import ProvisionedChain
from discovery_net.setup.preflight import EnvironmentReport, ToolStatus
from discovery_net.setup.spec import (
    ChainSetupSpec,
    SeedingSpec,
    compose_project_name,
    default_p2p_network,
)
from discovery_net.setup.tui import ChainSetupApp, TuiLaunchConfig

_REPO_ROOT = Path(__file__).resolve().parent.parent
_PACKS_ROOT = _REPO_ROOT / "seed" / "packs"
_COMPOSE_FILE = _REPO_ROOT / "localnet" / "compose.yaml"


class _FakeProvisioner:
    def __init__(self) -> None:
        self.calls: list[ChainSetupSpec] = []

    def check_ready(self, spec: ChainSetupSpec, env: EnvironmentReport) -> tuple[str, ...]:
        del spec, env
        return ()

    def provision(
        self,
        spec: ChainSetupSpec,
        *,
        on_progress: Callable[[str], None] | None = None,
    ) -> ProvisionedChain:
        self.calls.append(spec)
        if on_progress is not None:
            on_progress("Waiting for CometBFT RPC warmup...")
        data_dir = spec.data_dir.resolve()
        return ProvisionedChain(
            chain_id=spec.chain_id,
            moniker=spec.moniker,
            data_dir=data_dir,
            rpc_url=f"http://127.0.0.1:{spec.backend.rpc_port}",
            ledger_path=data_dir / spec.moniker / "ledger-data" / "artifact-ledger.sqlite",
            genesis_path=data_dir / "genesis.json",
            genesis_sha256="b" * 64,
            env_file=data_dir / f"{spec.moniker}.env",
            compose_file=_COMPOSE_FILE,
            compose_project_name=compose_project_name(spec.chain_id, spec.moniker),
            p2p_network=spec.backend.p2p_network or default_p2p_network(spec.chain_id),
        )


class _FakeSeedTarget:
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
        return SubmitCommitted(
            tx_hash="e" * 64,
            node_refs={n.logical_id: Ref(f"r:{n.logical_id}") for n in nodes},
        )


def _env(*, docker: bool = True) -> EnvironmentReport:
    return EnvironmentReport(
        docker=ToolStatus(available=docker, detail="27.0" if docker else "not running"),
        docker_compose=ToolStatus(available=docker, detail="2.29" if docker else "missing"),
        cometbft=ToolStatus(available=False, detail="not installed"),
        lean=ToolStatus(available=False, detail="optional"),
        free_disk_bytes=80 * 1024**3,
        rpc_port_available=True,
        inspector_port_available=True,
        packs_dir=_PACKS_ROOT,
        compose_file=_COMPOSE_FILE if docker else None,
        repo_root=_REPO_ROOT,
    )


def _static_text(app: ChainSetupApp, selector: str) -> str:
    return str(app.query_one(selector, Static).render())


def test_tui_live_preview_auto_linking_technical_toggle_and_license_gate(tmp_path: Path) -> None:
    async def _run() -> None:
        app = ChainSetupApp(_env(), config=TuiLaunchConfig(cwd=tmp_path))
        async with app.run_test(size=(130, 42)) as pilot:
            # Step 1 -> Step 2 (Organization)
            await pilot.click("#btn-next-mode")
            assert app.query_one("#step-switcher", ContentSwitcher).current == "taxonomy"

            # Select MSC2020 Detailed -> right pane updates immediately with 597 areas.
            await pilot.click("#rb-tax-msc2020_l2")
            await pilot.pause()
            preview = _static_text(app, "#preview-body")
            assert "597" in preview
            assert "CC-BY-NC-SA-4.0" in _static_text(app, "#license-body")
            assert "Needs confirmation" in _static_text(app, "#license-body")

            # Step 2 -> Step 3 (Statements)
            await pilot.click("#btn-next-taxonomy")
            assert app.query_one("#step-switcher", ContentSwitcher).current == "statements"
            assert app.query_one("#sw-sa", Switch).disabled is True

            # Toggle Formal Conjectures + Wikipedia/OEIS -> auto-linked maps appear!
            await pilot.click("#sw-fc")
            await pilot.pause()
            assert app.query_one("#sw-sa", Switch).disabled is False
            await pilot.click("#sw-sa")
            await pilot.pause()

            preview2 = _static_text(app, "#preview-body")
            assert "2,782" in preview2  # 1844 + 938 statements
            assert "4,021" in preview2  # 534 + 2366 + 1121 edges
            assert "Auto-linked" in preview2
            assert "CC-BY-SA-4.0" in _static_text(app, "#license-body")

            # 'd' toggles Technical details collapsible (starts collapsed!).
            collapsible = app.query_one("#tech-collapsible", Collapsible)
            assert collapsible.collapsed is True
            await pilot.press("d")
            await pilot.pause()
            assert collapsible.collapsed is False
            tech = _static_text(app, "#tech-body")
            assert "map-fc-msc2020-l1" in tech
            assert "map-fc-sa-msc2020-l1" in tech
            assert "accepted_licenses" not in tech[tech.index("{") :]
            await pilot.press("d")
            assert collapsible.collapsed is True

            # Step 3 -> Step 5 (License Review; Runtime skipped in QuickStart)
            await pilot.click("#btn-next-statements")
            assert app.query_one("#step-switcher", ContentSwitcher).current == "licenses"
            assert app.query_one("#btn-next-licenses", Button).disabled is True
            assert app.query_one("#btn-launch", Button).disabled is True

            # Confirm non-CC0 checkbox enables Continue & Launch!
            await pilot.click("#chk-accept-licenses")
            await pilot.pause()
            assert app.query_one("#btn-next-licenses", Button).disabled is False
            assert "Confirmed" in _static_text(app, "#license-body")

            await pilot.click("#btn-next-licenses")
            assert app.query_one("#step-switcher", ContentSwitcher).current == "review"
            assert app.query_one("#btn-launch", Button).disabled is False

            # Adding a NEW statement subset (arXiv) resets confirmation for its new NOTICE!
            await pilot.press("escape")  # back to licenses
            await pilot.press("escape")  # back to statements
            assert app.query_one("#step-switcher", ContentSwitcher).current == "statements"
            await pilot.click("#sw-arxiv")
            await pilot.pause()
            assert app.query_one("#btn-launch", Button).disabled is True
            assert "per-paper license terms" in _static_text(app, "#notice-verbatim-body")

            # Quit cleanly with 'q' -> zero files written!
            await pilot.press("q")
        assert app.return_value is not None
        assert app.return_value.cancelled is True
        assert list(tmp_path.iterdir()) == []

    asyncio.run(_run())


def test_tui_execution_view_ready_card_and_open_inspector(tmp_path: Path) -> None:
    async def _run() -> None:
        prov = _FakeProvisioner()
        app = ChainSetupApp(
            _env(),
            config=TuiLaunchConfig(
                cwd=tmp_path,
                provisioner=prov,
                seed_target_factory=lambda _c, _k, _cb: _FakeSeedTarget(),
            ),
        )
        async with app.run_test(size=(130, 40)) as pilot:
            await pilot.click("#btn-next-mode")
            await pilot.click("#rb-tax-arxiv")
            await pilot.click("#btn-next-taxonomy")
            await pilot.click("#btn-next-statements")
            # CC0-1.0 only -> skips License Review directly to Review & Launch!
            assert app.query_one("#step-switcher", ContentSwitcher).current == "review"
            assert app.query_one("#btn-launch", Button).disabled is False

            await pilot.click("#btn-launch")
            for _ in range(30):
                await pilot.pause(0.05)
                if app.query_one("#ready-card").display:
                    break
            assert app.query_one("#ready-card").display is True
            ready_text = _static_text(app, "#ready-body")
            assert "CHAIN READY" in ready_text
            assert "discovery-local-1" in ready_text
            await pilot.click("#btn-open-inspector")

        assert app.return_value is not None
        assert app.return_value.cancelled is False
        assert app.return_value.open_inspector is True
        assert app.return_value.outcome is not None
        assert len(prov.calls) == 1
        cfg_file = tmp_path / "run" / "discovery-local-1" / "chain-setup.json"
        saved = json.loads(cfg_file.read_text(encoding="utf-8"))
        assert saved["seeding"]["intent"]["taxonomy"] == "arxiv"
        assert "accepted_licenses" not in saved["seeding"]

    asyncio.run(_run())


def test_tui_custom_pem_validation_and_missing_docker_demo_action(tmp_path: Path) -> None:
    loose = tmp_path / "loose.pem"
    key = Ed25519PrivateKey.generate()
    loose.write_bytes(key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
    if os.name == "posix":
        os.chmod(loose, 0o644)

    async def _run_custom() -> None:
        app = ChainSetupApp(_env(), config=TuiLaunchConfig(cwd=tmp_path))
        async with app.run_test(size=(130, 42)) as pilot:
            await pilot.click("#rb-mode-custom")
            await pilot.click("#btn-next-mode")
            await pilot.click("#btn-next-taxonomy")
            await pilot.click("#btn-next-statements")
            assert app.query_one("#step-switcher", ContentSwitcher).current == "runtime"
            app.query_one("#rb-key-existing").scroll_visible(animate=False)
            await pilot.pause()
            await pilot.click("#rb-key-existing")
            key_input = app.query_one("#in-key-path", Input)
            key_input.value = str(loose)
            await pilot.pause()
            await pilot.click("#btn-next-runtime")
            if os.name == "posix":
                assert app.query_one("#step-switcher", ContentSwitcher).current == "runtime"
                assert "chmod 600" in _static_text(app, "#runtime-error")
            await pilot.press("escape")
            await pilot.press("q")

    async def _run_demo() -> None:
        app = ChainSetupApp(_env(docker=False), config=TuiLaunchConfig(cwd=tmp_path))
        async with app.run_test(size=(130, 40)) as pilot:
            await pilot.click("#btn-demo")
        assert app.return_value is not None
        assert app.return_value.demo_inspector is True

    asyncio.run(_run_custom())
    asyncio.run(_run_demo())


def test_tui_prefilled_initial_spec_explicit_packs_dry_run_guard_and_failure_resume(
    tmp_path: Path,
) -> None:
    async def _run_prefilled_intent() -> None:
        initial = ChainSetupSpec(
            chain_id="prefilled-1",
            data_dir=tmp_path / "prefilled-dir",
            seeding=SeedingSpec(
                packs_dir=_PACKS_ROOT,
                intent=SeedIntent(
                    taxonomy="msc2020_l2",
                    include_formal_conjectures=True,
                    include_cc_by_sa=True,
                ),
            ),
        )
        app = ChainSetupApp(_env(), config=TuiLaunchConfig(cwd=tmp_path, initial_spec=initial))
        async with app.run_test(size=(130, 42)) as pilot:
            await pilot.pause()
            # Step 2 RadioSet and Step 3 Switches initialize in sync with initial_spec.
            assert app.query_one("#taxonomy-radio", RadioSet).pressed_index == 3
            assert app.query_one("#sw-fc", Switch).value is True
            assert app.query_one("#sw-sa", Switch).value is True
            assert app.query_one("#sw-sa", Switch).disabled is False
            assert app.query_one("#sw-arxiv", Switch).disabled is False
            assert "597" in _static_text(app, "#preview-body")
            assert "2,782" in _static_text(app, "#preview-body")

    async def _run_explicit_packs_and_guard() -> None:
        existing = tmp_path / "already-here"
        existing.mkdir()
        (existing / "keep.txt").write_text("x", encoding="utf-8")
        explicit = ChainSetupSpec(
            chain_id="exp-1",
            data_dir=existing,
            seeding=SeedingSpec(packs_dir=_PACKS_ROOT, pack_ids=("formal-conjectures-arxiv",)),
        )

        class _FailingTarget(_FakeSeedTarget):
            def submit(
                self,
                nodes: tuple[SeedNode, ...],
                edges: tuple[SeedEdge, ...],
                *,
                resolved: Mapping[LogicalId, Ref],
            ) -> SubmitResult:
                del nodes, edges, resolved
                raise RuntimeError("boom during seeding")

        app = ChainSetupApp(
            _env(),
            config=TuiLaunchConfig(
                cwd=tmp_path,
                initial_spec=explicit,
                provisioner=_FakeProvisioner(),
                seed_target_factory=lambda _c, _k, _cb: _FailingTarget(),
            ),
        )
        async with app.run_test(size=(130, 42)) as pilot:
            await pilot.pause()
            assert "Explicit packs" in _static_text(app, "#preview-body")
            await pilot.click("#btn-next-mode")
            await pilot.click("#btn-next-taxonomy")
            await pilot.click("#btn-next-statements")
            assert app.query_one("#step-switcher", ContentSwitcher).current == "licenses"
            await pilot.click("#chk-accept-licenses")
            await pilot.click("#btn-next-licenses")
            assert app.query_one("#step-switcher", ContentSwitcher).current == "review"
            assert "--pack formal-conjectures-arxiv" in _static_text(app, "#review-summary-body")
            # Non-empty dir blocks BOTH Launch and Save Dry-Run until Reuse is checked.
            assert app.query_one("#btn-dry-run", Button).disabled is True
            assert app.query_one("#btn-launch", Button).disabled is True
            await pilot.click("#chk-reuse-review")
            await pilot.pause()
            assert app.query_one("#btn-dry-run", Button).disabled is False
            assert app.query_one("#btn-launch", Button).disabled is False
            await pilot.click("#btn-launch")
            for _ in range(30):
                await pilot.pause(0.05)
                if app.query_one("#error-card").display:
                    break
            err_body = _static_text(app, "#error-body")
            assert "--accept-license 'Apache-2.0 AND CC-BY-4.0'" in err_body
            assert "discovery-net seed formal-conjectures-arxiv" in err_body

    async def _run_explicit_packs_custom_step4() -> None:
        explicit = ChainSetupSpec(
            chain_id="custom-pack-1",
            data_dir=tmp_path / "custom-pack-dir",
            seeding=SeedingSpec(packs_dir=_PACKS_ROOT, pack_ids=("arxiv-math",)),
        )
        app = ChainSetupApp(_env(), config=TuiLaunchConfig(cwd=tmp_path, initial_spec=explicit))
        async with app.run_test(size=(130, 42)) as pilot:
            await pilot.click("#rb-mode-custom")
            await pilot.click("#btn-next-mode")
            await pilot.click("#btn-next-taxonomy")
            await pilot.click("#btn-next-statements")
            assert app.query_one("#step-switcher", ContentSwitcher).current == "runtime"
            await pilot.click("#btn-next-runtime")
            assert app.query_one("#step-switcher", ContentSwitcher).current == "review"
            assert app._state.spec.seeding.intent is None
            assert "--pack arxiv-math" in _static_text(app, "#review-summary-body")

    asyncio.run(_run_prefilled_intent())
    asyncio.run(_run_explicit_packs_and_guard())
    asyncio.run(_run_explicit_packs_custom_step4())


def test_tui_docker_blocker_specific_reason_save_config_label_and_live_recheck(
    tmp_path: Path,
) -> None:
    stopped_docker_env = EnvironmentReport(
        docker=ToolStatus(available=False, detail="Cannot connect to the Docker daemon"),
        docker_compose=ToolStatus(available=True, detail="2.29"),
        cometbft=ToolStatus(available=False, detail="not installed"),
        lean=ToolStatus(available=False, detail="optional"),
        free_disk_bytes=80 * 1024**3,
        rpc_port_available=True,
        inspector_port_available=True,
        packs_dir=_PACKS_ROOT,
        compose_file=_COMPOSE_FILE,
        repo_root=_REPO_ROOT,
    )
    probed = [stopped_docker_env, _env(docker=True)]
    calls = 0

    def _probe() -> EnvironmentReport:
        nonlocal calls
        calls += 1
        return probed[min(calls, len(probed) - 1)]

    async def _run() -> None:
        app = ChainSetupApp(
            stopped_docker_env,
            config=TuiLaunchConfig(cwd=tmp_path, env_prober=_probe),
        )
        async with app.run_test(size=(136, 42)) as pilot:
            await pilot.click("#btn-next-mode")
            await pilot.click("#btn-next-taxonomy")
            await pilot.click("#btn-next-statements")
            assert app.query_one("#step-switcher", ContentSwitcher).current == "review"
            assert str(app.query_one("#btn-dry-run", Button).label) == "Save Config"
            assert app.query_one("#btn-launch", Button).disabled is True
            blocker_text = _static_text(app, "#review-blocker-callout")
            assert "Docker daemon is not running" in blocker_text
            assert "Cannot connect to the Docker daemon" in blocker_text
            assert "Start Docker Desktop" in blocker_text or "start Docker Desktop" in blocker_text
            assert "Save Config" in blocker_text
            assert "Docker localnet unavailable" not in blocker_text
            assert app.query_one("#recheck-row").display is True

            # Clicking Re-check probes in background worker and unlocks Launch live!
            await pilot.click("#btn-recheck")
            for _ in range(30):
                await pilot.pause(0.05)
                if not app.query_one("#btn-launch", Button).disabled:
                    break
            assert calls == 1
            assert app.query_one("#btn-launch", Button).disabled is False
            assert app.query_one("#review-blocker-box").display is False
            assert "✓ Docker" in _static_text(app, "#env-body")

            # Typing 'r' inside an Input types 'r' instead of triggering recheck.
            await pilot.click("#btn-edit")
            await pilot.click("#btn-back-statements")
            await pilot.click("#btn-back-taxonomy")
            await pilot.click("#rb-mode-custom")
            await pilot.click("#btn-next-mode")
            await pilot.click("#btn-next-taxonomy")
            await pilot.click("#btn-next-statements")
            moniker = app.query_one("#in-moniker", Input)
            moniker.focus()
            await pilot.press("r")
            await pilot.pause()
            assert moniker.value.endswith("r")
            assert calls == 1

    asyncio.run(_run())
