"""Full-screen split-pane Textual application for ``discovery-net init``."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import ClassVar

from textual import work
from textual.app import App, ComposeResult
from textual.binding import Binding, BindingType
from textual.containers import Horizontal
from textual.widgets import (
    Button,
    Checkbox,
    ContentSwitcher,
    Footer,
    Input,
    RadioSet,
    Static,
    Switch,
)

from discovery_net.seeding import SeedCatalog
from discovery_net.setup.intent import TAXONOMY_OPTIONS
from discovery_net.setup.interfaces import (
    ChainProvisioner,
    ProvisionEvent,
    ProvisioningInterruptedError,
)
from discovery_net.setup.preflight import EnvironmentReport, probe_environment
from discovery_net.setup.runner import (
    ProvisionOptions,
    ProvisionOutcome,
    SeedTargetFactory,
    provision_chain,
)
from discovery_net.setup.spec import ChainSetupSpec, KeyPolicy
from discovery_net.setup.tui._controller import (
    TuiState,
    apply_intent_change,
    build_initial_state,
    can_launch,
    can_save_dry_run,
    is_docker_ready,
    next_step,
    previous_step,
    step_sequence,
)
from discovery_net.setup.tui._views import (
    compose_left_pane,
    handle_fc_switch,
    sync_after_intent,
    sync_all_views,
    sync_runtime_inputs,
)
from discovery_net.setup.tui.execution import ExecutionPane
from discovery_net.setup.tui.widgets import PreviewSidebar, TopHeaderBar


@dataclass(frozen=True, slots=True, kw_only=True)
class TuiOutcome:
    """Result returned by ``ChainSetupApp.run()`` once the terminal exits alt-screen."""

    cancelled: bool = False
    demo_inspector: bool = False
    open_inspector: bool = False
    outcome: ProvisionOutcome | None = None
    interrupted_error: ProvisioningInterruptedError | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class TuiLaunchConfig:
    """Optional overrides and test seams passed to ``ChainSetupApp``."""

    catalog: SeedCatalog | None = None
    cwd: Path | None = None
    initial_spec: ChainSetupSpec | None = None
    compose_file: Path | None = None
    provisioner: ChainProvisioner | None = None
    seed_target_factory: SeedTargetFactory | None = None
    env_prober: Callable[[], EnvironmentReport] | None = None


class ChainSetupApp(App[TuiOutcome]):
    """Split-pane OpenClaw-style Textual wizard for bootstrapping a Discovery Net chain."""

    CSS_PATH: ClassVar[str] = "theme.tcss"
    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("tab", "focus_next", "Pane", priority=True),
        Binding("d", "toggle_details", "Technical details"),
        Binding("r", "recheck_env", "Re-check"),
        Binding("escape", "go_back", "Back"),
        Binding("q", "quit_wizard", "Quit"),
    ]

    def __init__(
        self,
        env: EnvironmentReport,
        *,
        config: TuiLaunchConfig | None = None,
    ) -> None:
        super().__init__()
        self.title = "Discovery Net · Chain Setup"
        cfg = config if config is not None else TuiLaunchConfig()
        self._state = build_initial_state(
            env,
            catalog=cfg.catalog,
            cwd=cfg.cwd,
            initial_spec=cfg.initial_spec,
            compose_file=cfg.compose_file,
        )
        self._provisioner = cfg.provisioner
        self._seed_target_factory = cfg.seed_target_factory
        self._env_prober = cfg.env_prober
        self._explicit_compose_file = cfg.compose_file
        self._final_outcome: ProvisionOutcome | None = None
        self._interrupted_error: ProvisioningInterruptedError | None = None
        self._provisioning = False
        self._rechecking = False

    def compose(self) -> ComposeResult:
        docker_ready = is_docker_ready(self._state.env, self._state.compose_file)
        yield TopHeaderBar(id="top-bar")
        with ContentSwitcher(initial="split-body", id="main-switcher"):
            with Horizontal(id="split-body"):
                yield from compose_left_pane(self._state, docker_ready=docker_ready)
                yield PreviewSidebar(id="right-pane")
            yield ExecutionPane(id="execution-pane")
        with Horizontal(id="bottom-bar"):
            yield Footer(show_command_palette=False)
            yield Static("↑↓ Navigate · Space Toggle · Enter Select", id="nav-hint")

    def on_mount(self) -> None:
        """Hydrate initial preview sidebar, callouts, and header state."""
        self.query_one("#runtime-error").display = False
        sync_all_views(self, self._state)

    def action_toggle_details(self) -> None:
        """Toggle the right-pane Technical details collapsible."""
        if not self._provisioning:
            self.query_one("#right-pane", PreviewSidebar).toggle_technical_details()

    def action_recheck_env(self) -> None:
        """Re-probe Docker, Compose, and local ports without losing wizard state."""
        if self._provisioning or self._rechecking:
            return
        self._rechecking = True
        btn = self.query_one("#btn-recheck", Button)
        btn.disabled = True
        btn.label = "Checking..."
        self._run_recheck_worker()

    def action_go_back(self) -> None:
        """Step backwards (or cancel on Step 1); intentionally ignored while provisioning."""
        if self._provisioning:
            return
        prev = previous_step(self._state)
        if prev is None:
            self.exit(TuiOutcome(cancelled=True))
            return
        self._state.active_step = prev
        self.query_one("#step-switcher", ContentSwitcher).current = prev
        sync_all_views(self, self._state)

    def action_quit_wizard(self) -> None:
        """Cancel cleanly with zero writes; intentionally ignored while provisioning."""
        if self._provisioning:
            return
        self.exit(
            TuiOutcome(
                cancelled=self._final_outcome is None and self._interrupted_error is None,
                outcome=self._final_outcome,
                interrupted_error=self._interrupted_error,
            )
        )

    def on_radio_set_changed(self, event: RadioSet.Changed) -> None:
        """Update mode, taxonomy intent, or key policy live when any RadioSet changes."""
        rid = event.radio_set.id
        if rid == "mode-radio":
            self._state.custom_mode = event.index == 1
            sync_all_views(self, self._state)
        elif rid == "taxonomy-radio":
            reset = apply_intent_change(self._state, taxonomy=TAXONOMY_OPTIONS[event.index].choice)
            sync_after_intent(self, self._state, reset_confirm=reset)
        elif rid == "key-policy-radio":
            policies = (KeyPolicy.EPHEMERAL, KeyPolicy.GENERATE, KeyPolicy.EXISTING)
            sync_runtime_inputs(self, self._state, key_policy=policies[event.index])

    def on_switch_changed(self, event: Switch.Changed) -> None:
        """Update statement sub-toggles or Inspector enabled flag live."""
        sid = event.switch.id
        if sid == "sw-fc":
            handle_fc_switch(self, self._state, enabled=event.value)
        elif sid == "sw-sa" and self._state.intent.include_formal_conjectures:
            reset = apply_intent_change(self._state, include_cc_by_sa=event.value)
            sync_after_intent(self, self._state, reset_confirm=reset)
        elif sid == "sw-arxiv" and self._state.intent.include_formal_conjectures:
            reset = apply_intent_change(self._state, include_arxiv_statements=event.value)
            sync_after_intent(self, self._state, reset_confirm=reset)
        elif sid == "sw-inspector":
            sync_runtime_inputs(self, self._state)

    def on_checkbox_changed(self, event: Checkbox.Changed) -> None:
        """Track explicit license confirmation or existing-directory reuse checkbox."""
        cid = event.checkbox.id
        if cid == "chk-accept-licenses":
            confirm = self._state.license_confirm
            confirm.confirmed = event.value
            confirm.licenses = (
                frozenset(self._state.plan.non_cc0_licenses) if event.value else frozenset()
            )
            confirm.non_cc0_packs = (
                frozenset(p.pack_id for p in self._state.plan.non_cc0_packs)
                if event.value
                else frozenset()
            )
            sync_all_views(self, self._state)
        elif cid in {"chk-reuse", "chk-reuse-review"}:
            self._state.reuse_existing = event.value
            sync_all_views(self, self._state)

    def on_input_changed(self, event: Input.Changed) -> None:
        """Refresh live technical preview and validation on every runtime input keystroke."""
        del event
        if self._state.active_step == "runtime":
            sync_runtime_inputs(self, self._state)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        """Dispatch navigation, re-check, launch, save-config, demo, and completion buttons."""
        bid = event.button.id or ""
        if bid in {"btn-cancel", "btn-quit-mode"}:
            self.exit(TuiOutcome(cancelled=True))
        elif bid == "btn-demo":
            self.exit(TuiOutcome(demo_inspector=True))
        elif bid == "btn-open-inspector":
            self.exit(TuiOutcome(open_inspector=True, outcome=self._final_outcome))
        elif bid == "btn-done":
            self.exit(
                TuiOutcome(
                    cancelled=False,
                    outcome=self._final_outcome,
                    interrupted_error=self._interrupted_error,
                )
            )
        elif bid == "btn-recheck":
            self.action_recheck_env()
        elif bid.startswith("btn-back-") or bid == "btn-edit":
            self.action_go_back()
        elif bid.startswith("btn-next-"):
            _advance_step(self, self._state)
        elif bid in {"btn-launch", "btn-dry-run"}:
            self._start_execution(dry_run=(bid == "btn-dry-run"))

    @work(thread=True)
    def _run_recheck_worker(self) -> None:
        state = self._state
        prober = self._env_prober
        new_env = (
            prober()
            if prober is not None
            else probe_environment(
                start_dir=state.cwd,
                packs_dir=state.spec.seeding.packs_dir or state.env.packs_dir,
                compose_file=self._explicit_compose_file,
                rpc_port=state.spec.backend.rpc_port,
                inspector_port=state.spec.inspector.listen_port,
            )
        )
        self.call_from_thread(_apply_rechecked_env, self, new_env)

    def _start_execution(self, *, dry_run: bool) -> None:
        if dry_run and not can_save_dry_run(self._state):
            return
        if not dry_run and not can_launch(self._state):
            return
        self._provisioning = True
        pane = self.query_one("#execution-pane", ExecutionPane)
        pane.reset_for_run(dry_run=dry_run, est_txs=self._state.plan.estimated_tx_count)
        self.query_one("#main-switcher", ContentSwitcher).current = "execution-pane"
        self._run_provision_worker(dry_run=dry_run)

    @work(thread=True)
    def _run_provision_worker(self, *, dry_run: bool) -> None:
        state = self._state
        accepted = (
            frozenset(state.plan.non_cc0_licenses)
            if state.license_confirm.confirmed
            else frozenset()
        )
        opts = ProvisionOptions(
            accepted_licenses=accepted,
            reuse_existing=state.reuse_existing,
            dry_run=dry_run,
            write_config=True,
            compose_file=state.compose_file,
            on_event=lambda ev: self.call_from_thread(_deliver_event, self, ev),
        )
        try:
            outcome = provision_chain(
                state.spec,
                options=opts,
                provisioner=self._provisioner,
                env=state.env,
                seed_target_factory=self._seed_target_factory,
            )
        except ProvisioningInterruptedError as error:
            self._interrupted_error = error
            self.call_from_thread(_finish_execution, self, None, str(error), error)
            return
        except (FileExistsError, FileNotFoundError, OSError, RuntimeError, ValueError) as error:
            self.call_from_thread(_finish_execution, self, None, str(error), None)
            return
        self._final_outcome = outcome
        self.call_from_thread(_finish_execution, self, outcome, "", None)


def run_tui_wizard(
    env: EnvironmentReport,
    *,
    config: TuiLaunchConfig | None = None,
) -> TuiOutcome:
    """Launch the full-screen Textual wizard and return its ``TuiOutcome``."""
    app = ChainSetupApp(env, config=config)
    result = app.run()
    return result if result is not None else TuiOutcome(cancelled=True)


def _advance_step(app: ChainSetupApp, state: TuiState) -> None:
    if state.active_step == "runtime" and sync_runtime_inputs(app, state) is not None:
        return
    nxt = next_step(state)
    if nxt is not None:
        state.active_step = nxt
        app.query_one("#step-switcher", ContentSwitcher).current = nxt
        sync_all_views(app, state)


def _apply_rechecked_env(app: ChainSetupApp, new_env: EnvironmentReport) -> None:
    app._rechecking = False
    app._state.env = new_env
    app._state.compose_file = app._explicit_compose_file or new_env.compose_file
    btn = app.query_one("#btn-recheck", Button)
    btn.disabled = False
    btn.label = "↻ Re-check (r)"
    sync_all_views(app, app._state)


def _finish_execution(
    app: ChainSetupApp,
    outcome: ProvisionOutcome | None,
    error_msg: str,
    interrupted: ProvisioningInterruptedError | None,
) -> None:
    app._provisioning = False
    pane = app.query_one("#execution-pane", ExecutionPane)
    if outcome is not None:
        app.query_one("#top-bar", TopHeaderBar).update_status(
            active_step="done",
            steps=step_sequence(app._state),
            custom_mode=app._state.custom_mode,
        )
        pane.show_success(outcome)
    else:
        pane.show_failure(error_msg, interrupted)


def _deliver_event(app: ChainSetupApp, event: ProvisionEvent) -> None:
    app.query_one("#execution-pane", ExecutionPane).apply_event(event)
