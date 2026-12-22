"""Live execution timeline, progress bar, and Chain Ready card for the Textual TUI."""

from __future__ import annotations

import shlex
from typing import Final

from rich.markup import escape
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.widgets import Button, LoadingIndicator, ProgressBar, Static

from discovery_net.setup.docker_localnet import compose_down_command
from discovery_net.setup.interfaces import (
    PartialProvisionState,
    ProvisionEvent,
    ProvisioningInterruptedError,
    ProvisionPhase,
)
from discovery_net.setup.runner import ProvisionOutcome
from discovery_net.setup.spec import (
    KeyPolicy,
    format_replay_command,
    format_seed_resume_command,
)

_TIMELINE_PHASES: Final[tuple[tuple[ProvisionPhase, str], ...]] = (
    (ProvisionPhase.PREFLIGHT, "Verify environment & license gate"),
    (ProvisionPhase.CONFIG, "Write chain-setup.json"),
    (ProvisionPhase.DOCKER, "Build image & form validator / genesis"),
    (ProvisionPhase.RPC_WAIT, "Wait for CometBFT RPC (~40s v0.40 DNS warmup)"),
    (ProvisionPhase.SEEDING, "Commit seed knowledge graph in chunks"),
    (ProvisionPhase.READY, "Chain ready"),
)


class ExecutionPane(Vertical):
    """Full-width live execution timeline transitioning into Chain Ready or Partial State."""

    def __init__(self, *, id: str = "execution-pane") -> None:
        super().__init__(id=id)
        self._active_phase: ProvisionPhase = ProvisionPhase.PREFLIGHT
        self._completed_phases: set[ProvisionPhase] = set()
        self._failed_phase: ProvisionPhase | None = None
        self._logs: list[str] = []

    def compose(self) -> ComposeResult:
        with VerticalScroll(id="exec-scroll"):
            yield from _compose_running_card()
            with Vertical(id="ready-card"):
                yield Static("", id="ready-body")
            with Vertical(id="error-card"):
                yield Static("", id="error-body")
        with Horizontal(classes="nav-bar", id="exec-actions"):
            yield Static("", classes="nav-spacer")
            yield Button("Open Inspector", id="btn-open-inspector", classes="launch-btn")
            yield Button("Done", id="btn-done", classes="primary-btn")

    def reset_for_run(self, *, dry_run: bool, est_txs: int) -> None:
        """Prepare the execution view for a live launch or dry-run save."""
        self._active_phase = ProvisionPhase.CONFIG if dry_run else ProvisionPhase.PREFLIGHT
        self._completed_phases = set()
        self._failed_phase = None
        self._logs = []
        self.query_one("#exec-title", Static).update(
            "SAVING CONFIG" if dry_run else "PROVISIONING LOCALNET CHAIN"
        )
        self.query_one("#ready-card").display = False
        self.query_one("#error-card").display = False
        self.query_one("#exec-actions").display = False
        self.query_one("#exec-running-card").display = True
        self.query_one("#exec-hint").display = True
        self.query_one("#exec-log").display = True
        self.query_one("#exec-spinner").display = True
        bar = self.query_one("#exec-progress", ProgressBar)
        bar.update(total=max(est_txs, 1), progress=0)
        self.query_one("#exec-chunk-label", Static).update("starting...")
        self._refresh_timeline()

    def apply_event(self, event: ProvisionEvent) -> None:
        """Advance the step timeline, progress bar, and live log from one ``ProvisionEvent``."""
        order = [phase for phase, _ in _TIMELINE_PHASES]
        if event.phase in order:
            idx = order.index(event.phase)
            self._completed_phases.update(order[:idx])
            self._active_phase = event.phase
        self._logs.append(event.message)
        self._logs = self._logs[-10:]
        self.query_one("#exec-log", Static).update("\n".join(escape(line) for line in self._logs))
        if event.completed is not None and event.total is not None:
            bar = self.query_one("#exec-progress", ProgressBar)
            bar.update(total=max(event.total, 1), progress=event.completed)
            self.query_one("#exec-chunk-label", Static).update(
                f"{event.completed} / {event.total} txs"
            )
        else:
            self.query_one("#exec-chunk-label", Static).update(escape(event.phase.value))
        self._refresh_timeline()

    def show_success(self, outcome: ProvisionOutcome) -> None:
        """Display the final Chain Ready (or Saved Dry-Run) card and action buttons."""
        self._completed_phases.update(phase for phase, _ in _TIMELINE_PHASES)
        self._refresh_timeline()
        self.query_one("#exec-spinner").display = False
        self.query_one("#exec-hint").display = False
        self.query_one("#exec-log").display = False
        bar = self.query_one("#exec-progress", ProgressBar)
        bar.update(total=1, progress=1)
        self.query_one("#exec-chunk-label", Static).update("complete")
        ready_body = (
            _render_dry_run_ready(outcome) if outcome.dry_run else _render_live_ready(outcome)
        )
        self.query_one("#ready-body", Static).update(ready_body)
        self.query_one("#ready-card").display = True
        self.query_one("#btn-open-inspector").display = (
            not outcome.dry_run and outcome.chain is not None and outcome.spec.inspector.enabled
        )
        self.query_one("#exec-actions").display = True

    def show_failure(self, message: str, error: ProvisioningInterruptedError | None = None) -> None:
        """Display partial state and recovery commands without auto-deleting any directory."""
        self._failed_phase = self._active_phase
        self._refresh_timeline()
        self.query_one("#exec-spinner").display = False
        self.query_one("#exec-hint").display = False
        self.query_one("#error-body", Static).update(_render_failure_card(message, error))
        self.query_one("#error-card").display = True
        self.query_one("#btn-open-inspector").display = False
        self.query_one("#exec-actions").display = True

    def _refresh_timeline(self) -> None:
        lines: list[str] = []
        for phase, label in _TIMELINE_PHASES:
            if phase == self._failed_phase:
                lines.append(f"[bold #ff90a2]▲  {label}[/]")
            elif phase in self._completed_phases:
                lines.append(f"[bold #50d7b7]✓  {label}[/]")
            elif phase == self._active_phase:
                lines.append(f"[bold #90b6ff]●  {label}[/]")
            else:
                lines.append(f"[#6d7d96]○  {label}[/]")
        self.query_one("#exec-timeline", Static).update("\n".join(lines))


def _compose_running_card() -> ComposeResult:
    with Vertical(classes="exec-card", id="exec-running-card"):
        yield Static("PROVISIONING CHAIN", classes="card-title", id="exec-title")
        yield Static(
            "[#7c8da8]Provisioning active — q / Esc wait until completion[/]",
            id="exec-hint",
        )
        yield Static("", id="exec-timeline")
        with Horizontal(id="exec-progress-row"):
            yield LoadingIndicator(id="exec-spinner")
            yield ProgressBar(total=100, show_eta=False, id="exec-progress")
            yield Static("", id="exec-chunk-label")
        yield Static("", id="exec-log")


def _render_live_ready(outcome: ProvisionOutcome) -> str:
    assert outcome.chain is not None
    chain = outcome.chain
    insp = outcome.spec.inspector
    down_cmd = shlex.join(compose_down_command(chain.env_file, chain.compose_file))
    ledger = shlex.quote(str(chain.ledger_path))
    gql_cmd = (
        f"discovery-net graphql --ledger-path {ledger} '{{ contributions(last: 10) {{ title }} }}'"
    )
    lines = [
        "[bold #50d7b7]✓ CHAIN READY[/]   [#7c8da8](↑↓ scroll if commands wrap)[/]",
        f"[#a2b1c8]Chain ID:[/] [bold #f0f4fe]{escape(chain.chain_id)}[/]  "
        f"[#a2b1c8]Dashboard:[/] [#50d7b7]http://{escape(insp.listen_host)}:{insp.listen_port}[/]  "
        f"[#a2b1c8]RPC:[/] [#90b6ff]{escape(chain.rpc_url)}[/]",
        f"[#a2b1c8]Config:[/]   [#f0f4fe]{escape(str(outcome.config_path or 'n/a'))}[/]",
    ]
    if outcome.spec.seeding.key_policy is KeyPolicy.GENERATE and outcome.seeded_packs:
        key_path = chain.data_dir / "keys" / "seeder.pem"
        lines.append(f"[#a2b1c8]Key:[/]      [#f0f4fe]{escape(str(key_path))} (chmod 600)[/]")
    if outcome.seeded_packs:
        lines.append(
            f"[#a2b1c8]Seeded:[/]   [#50d7b7]+{outcome.nodes_to_submit:,} nodes, "
            f"+{outcome.edges_to_submit:,} edges ({outcome.transactions_committed} txs)[/]"
        )
    query_cmd = f"discovery-net query --ledger-path {escape(ledger)} contributions"
    lines.extend(
        (
            "[bold #f0f4fe]Next steps:[/]",
            f"  [#a2b1c8]Stop:[/]    [#90b6ff]{escape(down_cmd)}[/]",
            f"  [#a2b1c8]Query:[/]   [#90b6ff]{query_cmd}[/]",
            f"  [#a2b1c8]GraphQL:[/] [#90b6ff]{escape(gql_cmd)}[/]",
        )
    )
    if outcome.has_lean_packs:
        verify_cmd = f"discovery-net verify --ledger-path {escape(ledger)} <artifact_ref>"
        lines.append(f"  [#a2b1c8]Verify:[/]  [#90b6ff]{verify_cmd}[/]")
    return "\n".join(lines)


def _render_dry_run_ready(outcome: ProvisionOutcome) -> str:
    cfg = str(outcome.config_path) if outcome.config_path is not None else "not written"
    non_cc0 = [lic for lic in outcome.seed_licenses if lic != "CC0-1.0"]
    replay = (
        format_replay_command(
            outcome.spec, config_path=outcome.config_path, required_licenses=non_cc0
        )
        if outcome.config_path is not None
        else ""
    )
    lines = [
        "[bold #50d7b7]✓ CONFIG SAVED[/]",
        "",
        f"[#a2b1c8]Config path:[/]   [#f0f4fe]{escape(cfg)}[/]",
        f"[#a2b1c8]Planned graph:[/] [bold #90b6ff]+{outcome.nodes_to_submit:,} nodes[/], "
        f"[bold #6fd3e6]+{outcome.edges_to_submit:,} edges[/]",
    ]
    if replay:
        lines.extend(("", "[#a2b1c8]Replay command:[/]", f"  [#90b6ff]{escape(replay)}[/]"))
    return "\n".join(lines)


def _render_failure_card(message: str, error: ProvisioningInterruptedError | None) -> str:
    lines = [
        "[bold #ff90a2]▲ PROVISIONING DID NOT COMPLETE (nothing auto-deleted)[/]",
        "",
        escape(message),
    ]
    if error is None:
        return "\n".join(lines)
    state = error.state
    lines.append(f"\n[#a2b1c8]Data dir:[/] {escape(str(state.data_dir))}")
    if state.env_file is not None and state.compose_file is not None:
        down = shlex.join(compose_down_command(state.env_file, state.compose_file))
        lines.append(f"[#a2b1c8]Stop stack:[/] [#90b6ff]{escape(down)}[/]")
    if state.config_path is not None:
        resume = _format_tui_resume_init(state)
        lines.append(f"[#a2b1c8]Resume:[/]     [#90b6ff]{escape(resume)}[/]")
    if state.chain is not None:
        seed_cmd = format_seed_resume_command(
            pack_ids=state.pack_ids,
            rpc_url=state.chain.rpc_url,
            ledger_path=state.chain.ledger_path,
            required_licenses=state.accepted_licenses,
        )
        lines.append(f"[#a2b1c8]Seed:[/]       [#90b6ff]{escape(seed_cmd)}[/]")
    return "\n".join(lines)


def _format_tui_resume_init(state: PartialProvisionState) -> str:
    assert state.config_path is not None
    if state.spec is not None:
        return format_replay_command(
            state.spec,
            config_path=state.config_path,
            required_licenses=state.accepted_licenses,
            reuse_existing=True,
        )
    argv = ["discovery-net", "init", "--config", str(state.config_path), "--reuse-existing"]
    for lic in dict.fromkeys(state.accepted_licenses):
        if lic and lic != "CC0-1.0":
            argv.extend(("--accept-license", lic))
    argv.append("--yes")
    return shlex.join(argv)
