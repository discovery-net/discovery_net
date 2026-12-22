"""Header bar and live-updating right-pane preview widgets for the Chain Setup TUI."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final

from rich.markup import escape
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.widgets import Collapsible, Static

from discovery_net.setup.intent import (
    LICENSE_INFO,
    ResolvedSeedPlan,
    SeedIntent,
    split_license_badges,
    taxonomy_label,
)
from discovery_net.setup.preflight import EnvironmentReport
from discovery_net.setup.spec import ChainSetupSpec, dump_setup_spec

_STEP_NAMES: Final[dict[str, str]] = {
    "mode": "Mode",
    "taxonomy": "Organization",
    "statements": "Statements",
    "runtime": "Runtime",
    "licenses": "Licenses",
    "review": "Launch",
}


@dataclass(frozen=True, slots=True, kw_only=True)
class PreviewSnapshot:
    """Immutable snapshot pushed into the right sidebar on every selection or keystroke."""

    env: EnvironmentReport
    spec: ChainSetupSpec
    intent: SeedIntent
    plan: ResolvedSeedPlan
    custom_mode: bool
    licenses_confirmed: bool


class TopHeaderBar(Horizontal):
    """Top bar displaying Discovery Net branding, step breadcrumbs, and active mode pill."""

    def compose(self) -> ComposeResult:
        yield Static("[#90b6ff]◆[/] Discovery Net · Chain Setup", id="brand-title")
        yield Static("", id="step-crumbs")
        yield Static("QuickStart", id="mode-badge")

    def update_status(
        self,
        *,
        active_step: str,
        steps: tuple[str, ...],
        custom_mode: bool,
    ) -> None:
        """Refresh dynamically numbered breadcrumbs and the mode pill."""
        crumbs = _render_step_crumbs(active_step, steps)
        self.query_one("#step-crumbs", Static).update(crumbs)
        badge = self.query_one("#mode-badge", Static)
        badge.update("Custom" if custom_mode else "QuickStart")
        badge.set_class(custom_mode, "custom-mode")


class PreviewSidebar(VerticalScroll):
    """Right-hand live sidebar: Environment, Live Graph Preview, Licenses, and Tech Details."""

    def compose(self) -> ComposeResult:
        with Vertical(classes="sidebar-card", id="env-card"):
            yield Static("ENVIRONMENT", classes="card-title")
            yield Static("", id="env-body")
        with Vertical(classes="sidebar-card", id="preview-card"):
            yield Static("LIVE GRAPH PREVIEW", classes="card-title")
            yield Static("", id="preview-body")
        with Vertical(classes="sidebar-card", id="license-card"):
            yield Static("LICENSES REQUIRED", classes="card-title")
            yield Static("", id="license-body")
        with Collapsible(
            title="Technical details  (press d)",
            collapsed=True,
            id="tech-collapsible",
        ):
            yield Static("", id="tech-body")

    def refresh_preview(self, snapshot: PreviewSnapshot) -> None:
        """Re-render all four right-pane cards from ``snapshot``."""
        self.query_one("#env-body", Static).update(_render_env_pills(snapshot.env))
        self.query_one("#preview-body", Static).update(
            _render_graph_preview(snapshot.spec, snapshot.intent, snapshot.plan)
        )
        self.query_one("#license-body", Static).update(
            _render_license_pills(snapshot.plan, confirmed=snapshot.licenses_confirmed)
        )
        self.query_one("#tech-body", Static).update(
            _render_technical_details(snapshot.spec, snapshot.plan)
        )

    def toggle_technical_details(self) -> bool:
        """Flip the Technical details collapsible and return the new collapsed state."""
        collapsible = self.query_one("#tech-collapsible", Collapsible)
        collapsible.collapsed = not collapsible.collapsed
        return collapsible.collapsed


def _render_step_crumbs(active_step: str, steps: tuple[str, ...]) -> str:
    active_idx = steps.index(active_step) if active_step in steps else len(steps)
    parts: list[str] = []
    for idx, step_id in enumerate(steps):
        label = f"{idx + 1} {_STEP_NAMES.get(step_id, step_id.title())}"
        if step_id == active_step:
            parts.append(f"[bold #90b6ff]● {label}[/]")
        elif idx < active_idx:
            parts.append(f"[#50d7b7]✓ {label}[/]")
        else:
            parts.append(f"[#6d7d96]○ {label}[/]")
    return "  [#26354a]·[/]  ".join(parts)


def _pill(glyph: str, label: str, color: str) -> str:
    return f"[on #1c2a43][{color}] {glyph} {escape(label)} [/][/]"


def _render_env_pills(env: EnvironmentReport) -> str:
    docker_pill = (
        _pill("✓", "Docker", "#50d7b7") if env.docker.available else _pill("▲", "Docker", "#ffc16d")
    )
    compose_pill = (
        _pill("✓", "Compose", "#50d7b7")
        if env.docker_compose.available
        else _pill("▲", "Compose", "#ffc16d")
    )
    comet_pill = (
        _pill("✓", "CometBFT", "#50d7b7")
        if env.cometbft.available
        else _pill("○", "CometBFT", "#a2b1c8")
    )
    lean_pill = (
        _pill("✓", "Lean v4.36.0", "#50d7b7")
        if env.lean.available
        else _pill("○", "Lean v4.36.0", "#a2b1c8")
    )
    free_gb = env.free_disk_bytes / (1024**3)
    rpc_state = "[#50d7b7]free[/]" if env.rpc_port_available else "[#ffc16d]auto-bump[/]"
    insp_state = "[#50d7b7]free[/]" if env.inspector_port_available else "[#ffc16d]auto-bump[/]"
    return (
        f"{docker_pill}  {compose_pill}\n"
        f"{comet_pill}  {lean_pill}\n"
        f"[#a2b1c8]Disk:[/] [#f0f4fe]{free_gb:.1f} GiB[/]  "
        f"[#a2b1c8]RPC:[/] {rpc_state}  [#a2b1c8]UI:[/] {insp_state}"
    )


def _render_graph_preview(spec: ChainSetupSpec, intent: SeedIntent, plan: ResolvedSeedPlan) -> str:
    explicit_override = spec.seeding.intent is None and bool(spec.seeding.pack_ids)
    org = (
        escape(f"Explicit packs ({len(plan.pack_ids)})")
        if explicit_override
        else escape(taxonomy_label(intent.taxonomy))
    )
    stmts = "Explicit pack override" if explicit_override else _statement_summary(intent)
    size_mb = plan.estimated_bytes / (1024 * 1024)
    auto_note = (
        f"[#50d7b7]✓ Auto-linked[/] ({len(plan.auto_linked_map_ids)} mapping set"
        f"{'s' if len(plan.auto_linked_map_ids) != 1 else ''})"
        if plan.auto_linked_map_ids
        else "[#a2b1c8]none needed[/]"
    )
    lines = [
        f"[#a2b1c8]Organization:[/]  [bold #f0f4fe]{org}[/]",
        f"[#a2b1c8]Statements:[/]    [bold #f0f4fe]{escape(stmts)}[/]",
        f"[#a2b1c8]Area links:[/]    {auto_note}",
        "",
        f"[#a2b1c8]Areas:[/]             [bold #90b6ff]{plan.area_count:>6,}[/]",
        f"[#a2b1c8]Statements:[/]        [bold #50d7b7]{plan.statement_count:>6,}[/]",
        f"[#a2b1c8]Auto-linked edges:[/] [bold #6fd3e6]{plan.edge_count:>6,}[/]",
        f"[#a2b1c8]Est. size / txs:[/]   "
        f"[#f0f4fe]{size_mb:.2f} MiB · ~{plan.estimated_tx_count} txs[/]",
    ]
    for issue in plan.missing_or_broken:
        lines.append(f"\n[#ff90a2]▲ {escape(issue)}[/]")
    for warning in plan.warnings:
        lines.append(f"\n[#ffc16d]▲ {escape(warning)}[/]")
    return "\n".join(lines)


def _statement_summary(intent: SeedIntent) -> str:
    if not intent.include_formal_conjectures:
        return "None (empty statements)"
    extras = ["Formal Conjectures"]
    if intent.include_cc_by_sa:
        extras.append("Wikipedia / MathOverflow / OEIS")
    if intent.include_arxiv_statements:
        extras.append("arXiv statements")
    return " + ".join(extras)


def _render_license_pills(plan: ResolvedSeedPlan, *, confirmed: bool) -> str:
    badges = split_license_badges(plan.required_licenses)
    if not badges:
        return _pill("✓", "Empty graph — no third-party licenses", "#50d7b7")
    pills: list[str] = []
    for spdx in badges:
        info = LICENSE_INFO.get(spdx)
        color = info.color if info is not None else "#ffc16d"
        pills.append(_pill("◆", spdx, color))
    if not plan.has_non_cc0_licenses:
        status = "[bold #50d7b7]✓ Public domain — ready to launch[/]"
    elif confirmed:
        status = "[bold #50d7b7]✓ Confirmed — ready to launch[/]"
    else:
        status = "[bold #ffc16d]▲ Needs confirmation before launch[/]"
    return "  ".join(pills) + f"\n{status}"


def _render_technical_details(spec: ChainSetupSpec, plan: ResolvedSeedPlan) -> str:
    packs = ", ".join(plan.pack_ids) if plan.pack_ids else "(none)"
    maps = ", ".join(plan.auto_linked_map_ids) if plan.auto_linked_map_ids else "(none)"
    cfg_preview = dump_setup_spec(spec).strip()
    return (
        f"[#a2b1c8]Resolved packs:[/]\n  [#90b6ff]{escape(packs)}[/]\n"
        f"[#a2b1c8]Auto-linked maps:[/]\n  [#50d7b7]{escape(maps)}[/]\n\n"
        f"[#a2b1c8]chain-setup.json (accepted_licenses never stored):[/]\n"
        f"[#a2b1c8]{escape(cfg_preview)}[/]"
    )
