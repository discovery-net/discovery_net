"""Header bar, live right-pane preview, license styling, and view-sync helpers."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final

from rich.markup import escape
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.dom import DOMNode
from textual.widgets import (
    Button,
    Checkbox,
    Collapsible,
    ContentSwitcher,
    Input,
    RadioSet,
    Static,
    Switch,
)

from discovery_net.setup.intent import (
    ResolvedSeedPlan,
    SeedIntent,
    split_license_badges,
    taxonomy_label,
)
from discovery_net.setup.preflight import EnvironmentReport
from discovery_net.setup.runner import dir_is_non_empty
from discovery_net.setup.spec import ChainSetupSpec, KeyPolicy, dump_setup_spec
from discovery_net.setup.tui._controller import (
    KEY_POLICIES,
    RuntimeFormValues,
    TuiState,
    apply_intent_change,
    apply_runtime_form,
    can_launch,
    can_save_dry_run,
    step_sequence,
    taxonomy_description,
)
from discovery_net.setup.tui.steps import (
    compose_licenses_step,
    compose_mode_step,
    compose_review_step,
    compose_runtime_step,
    compose_statements_step,
    compose_taxonomy_step,
    render_docker_blocker_text,
    render_review_summary,
    render_verbatim_notices,
)


@dataclass(frozen=True, slots=True)
class LicenseInfo:
    """Plain-English summary and Inspector-palette accent color for one SPDX term."""

    color: str
    summary: str


LICENSE_INFO: Final[dict[str, LicenseInfo]] = {
    "CC0-1.0": LicenseInfo(
        color="#50d7b7",
        summary="Public domain dedication — no attribution or reuse restrictions.",
    ),
    "Apache-2.0": LicenseInfo(
        color="#90b6ff",
        summary="Permissive open-source software license for Lean 4 formalizations.",
    ),
    "CC-BY-4.0": LicenseInfo(
        color="#6fd3e6",
        summary="Attribution required for mathematical prose and docstrings.",
    ),
    "CC-BY-SA-4.0": LicenseInfo(
        color="#ffc16d",
        summary="Attribution + ShareAlike (Wikipedia, MathOverflow & OEIS statements).",
    ),
    "CC-BY-NC-SA-4.0": LicenseInfo(
        color="#f0b86e",
        summary="NonCommercial + ShareAlike (MSC2020 taxonomy and area mappings).",
    ),
}

_STEP_META: Final[dict[str, tuple[str, str]]] = {
    "mode": ("Mode", "SETUP MODE"),
    "taxonomy": ("Organization", "ORGANIZATION"),
    "statements": ("Statements", "STATEMENTS"),
    "runtime": ("Runtime", "CHAIN & RUNTIME"),
    "licenses": ("Licenses", "LICENSE REVIEW"),
    "review": ("Launch", "REVIEW & LAUNCH"),
}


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

    def refresh_preview(self, state: TuiState) -> None:
        """Re-render all four right-pane cards directly from ``state``."""
        self.query_one("#env-body", Static).update(_render_env_pills(state.env))
        self.query_one("#preview-body", Static).update(
            _render_graph_preview(state.intent, state.plan)
        )
        self.query_one("#license-body", Static).update(
            _render_license_pills(state.plan, confirmed=state.license_confirm.confirmed)
        )
        self.query_one("#tech-body", Static).update(
            _render_technical_details(state.spec, state.plan)
        )

    def toggle_technical_details(self) -> bool:
        """Flip the Technical details collapsible and return the new collapsed state."""
        collapsible = self.query_one("#tech-collapsible", Collapsible)
        collapsible.collapsed = not collapsible.collapsed
        return collapsible.collapsed


def compose_left_pane(state: TuiState) -> ComposeResult:
    """Compose the 6 wizard step cards inside ``#left-pane``."""
    with Vertical(id="left-pane"), ContentSwitcher(initial="mode", id="step-switcher"):
        yield from compose_mode_step(custom_mode=state.custom_mode)
        yield from compose_taxonomy_step(state.intent)
        yield from compose_statements_step(state.intent)
        yield from compose_runtime_step(state.spec)
        yield from compose_licenses_step()
        yield from compose_review_step()


def handle_fc_switch(app: DOMNode, state: TuiState, *, enabled: bool) -> None:
    """Toggle Formal Conjectures and synchronize nested sub-switch enablement."""
    sw_sa = app.query_one("#sw-sa", Switch)
    sw_arxiv = app.query_one("#sw-arxiv", Switch)
    sw_sa.disabled = not enabled
    sw_arxiv.disabled = not enabled
    if not enabled:
        sw_sa.value = False
        sw_arxiv.value = False
        reset = apply_intent_change(
            state,
            include_formal_conjectures=False,
            include_cc_by_sa=False,
            include_arxiv_statements=False,
        )
    else:
        reset = apply_intent_change(state, include_formal_conjectures=True)
    sync_after_intent(app, state, reset_confirm=reset)


def sync_after_intent(app: DOMNode, state: TuiState, *, reset_confirm: bool) -> None:
    """Reset the Step 5 checkbox when new non-CC0 packs/licenses appear, then refresh all views."""
    if reset_confirm:
        app.query_one("#chk-accept-licenses", Checkbox).value = False
    sync_all_views(app, state)


def sync_runtime_inputs(
    app: DOMNode, state: TuiState, *, key_policy: KeyPolicy | None = None
) -> str | None:
    """Validate and apply Step 4 Runtime fields, updating the inline error banner."""
    pressed = app.query_one("#key-policy-radio", RadioSet).pressed_index
    resolved_policy = (
        key_policy
        if key_policy is not None
        else (
            KEY_POLICIES[pressed]
            if 0 <= pressed < len(KEY_POLICIES)
            else state.spec.seeding.key_policy
        )
    )
    form = RuntimeFormValues(
        chain_id=app.query_one("#in-chain-id", Input).value.strip(),
        moniker=app.query_one("#in-moniker", Input).value.strip(),
        raw_dir=app.query_one("#in-data-dir", Input).value.strip(),
        rpc_text=app.query_one("#in-rpc-port", Input).value.strip(),
        insp_text=app.query_one("#in-inspector-port", Input).value.strip(),
        key_policy=resolved_policy,
        raw_key=app.query_one("#in-key-path", Input).value.strip(),
    )
    err = apply_runtime_form(state, form)
    banner = app.query_one("#runtime-error", Static)
    banner.display = err is not None
    if err is not None:
        banner.update(f"▲ {err}")
        return err
    sync_all_views(app, state)
    return None


def sync_all_views(app: DOMNode, state: TuiState) -> None:
    """Refresh header breadcrumbs, right sidebar preview, and all step callouts/buttons."""
    steps = step_sequence(state)
    app.query_one("#top-bar", TopHeaderBar).update_status(
        active_step=state.active_step,
        steps=steps,
        custom_mode=state.custom_mode,
    )
    _sync_step_kickers(app, steps)
    app.query_one("#right-pane", PreviewSidebar).refresh_preview(state)
    _sync_step_cards(app, state)


def _sync_step_kickers(app: DOMNode, steps: tuple[str, ...]) -> None:
    for idx, step_id in enumerate(steps, start=1):
        meta = _STEP_META.get(step_id)
        title = meta[1] if meta is not None else step_id.upper()
        app.query_one(f"#kicker-{step_id}", Static).update(f"STEP {idx} · {title}")


def _sync_step_cards(app: DOMNode, state: TuiState) -> None:
    docker_callout = app.query_one("#docker-missing-callout", Static)
    step1_msg = render_docker_blocker_text(state.env, state.compose_file, step_one=True)
    if state.recheck_error is not None:
        err_line = f"▲ Environment re-check failed: {escape(state.recheck_error)}"
        step1_msg = f"{err_line}\n{step1_msg}" if step1_msg else err_line
    docker_callout.display = bool(step1_msg)
    if step1_msg:
        docker_callout.update(step1_msg)
    app.query_one("#taxonomy-hint", Static).update(
        f"  {taxonomy_description(state.intent.taxonomy)}"
    )
    autolink = app.query_one("#autolink-callout", Static)
    autolink.display = bool(state.plan.auto_linked_map_ids)
    if state.plan.auto_linked_map_ids:
        autolink.update(
            f"✓ Auto-linking active: statements will be linked automatically to your "
            f"MSC2020 areas ({state.plan.edge_count:,} total edges)."
        )
    app.query_one("#license-summary-box", Static).update(_render_license_review_summary(state.plan))
    app.query_one("#notice-verbatim-body", Static).update(render_verbatim_notices(state.plan))
    app.query_one("#btn-next-licenses", Button).disabled = (
        state.plan.has_non_cc0_licenses and not state.license_confirm.confirmed
    )
    _sync_review_card(app, state)


def _sync_review_card(app: DOMNode, state: TuiState) -> None:
    app.query_one("#review-summary-body", Static).update(
        render_review_summary(
            state.spec, state.intent, state.plan, reuse_existing=state.reuse_existing
        )
    )
    dir_exists = dir_is_non_empty(state.spec.data_dir)
    reuse_chk = app.query_one("#chk-reuse-review", Checkbox)
    reuse_chk.display = dir_exists
    if reuse_chk.value != state.reuse_existing:
        reuse_chk.value = state.reuse_existing
    step4_reuse = app.query_one("#chk-reuse", Checkbox)
    if step4_reuse.value != state.reuse_existing:
        step4_reuse.value = state.reuse_existing
    app.query_one("#btn-dry-run", Button).disabled = not can_save_dry_run(state)
    app.query_one("#btn-launch", Button).disabled = not can_launch(state)
    _sync_review_blocker(app, state, dir_exists=dir_exists)


def _sync_review_blocker(app: DOMNode, state: TuiState, *, dir_exists: bool) -> None:
    box = app.query_one("#review-blocker-box")
    callout = app.query_one("#review-blocker-callout", Static)
    recheck_row = app.query_one("#recheck-row")
    docker_msg = render_docker_blocker_text(state.env, state.compose_file)
    if state.plan.missing_or_broken:
        box.display, recheck_row.display = True, False
        callout.update(
            "▲ Missing/unavailable seed pack(s): " + "; ".join(state.plan.missing_or_broken)
        )
    elif dir_exists and not state.reuse_existing:
        box.display, recheck_row.display = True, False
        callout.update(
            "▲ Data directory is non-empty — check Reuse existing or pick another folder."
        )
    elif state.recheck_error is not None:
        box.display, recheck_row.display = True, True
        err_line = f"▲ Environment re-check failed: {escape(state.recheck_error)}"
        callout.update(f"{err_line}\n{docker_msg}" if docker_msg else err_line)
    elif docker_msg:
        box.display, recheck_row.display = True, True
        callout.update(docker_msg)
    elif state.plan.has_non_cc0_licenses and not state.license_confirm.confirmed:
        box.display, recheck_row.display = True, False
        callout.update("▲ Confirm non-CC0 licenses before launching.")
    else:
        box.display, recheck_row.display = False, False


def _render_step_crumbs(active_step: str, steps: tuple[str, ...]) -> str:
    active_idx = steps.index(active_step) if active_step in steps else len(steps)
    parts: list[str] = []
    for idx, step_id in enumerate(steps):
        meta = _STEP_META.get(step_id)
        name = meta[0] if meta is not None else step_id.title()
        label = f"{idx + 1} {name}"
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
    free_gb = env.free_disk_bytes / (1024**3)
    rpc_state = "[#50d7b7]free[/]" if env.rpc_port_available else "[#ffc16d]auto-bump[/]"
    insp_state = "[#50d7b7]free[/]" if env.inspector_port_available else "[#ffc16d]auto-bump[/]"
    return (
        f"{docker_pill}  {compose_pill}\n"
        f"[#a2b1c8]Disk:[/] [#f0f4fe]{free_gb:.1f} GiB[/]  "
        f"[#a2b1c8]RPC:[/] {rpc_state}  [#a2b1c8]UI:[/] {insp_state}"
    )


def _render_graph_preview(intent: SeedIntent, plan: ResolvedSeedPlan) -> str:
    org = escape(taxonomy_label(intent.taxonomy))
    stmts = _statement_summary(intent)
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


def _render_license_review_summary(plan: ResolvedSeedPlan) -> str:
    if not plan.has_non_cc0_licenses:
        return "[#50d7b7]✓ No non-CC0 licenses are required for your current selection.[/]"
    lines: list[str] = []
    for spdx in split_license_badges(plan.non_cc0_licenses):
        info = LICENSE_INFO.get(spdx)
        if info is not None:
            lines.append(
                f"[bold {info.color}]◆ {escape(spdx)}[/]  [#f0f4fe]{escape(info.summary)}[/]"
            )
        else:
            lines.append(f"[bold #ffc16d]◆ {escape(spdx)}[/]")
    return "\n".join(lines)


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
