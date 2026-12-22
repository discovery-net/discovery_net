"""View-synchronization helpers bridging ``TuiState`` and mounted Textual widgets."""

from __future__ import annotations

from textual.app import ComposeResult
from textual.containers import Vertical
from textual.dom import DOMNode
from textual.widgets import Button, Checkbox, ContentSwitcher, Input, RadioSet, Static, Switch

from discovery_net.setup.spec import KeyPolicy
from discovery_net.setup.tui._controller import (
    RuntimeFormValues,
    TuiState,
    apply_intent_change,
    apply_runtime_form,
    can_launch,
    can_save_dry_run,
    dir_is_non_empty,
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
    render_license_review_summary,
    render_review_summary,
    render_verbatim_notices,
)
from discovery_net.setup.tui.widgets import PreviewSidebar, PreviewSnapshot, TopHeaderBar


def compose_left_pane(state: TuiState, *, docker_ready: bool) -> ComposeResult:
    """Compose the 6 wizard step cards inside ``#left-pane``."""
    with Vertical(id="left-pane"), ContentSwitcher(initial="mode", id="step-switcher"):
        yield from compose_mode_step(docker_ready=docker_ready, custom_mode=state.custom_mode)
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
    policies = (KeyPolicy.EPHEMERAL, KeyPolicy.GENERATE, KeyPolicy.EXISTING)
    pressed = app.query_one("#key-policy-radio", RadioSet).pressed_index
    resolved_policy = (
        key_policy
        if key_policy is not None
        else (policies[pressed] if 0 <= pressed < len(policies) else state.spec.seeding.key_policy)
    )
    form = RuntimeFormValues(
        chain_id=app.query_one("#in-chain-id", Input).value.strip(),
        moniker=app.query_one("#in-moniker", Input).value.strip(),
        raw_dir=app.query_one("#in-data-dir", Input).value.strip(),
        rpc_text=app.query_one("#in-rpc-port", Input).value.strip(),
        insp_text=app.query_one("#in-inspector-port", Input).value.strip(),
        insp_enabled=app.query_one("#sw-inspector", Switch).value,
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
    app.query_one("#right-pane", PreviewSidebar).refresh_preview(
        PreviewSnapshot(
            env=state.env,
            spec=state.spec,
            intent=state.intent,
            plan=state.plan,
            custom_mode=state.custom_mode,
            licenses_confirmed=state.license_confirm.confirmed,
        )
    )
    _sync_step_cards(app, state)


def _sync_step_kickers(app: DOMNode, steps: tuple[str, ...]) -> None:
    titles = {
        "mode": "SETUP MODE",
        "taxonomy": "ORGANIZATION",
        "statements": "STATEMENTS",
        "runtime": "CHAIN & RUNTIME",
        "licenses": "LICENSE REVIEW",
        "review": "REVIEW & LAUNCH",
    }
    for idx, step_id in enumerate(steps, start=1):
        title = titles.get(step_id, step_id.upper())
        app.query_one(f"#kicker-{step_id}", Static).update(f"STEP {idx} · {title}")


def _sync_step_cards(app: DOMNode, state: TuiState) -> None:
    docker_callout = app.query_one("#docker-missing-callout", Static)
    step1_msg = render_docker_blocker_text(state.env, state.compose_file, step_one=True)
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
    app.query_one("#license-summary-box", Static).update(render_license_review_summary(state.plan))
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
    elif docker_msg:
        box.display, recheck_row.display = True, True
        callout.update(docker_msg)
    elif state.plan.has_non_cc0_licenses and not state.license_confirm.confirmed:
        box.display, recheck_row.display = True, False
        callout.update("▲ Confirm non-CC0 licenses before launching.")
    else:
        box.display, recheck_row.display = False, False
