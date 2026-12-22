"""Left-pane wizard step cards and markup builders for the Textual Chain Setup TUI."""

from __future__ import annotations

from pathlib import Path

from rich.markup import escape
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.widgets import Button, Checkbox, Input, RadioButton, RadioSet, Static, Switch

from discovery_net.seeding import SeedPackSummary
from discovery_net.setup.intent import (
    LICENSE_INFO,
    TAXONOMY_OPTIONS,
    ResolvedSeedPlan,
    SeedIntent,
    split_license_badges,
    taxonomy_label,
)
from discovery_net.setup.preflight import EnvironmentReport, docker_unavailability_reasons
from discovery_net.setup.spec import ChainSetupSpec, KeyPolicy, format_replay_command


def compose_mode_step(*, docker_ready: bool, custom_mode: bool = False) -> ComposeResult:
    """Build Step 1: Setup Mode card (QuickStart vs Custom)."""
    nav_buttons: list[Button | Static] = []
    if not docker_ready:
        nav_buttons.append(Button("Try Demo Inspector", id="btn-demo"))
    nav_buttons.extend(
        (
            Static("", classes="nav-spacer"),
            Button("Quit", id="btn-quit-mode"),
            Button("Next →", id="btn-next-mode", classes="primary-btn"),
        )
    )
    with Vertical(id="mode", classes="step-card"):
        yield from _compose_mode_scroll(docker_ready=docker_ready, custom_mode=custom_mode)
        with Horizontal(classes="nav-bar"):
            yield from nav_buttons


def _compose_mode_scroll(*, docker_ready: bool, custom_mode: bool) -> ComposeResult:
    del docker_ready
    with VerticalScroll(classes="step-scroll"):
        yield Static("STEP 1 · SETUP MODE", id="kicker-mode", classes="step-kicker")
        yield Static("Choose how you want to configure your chain", classes="step-title")
        yield Static(
            "QuickStart uses safe localnet defaults and auto-bumps busy ports. "
            "Custom lets you pick chain name, storage folder, ports, and key policy.",
            classes="step-subtitle",
        )
        yield Static("", classes="amber-callout", id="docker-missing-callout")
        with RadioSet(id="mode-radio"):
            yield RadioButton(
                "QuickStart  (recommended — safe defaults, fastest setup)",
                value=not custom_mode,
                id="rb-mode-quickstart",
            )
            yield RadioButton(
                "Custom setup  (chain name, folder, ports, key policy & inspector)",
                value=custom_mode,
                id="rb-mode-custom",
            )


def compose_taxonomy_step(initial: SeedIntent | None = None) -> ComposeResult:
    """Build Step 2: Mathematical Organization card (plain English, zero pack IDs)."""
    intent = initial if initial is not None else SeedIntent()
    with Vertical(id="taxonomy", classes="step-card"):
        yield from _compose_taxonomy_scroll(intent)
        with Horizontal(classes="nav-bar"):
            yield Button("← Back", id="btn-back-taxonomy")
            yield Static("", classes="nav-spacer")
            yield Button("Next →", id="btn-next-taxonomy", classes="primary-btn")


def _compose_taxonomy_scroll(intent: SeedIntent) -> ComposeResult:
    buttons = tuple(
        RadioButton(opt.label, value=(opt.choice == intent.taxonomy), id=f"rb-tax-{opt.choice}")
        for opt in TAXONOMY_OPTIONS
    )
    with VerticalScroll(classes="step-scroll"):
        yield Static("STEP 2 · ORGANIZATION", id="kicker-taxonomy", classes="step-kicker")
        yield Static("How should mathematics be organized?", classes="step-title")
        yield Static(
            "Pick a mathematical subject hierarchy to pre-populate your graph. "
            "Watch the live preview on the right update as you choose.",
            classes="step-subtitle",
        )
        with RadioSet(id="taxonomy-radio"):
            yield from buttons
        yield Static("", id="taxonomy-hint", classes="muted-text")


def compose_statements_step(initial: SeedIntent | None = None) -> ComposeResult:
    """Build Step 3: Formal Statements toggles with nested sub-toggles."""
    intent = initial if initial is not None else SeedIntent()
    with Vertical(id="statements", classes="step-card"):
        yield from _compose_statements_scroll(intent)
        with Horizontal(classes="nav-bar"):
            yield Button("← Back", id="btn-back-statements")
            yield Static("", classes="nav-spacer")
            yield Button("Next →", id="btn-next-statements", classes="primary-btn")


def _compose_statements_scroll(intent: SeedIntent) -> ComposeResult:
    fc_on = intent.include_formal_conjectures
    with VerticalScroll(classes="step-scroll"):
        yield Static("STEP 3 · STATEMENTS", id="kicker-statements", classes="step-kicker")
        yield Static("What statements should be seeded?", classes="step-title")
        yield Static(
            "Optionally seed verified Lean 4 mathematical conjectures. When combined with "
            "an MSC2020 hierarchy, subject links are attached automatically.",
            classes="step-subtitle",
        )
        with Horizontal(classes="switch-row"):
            yield Switch(value=fc_on, id="sw-fc")
            yield Static(
                "[bold]Open & solved math conjectures[/]\n"
                "[#a2b1c8]Formal Conjectures · Lean v4.36.0 (Apache-2.0 + CC-BY-4.0)[/]",
                classes="switch-label",
            )
        with Horizontal(classes="sub-switch-row", id="row-sw-sa"):
            yield Switch(value=intent.include_cc_by_sa, disabled=not fc_on, id="sw-sa")
            yield Static(
                "[bold]Also include Wikipedia, MathOverflow & OEIS statements[/]\n"
                "[#a2b1c8]Adds Collatz, OEIS, and community conjectures (CC-BY-SA-4.0)[/]",
                classes="switch-label",
            )
        with Horizontal(classes="sub-switch-row", id="row-sw-arxiv"):
            yield Switch(value=intent.include_arxiv_statements, disabled=not fc_on, id="sw-arxiv")
            yield Static(
                "[bold]Also include arXiv-derived statements[/]\n"
                "[#a2b1c8]Links directly to arXiv papers with per-paper URL licenses[/]",
                classes="switch-label",
            )
        yield Static("", id="autolink-callout", classes="mint-callout")


def compose_runtime_step(initial: ChainSetupSpec) -> ComposeResult:
    """Build Step 4: Chain & Runtime settings card (Custom mode)."""
    with Vertical(id="runtime", classes="step-card"):
        with VerticalScroll(classes="step-scroll"):
            yield Static("STEP 4 · CHAIN & RUNTIME", id="kicker-runtime", classes="step-kicker")
            yield Static(
                "Configure chain identity, storage, ports & signing key", classes="step-title"
            )
            yield from _compose_runtime_fields(initial)
            yield Static("", id="runtime-error", classes="error-banner")
        with Horizontal(classes="nav-bar"):
            yield Button("← Back", id="btn-back-runtime")
            yield Static("", classes="nav-spacer")
            yield Button("Next →", id="btn-next-runtime", classes="primary-btn")


def _compose_runtime_fields(initial: ChainSetupSpec) -> ComposeResult:
    with Horizontal(classes="two-col"):
        with Vertical(classes="half-col"):
            yield Static("Chain ID (<= 50 chars)", classes="field-label")
            yield Input(value=initial.chain_id, id="in-chain-id")
        with Vertical(classes="half-col"):
            yield Static("Validator moniker", classes="field-label")
            yield Input(value=initial.moniker, id="in-moniker")
    yield Static("Data directory", classes="field-label")
    yield Input(value=str(initial.data_dir), id="in-data-dir")
    yield Checkbox("Reuse existing data directory (preserve ledger & keys)", id="chk-reuse")
    with Horizontal(classes="two-col"):
        with Vertical(classes="half-col"):
            yield Static("CometBFT RPC port", classes="field-label")
            yield Input(value=str(initial.backend.rpc_port), id="in-rpc-port")
        with Vertical(classes="half-col"):
            yield Static("Web Inspector port", classes="field-label")
            yield Input(value=str(initial.inspector.listen_port), id="in-inspector-port")
    with Horizontal(classes="switch-row"):
        yield Switch(value=initial.inspector.enabled, id="sw-inspector")
        yield Static("[bold]Enable local Web Inspector[/]", classes="switch-label")
    yield Static("Seeding signing key policy", classes="field-label")
    with RadioSet(id="key-policy-radio"):
        yield RadioButton(
            "Ephemeral key (recommended — generated in memory, discarded)",
            value=(initial.seeding.key_policy is KeyPolicy.EPHEMERAL),
            id="rb-key-ephemeral",
        )
        yield RadioButton(
            "Generate & save key (<data_dir>/keys/seeder.pem, chmod 600)",
            value=(initial.seeding.key_policy is KeyPolicy.GENERATE),
            id="rb-key-generate",
        )
        yield RadioButton(
            "Existing Ed25519 PEM key file (validated upfront: O_NOFOLLOW, chmod 600)",
            value=(initial.seeding.key_policy is KeyPolicy.EXISTING),
            id="rb-key-existing",
        )
    yield Input(
        value=str(initial.seeding.private_key_path or ""),
        placeholder="/path/to/seeder.pem (only when Existing key selected)",
        id="in-key-path",
    )


def compose_licenses_step() -> ComposeResult:
    """Build Step 5: License Review card with scrollable verbatim NOTICEs and pinned confirm."""
    with Vertical(id="licenses", classes="step-card"):
        yield Static("STEP 5 · LICENSE REVIEW", id="kicker-licenses", classes="step-kicker")
        yield Static("Review & confirm third-party licenses", classes="step-title")
        yield Static(
            "Seed content is committed permanently to your ledger. "
            "Licenses are never persisted to chain-setup.json.",
            classes="step-subtitle",
        )
        yield Static("", id="license-summary-box")
        with VerticalScroll(id="notice-scroll"):
            yield Static("", id="notice-verbatim-body")
        yield Checkbox(
            "I accept these non-CC0 licenses (permanent ledger commit).",
            value=False,
            id="chk-accept-licenses",
        )
        with Horizontal(classes="nav-bar"):
            yield Button("← Back", id="btn-back-licenses")
            yield Static("", classes="nav-spacer")
            yield Button("Continue to Review →", id="btn-next-licenses", classes="primary-btn")


def compose_review_step() -> ComposeResult:
    """Build Step 6: Review & Launch card with pinned reuse/blocker bar and nav actions."""
    with Vertical(id="review", classes="step-card"):
        yield from _compose_review_scroll()
        yield Checkbox(
            "Reuse existing data directory (preserve ledger & keys)",
            value=False,
            id="chk-reuse-review",
        )
        yield from _compose_review_blocker_box()
        with Horizontal(classes="nav-bar"):
            yield Button("← Edit", id="btn-edit")
            yield Button("Cancel", id="btn-cancel", classes="danger-btn")
            yield Static("", classes="nav-spacer")
            yield Button("Save Config", id="btn-dry-run")
            yield Button("Launch Chain", id="btn-launch", classes="launch-btn")


def _compose_review_scroll() -> ComposeResult:
    with VerticalScroll(classes="step-scroll"):
        yield Static("STEP 6 · REVIEW & LAUNCH", id="kicker-review", classes="step-kicker")
        yield Static("Ready to launch your Discovery Net chain", classes="step-title")
        yield Static("", id="review-summary-body")


def _compose_review_blocker_box() -> ComposeResult:
    with Vertical(id="review-blocker-box", classes="amber-callout"):
        yield Static("", id="review-blocker-callout")
        with Horizontal(id="recheck-row"):
            yield Button("↻ Re-check (r)", id="btn-recheck")


def render_docker_blocker_text(
    env: EnvironmentReport,
    compose_file: Path | None,
    *,
    step_one: bool = False,
) -> str:
    """Format actionable Docker/Compose/compose.yaml diagnostics for Step 1 or Review."""
    reasons = docker_unavailability_reasons(env, compose_file)
    if not reasons:
        return ""
    lines = [*(f"▲ {escape(reason)}" for reason in reasons)]
    hint = (
        "You can still click Save Config at the end to save chain-setup.json, "
        "or try the demo Inspector."
        if step_one
        else "You can also click Save Config to save chain-setup.json and launch later."
    )
    lines.append(f"[#a2b1c8]{hint}[/]")
    return "\n".join(lines)


def render_license_review_summary(plan: ResolvedSeedPlan) -> str:
    """Render plain-English bullet summaries for every non-CC0 SPDX license in ``plan``."""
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


def render_verbatim_notices(plan: ResolvedSeedPlan) -> str:
    """Render verbatim ``NOTICE`` text and ``LICENSE`` paths for every non-CC0 pack."""
    if not plan.non_cc0_packs:
        return "[#a2b1c8]No third-party NOTICE files required.[/]"
    blocks: list[str] = []
    for pack in plan.non_cc0_packs:
        license_loc = _short_license_path(pack)
        notice = pack.read_notice() or "(no NOTICE file present)"
        blocks.append(
            f"[bold #90b6ff]■ {escape(pack.license)}[/]  [#a2b1c8]({escape(license_loc)})[/]\n"
            f"[#f0f4fe]{escape(notice)}[/]"
        )
    divider = f"\n\n[#26354a]{'─' * 48}[/]\n\n"
    return divider.join(blocks)


def _short_license_path(pack: SeedPackSummary) -> str:
    path = pack.license_path
    if path is None:
        return "n/a"
    parts = path.parts
    if "seed" in parts:
        return "/".join(parts[parts.index("seed") :])
    return str(path)


def render_review_summary(
    spec: ChainSetupSpec,
    intent: SeedIntent,
    plan: ResolvedSeedPlan,
    *,
    reuse_existing: bool,
) -> str:
    """Render the final Review & Launch summary card with non-clobbering replay command."""
    cfg_path = spec.data_dir.resolve() / "chain-setup.json"
    replay = format_replay_command(
        spec,
        config_path=cfg_path,
        required_licenses=plan.non_cc0_licenses,
        reuse_existing=reuse_existing,
    )
    insp_text = (
        f"http://{spec.inspector.listen_host}:{spec.inspector.listen_port}"
        if spec.inspector.enabled
        else "disabled"
    )
    reuse_tag = "  [#ffc16d](reuse existing)[/]" if reuse_existing else ""
    key_text = (
        f"existing ({spec.seeding.private_key_path})"
        if spec.seeding.key_policy is KeyPolicy.EXISTING
        else spec.seeding.key_policy.value
    )
    org_text = (
        taxonomy_label(intent.taxonomy)
        if spec.seeding.intent is not None
        else f"Explicit packs ({len(plan.pack_ids)})"
    )
    data_dir_str = escape(str(spec.data_dir.resolve()))
    cfg_str = escape(str(cfg_path))
    return "\n".join(
        (
            f"[#a2b1c8]Chain ID:[/]      [bold #f0f4fe]{escape(spec.chain_id)}[/]  "
            f"[#a2b1c8]Moniker:[/] [#f0f4fe]{escape(spec.moniker)}[/]",
            f"[#a2b1c8]Data folder:[/]   [#f0f4fe]{data_dir_str}[/]{reuse_tag}",
            f"[#a2b1c8]CometBFT RPC:[/]  [#90b6ff]http://127.0.0.1:{spec.backend.rpc_port}[/]   "
            f"[#a2b1c8]Inspector:[/] [#50d7b7]{escape(insp_text)}[/]",
            f"[#a2b1c8]Organization:[/]  [#f0f4fe]{escape(org_text)}[/]",
            f"[#a2b1c8]Graph totals:[/]  [#90b6ff]{plan.area_count:,} areas[/] · "
            f"[#50d7b7]{plan.statement_count:,} statements[/] · "
            f"[#6fd3e6]{plan.edge_count:,} edges[/]",
            f"[#a2b1c8]Signing key:[/]   [#f0f4fe]{escape(key_text)}[/]",
            f"[#a2b1c8]Config output:[/] [#f0f4fe]{cfg_str}[/] "
            "[#a2b1c8](written on launch/save)[/]",
            "",
            "[#a2b1c8]Non-clobbering replay command:[/]",
            f"  [#90b6ff]{escape(replay)}[/]",
        )
    )
