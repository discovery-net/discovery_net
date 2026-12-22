"""Minimal plain-stdin wizard state machine for ``discovery-net init --plain``.

Contains zero UI library imports and delegates all math-content resolution to
``discovery_net.setup.intent.resolve_seed_intent`` so end users never see raw
seed pack IDs in plain prompts either.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

from discovery_net.seeding import SeedCatalog, discover_seed_catalog
from discovery_net.setup._wizard_steps import (
    WIZARD_STEPS,
    WizardState,
    WizardStep,
    ensure_data_dir_safe,
    run_seed_intent_step,
)
from discovery_net.setup.interfaces import Choice, Prompter, WizardBack, WizardCancelled
from discovery_net.setup.preflight import (
    EnvironmentReport,
    docker_unavailability_reasons,
    find_available_port,
)
from discovery_net.setup.spec import (
    ChainSetupSpec,
    DockerLocalnetBackend,
    InspectorSpec,
    SeedingSpec,
    format_replay_command,
)

__all__ = [
    "WIZARD_STEPS",
    "WizardAction",
    "WizardResult",
    "WizardStep",
    "run_wizard",
]


class WizardAction(StrEnum):
    """Terminal action selected by the user at the end of the wizard."""

    LAUNCH = "launch"
    DRY_RUN = "dry_run"
    DEMO_INSPECTOR = "demo_inspector"


@dataclass(frozen=True, slots=True, kw_only=True)
class WizardResult:
    """Validated result emitted by ``run_wizard`` or the Textual TUI."""

    action: WizardAction
    spec: ChainSetupSpec | None
    accepted_licenses: frozenset[str] = frozenset()
    reuse_existing: bool = False
    write_config: bool = False


def run_wizard(
    prompter: Prompter,
    env: EnvironmentReport,
    *,
    catalog: SeedCatalog | None = None,
    cwd: Path | None = None,
    initial_spec: ChainSetupSpec | None = None,
) -> WizardResult:
    """Run the plain interactive chain-setup wizard and return the chosen action and spec."""
    base_dir = (cwd or Path.cwd()).resolve()
    resolved_catalog = catalog if catalog is not None else _load_catalog(env)
    state = _initial_state(env, resolved_catalog, base_dir, initial_spec)
    prompter.banner(
        "Discovery Net — Chain Setup",
        "Bootstrap a local single-validator Discovery Net chain",
    )
    prompter.note("Environment preflight", _format_preflight(env, resolved_catalog))
    if not (env.docker.available and env.docker_compose.available and env.compose_file is not None):
        if _prompt_missing_runtime(prompter, env) == "demo":
            return WizardResult(action=WizardAction.DEMO_INSPECTOR, spec=None)
        state.dry_run_only = True
    return _run_mode_loop(prompter, state)


def _load_catalog(env: EnvironmentReport) -> SeedCatalog:
    if env.packs_dir is None:
        return SeedCatalog(packs_root=Path("seed/packs"), packs=())
    return discover_seed_catalog(env.packs_dir)


def _initial_state(
    env: EnvironmentReport,
    catalog: SeedCatalog,
    cwd: Path,
    initial: ChainSetupSpec | None,
) -> WizardState:
    if initial is not None:
        return WizardState(
            chain_id=initial.chain_id,
            moniker=initial.moniker,
            data_dir=initial.data_dir.resolve(),
            backend=initial.backend,
            seeding=initial.seeding,
            inspector=initial.inspector,
            accepted_licenses=frozenset(),
            reuse_existing=False,
            dry_run_only=False,
            cwd=cwd,
            env=env,
            catalog=catalog,
        )
    rpc_port = 26657 if env.rpc_port_available else find_available_port(26657)
    insp_port = 8765 if env.inspector_port_available else find_available_port(8765)
    chain_id = "discovery-local-1"
    return WizardState(
        chain_id=chain_id,
        moniker="node-a",
        data_dir=(cwd / "run" / chain_id).resolve(),
        backend=DockerLocalnetBackend(rpc_port=rpc_port),
        seeding=SeedingSpec(packs_dir=env.packs_dir),
        inspector=InspectorSpec(listen_port=insp_port),
        accepted_licenses=frozenset(),
        reuse_existing=False,
        dry_run_only=False,
        cwd=cwd,
        env=env,
        catalog=catalog,
    )


def _format_preflight(env: EnvironmentReport, catalog: SeedCatalog) -> str:
    free_gb = env.free_disk_bytes / (1024**3)
    docker_state = "ready" if env.docker.available else "unavailable"
    compose_state = "ready" if env.docker_compose.available else "unavailable"
    lean_state = "ready" if env.lean.available else "not found"
    packs_line = (
        f"{len(catalog.packs)} pack(s) available"
        if env.packs_dir is not None
        else "not found (pass --packs-dir to seed)"
    )
    return "\n".join(
        (
            f"Docker daemon:  {docker_state} ({env.docker.detail})",
            f"Docker Compose: {compose_state} ({env.docker_compose.detail})",
            f"Host CometBFT:  {env.cometbft.detail}",
            f"Offline Lean:   {lean_state} ({env.lean.detail})",
            f"Free disk:      {free_gb:.1f} GiB",
            f"Seed catalog:   {packs_line}",
        )
    )


def _prompt_missing_runtime(prompter: Prompter, env: EnvironmentReport) -> str:
    reasons = docker_unavailability_reasons(env, env.compose_file, include_recheck_hint=False)
    lines = [*(f"- {reason}" for reason in reasons)]
    lines.append(
        "You can still choose Save Config to write chain-setup.json and launch later, "
        "or explore the demo Inspector."
    )
    prompter.note("Docker runtime not ready", "\n".join(lines))
    choice = prompter.select(
        "How would you like to proceed?",
        (
            Choice("dry_run", "Save Config (chain-setup.json)"),
            Choice("demo", "Try discovery-inspector --demo", hint="no Docker required"),
            Choice("cancel", "Cancel"),
        ),
        default="dry_run",
    )
    if choice == "cancel":
        raise WizardCancelled
    return choice


def _run_mode_loop(prompter: Prompter, state: WizardState) -> WizardResult:
    while True:
        mode = prompter.select(
            "Choose setup mode",
            (
                Choice("quickstart", "QuickStart (recommended)", hint="safe localnet defaults"),
                Choice("custom", "Custom setup", hint="configure identity, ports, seeds, keys"),
                Choice("cancel", "Cancel"),
            ),
            default="quickstart",
        )
        if mode == "cancel":
            raise WizardCancelled
        result = _execute_mode(prompter, state, mode)
        if result is not None:
            return result


def _execute_mode(prompter: Prompter, state: WizardState, mode: str) -> WizardResult | None:
    try:
        if mode == "quickstart":
            ensure_data_dir_safe(prompter, state)
            run_seed_intent_step(prompter, state)
        else:
            _run_custom_steps(prompter, state)
        return _run_review_loop(prompter, state)
    except WizardBack:
        return None


def _try_step(
    prompter: Prompter,
    state: WizardState,
    runner: Callable[[Prompter, WizardState], None],
) -> bool:
    try:
        runner(prompter, state)
    except WizardBack:
        return False
    return True


def _run_custom_steps(prompter: Prompter, state: WizardState) -> None:
    index = 0
    while index < len(WIZARD_STEPS):
        step = WIZARD_STEPS[index]
        if not step.visible_when(state):
            index += 1
            continue
        if _try_step(prompter, state, step.run):
            index += 1
            continue
        prev = _previous_visible_step(index, state)
        if prev is None:
            raise WizardBack
        index = prev


def _previous_visible_step(current_index: int, state: WizardState) -> int | None:
    for idx in range(current_index - 1, -1, -1):
        if WIZARD_STEPS[idx].visible_when(state):
            return idx
    return None


def _run_review_loop(prompter: Prompter, state: WizardState) -> WizardResult:
    while True:
        spec = state.to_spec()
        prompter.note("Review chain setup", _format_review_body(state, spec))
        reasons = (
            docker_unavailability_reasons(
                state.env, state.env.compose_file, include_recheck_hint=False
            )
            if state.dry_run_only
            else ()
        )
        launch_disabled = f"{reasons[0]} (use Save Config instead)" if reasons else None
        action = prompter.select(
            "Ready to proceed?",
            (
                Choice("launch", "Launch now", disabled=launch_disabled),
                Choice("dry_run", "Save Config", hint="writes chain-setup.json without launching"),
                Choice("edit", "Edit a section →"),
                Choice("cancel", "Cancel", hint="exits without writing any files"),
            ),
            default="dry_run" if state.dry_run_only else "launch",
        )
        if action == "cancel":
            raise WizardCancelled
        if action in {"launch", "dry_run"}:
            return WizardResult(
                action=WizardAction.LAUNCH if action == "launch" else WizardAction.DRY_RUN,
                spec=spec,
                accepted_licenses=state.accepted_licenses,
                reuse_existing=state.reuse_existing,
                write_config=True,
            )
        _edit_section(prompter, state)


def _edit_section(prompter: Prompter, state: WizardState) -> None:
    visible = [step for step in WIZARD_STEPS if step.visible_when(state)]
    choices: list[Choice[str]] = [Choice(step.step_id, step.title) for step in visible]
    choices.append(Choice("back", "← Back to review"))
    target_id = prompter.select("Edit which section?", choices)
    if target_id == "back":
        return
    target = next((step for step in visible if step.step_id == target_id), None)
    if target is not None:
        _try_step(prompter, state, target.run)


def _format_review_body(state: WizardState, spec: ChainSetupSpec) -> str:
    config_path = spec.data_dir.resolve() / "chain-setup.json"
    rows: list[tuple[str, str]] = []
    for step in WIZARD_STEPS:
        if step.visible_when(state):
            rows.extend(step.summary_rows(state))
    rows.append(("Config file", f"{config_path} (written on launch / save)"))
    plan = state.current_plan()
    replay = format_replay_command(
        spec,
        config_path=config_path,
        required_licenses=plan.non_cc0_licenses,
        reuse_existing=state.reuse_existing,
    )
    formatted = [f"{label + ':':16s} {value}" for label, value in rows]
    formatted.extend(("", "Replay command (non-clobbering):", f"  {replay}"))
    return "\n".join(formatted)
