"""Pure state and validation helpers for ``ChainSetupApp``."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Final

from pydantic import ValidationError

from discovery_net.seeding import SeedCatalog, discover_seed_catalog
from discovery_net.setup.intent import (
    TAXONOMY_OPTIONS,
    ResolvedSeedPlan,
    SeedIntent,
    TaxonomyChoice,
    resolve_seed_intent,
)
from discovery_net.setup.preflight import (
    EnvironmentReport,
    docker_unavailability_reasons,
    find_available_port,
)
from discovery_net.setup.runner import dir_is_non_empty
from discovery_net.setup.spec import (
    ChainSetupSpec,
    DockerLocalnetBackend,
    InspectorSpec,
    KeyPolicy,
    SeedingSpec,
)
from discovery_net.wire.keys import load_ed25519_private_key

KEY_POLICIES: Final[tuple[KeyPolicy, ...]] = (KeyPolicy.EPHEMERAL, KeyPolicy.EXISTING)


@dataclass(slots=True)
class LicenseConfirmState:
    """In-session license confirmation tracking (never persisted to ``chain-setup.json``)."""

    confirmed: bool = False
    licenses: frozenset[str] = frozenset()
    non_cc0_packs: frozenset[str] = frozenset()


@dataclass(slots=True)
class TuiState:
    """Mutable session state tracked across split-pane wizard steps."""

    env: EnvironmentReport
    catalog: SeedCatalog
    cwd: Path
    spec: ChainSetupSpec
    plan: ResolvedSeedPlan
    custom_mode: bool
    reuse_existing: bool
    license_confirm: LicenseConfirmState
    active_step: str
    compose_file: Path | None
    recheck_error: str | None = None

    @property
    def intent(self) -> SeedIntent:
        """Return the single source-of-truth seeding intent from ``spec.seeding``."""
        return self.spec.seeding.intent


@dataclass(frozen=True, slots=True, kw_only=True)
class RuntimeFormValues:
    """Snapshot of the Step 4 Runtime input fields."""

    chain_id: str
    moniker: str
    raw_dir: str
    rpc_text: str
    insp_text: str
    key_policy: KeyPolicy
    raw_key: str


def build_initial_state(
    env: EnvironmentReport,
    *,
    cwd: Path | None,
    initial_spec: ChainSetupSpec | None,
    compose_file: Path | None,
) -> TuiState:
    """Initialize ``TuiState`` from environment probe and optional config overrides."""
    base_cwd = (cwd or Path.cwd()).resolve()
    packs_dir = (
        initial_spec.seeding.packs_dir
        if initial_spec is not None and initial_spec.seeding.packs_dir is not None
        else env.packs_dir
    )
    resolved_catalog = _load_catalog(packs_dir)
    spec = initial_spec if initial_spec is not None else _default_spec(env, base_cwd)
    intent = spec.seeding.intent
    plan = resolve_seed_intent(intent, resolved_catalog)
    resolved_packs_dir = resolved_catalog.packs_root if plan.pack_ids else packs_dir
    resolved_spec = spec.model_copy(
        update={
            "seeding": spec.seeding.model_copy(
                update={"packs_dir": resolved_packs_dir, "intent": intent}
            )
        }
    )
    return TuiState(
        env=env,
        catalog=resolved_catalog,
        cwd=base_cwd,
        spec=resolved_spec,
        plan=plan,
        custom_mode=False,
        reuse_existing=False,
        license_confirm=LicenseConfirmState(),
        active_step="mode",
        compose_file=compose_file or env.compose_file,
    )


def apply_intent_change(
    state: TuiState,
    *,
    taxonomy: TaxonomyChoice | None = None,
    include_formal_conjectures: bool | None = None,
    include_cc_by_sa: bool | None = None,
    include_arxiv_statements: bool | None = None,
) -> bool:
    """Update ``state.spec.seeding.intent``, recompute ``state.plan``, and return if reset."""
    cur = state.intent
    new_intent = SeedIntent(
        taxonomy=cur.taxonomy if taxonomy is None else taxonomy,
        include_formal_conjectures=(
            cur.include_formal_conjectures
            if include_formal_conjectures is None
            else include_formal_conjectures
        ),
        include_cc_by_sa=cur.include_cc_by_sa if include_cc_by_sa is None else include_cc_by_sa,
        include_arxiv_statements=(
            cur.include_arxiv_statements
            if include_arxiv_statements is None
            else include_arxiv_statements
        ),
    )
    new_plan = resolve_seed_intent(new_intent, state.catalog)
    state.plan = new_plan
    new_packs = frozenset(p.pack_id for p in new_plan.non_cc0_packs)
    still_confirmed = frozenset(new_plan.non_cc0_licenses).issubset(
        state.license_confirm.licenses
    ) and new_packs.issubset(state.license_confirm.non_cc0_packs)
    reset_confirm = not still_confirmed
    if reset_confirm:
        state.license_confirm.confirmed = False
    packs_dir = state.catalog.packs_root if new_plan.pack_ids else state.env.packs_dir
    seeding = state.spec.seeding.model_copy(update={"packs_dir": packs_dir, "intent": new_intent})
    state.spec = state.spec.model_copy(update={"seeding": seeding})
    return reset_confirm


def apply_runtime_form(state: TuiState, form: RuntimeFormValues) -> str | None:
    """Validate and apply Step 4 Runtime fields, returning an error string if invalid."""
    if not form.raw_dir or "\x00" in form.raw_dir:
        return "Data directory must be non-blank."
    if not _is_valid_port(form.rpc_text):
        return "RPC port must be an integer between 1 and 65535."
    if not _is_valid_port(form.insp_text):
        return "Inspector port must be an integer between 1 and 65535."
    key_path: Path | None = None
    if form.key_policy is KeyPolicy.EXISTING:
        pem_err = _validate_existing_pem(form.raw_key)
        if pem_err is not None:
            return pem_err
        key_path = Path(form.raw_key).expanduser().resolve()
    try:
        state.spec = ChainSetupSpec(
            chain_id=form.chain_id,
            moniker=form.moniker,
            data_dir=Path(form.raw_dir).expanduser().resolve(),
            backend=DockerLocalnetBackend(rpc_port=int(form.rpc_text)),
            seeding=SeedingSpec(
                packs_dir=state.spec.seeding.packs_dir,
                intent=state.intent,
                key_policy=form.key_policy,
                private_key_path=key_path,
            ),
            inspector=InspectorSpec(
                listen_host=state.spec.inspector.listen_host,
                listen_port=int(form.insp_text),
            ),
        )
    except ValidationError as error:
        first = error.errors()[0]
        return str(first.get("msg", error)).removeprefix("Value error, ")
    return None


def is_docker_ready(env: EnvironmentReport, compose_file: Path | None) -> bool:
    """Return ``True`` when Docker daemon, Compose v2, and ``compose.yaml`` are ready."""
    return not docker_unavailability_reasons(env, compose_file=compose_file)


def can_save_dry_run(state: TuiState) -> bool:
    """Return ``True`` when saving ``chain-setup.json`` will not clobber an existing chain dir."""
    if state.plan.missing_or_broken:
        return False
    return not (dir_is_non_empty(state.spec.data_dir) and not state.reuse_existing)


def can_launch(state: TuiState) -> bool:
    """Return ``True`` only when Docker is ready, packs valid, licenses confirmed & no-clobber."""
    if not is_docker_ready(state.env, state.compose_file):
        return False
    if state.plan.missing_or_broken:
        return False
    if state.plan.has_non_cc0_licenses and not state.license_confirm.confirmed:
        return False
    return not (dir_is_non_empty(state.spec.data_dir) and not state.reuse_existing)


def step_sequence(state: TuiState) -> tuple[str, ...]:
    """Compute the active step ordering for QuickStart vs Custom and CC0 vs non-CC0."""
    steps = ["mode", "taxonomy", "statements"]
    if state.custom_mode:
        steps.append("runtime")
    if state.plan.has_non_cc0_licenses:
        steps.append("licenses")
    steps.append("review")
    return tuple(steps)


def next_step(state: TuiState) -> str | None:
    """Return the step following ``state.active_step``, or ``None`` at the end."""
    seq = step_sequence(state)
    if state.active_step not in seq:
        return "review"
    idx = seq.index(state.active_step)
    return seq[idx + 1] if idx + 1 < len(seq) else None


def previous_step(state: TuiState) -> str | None:
    """Return the step preceding ``state.active_step``, or ``None`` on Step 1."""
    seq = step_sequence(state)
    if state.active_step not in seq:
        return seq[0]
    idx = seq.index(state.active_step)
    return seq[idx - 1] if idx > 0 else None


def taxonomy_description(choice: TaxonomyChoice) -> str:
    """Return the short helper caption for ``choice``."""
    return next(opt.description for opt in TAXONOMY_OPTIONS if opt.choice == choice)


def _is_valid_port(raw: str) -> bool:
    return raw.isdigit() and 1 <= int(raw) <= 65535


def _load_catalog(packs_dir: Path | None) -> SeedCatalog:
    if packs_dir is None:
        return SeedCatalog(packs_root=Path("seed/packs"), packs=())
    return discover_seed_catalog(packs_dir)


def _default_spec(env: EnvironmentReport, cwd: Path) -> ChainSetupSpec:
    chain_id = "discovery-local-1"
    rpc_port = 26657 if env.rpc_port_available else find_available_port(26657)
    insp_port = 8765 if env.inspector_port_available else find_available_port(8765)
    return ChainSetupSpec(
        chain_id=chain_id,
        moniker="node-a",
        data_dir=(cwd / "run" / chain_id).resolve(),
        backend=DockerLocalnetBackend(rpc_port=rpc_port),
        seeding=SeedingSpec(packs_dir=env.packs_dir, intent=SeedIntent()),
        inspector=InspectorSpec(listen_port=insp_port),
    )


def _validate_existing_pem(raw_key: str) -> str | None:
    if not raw_key:
        return "Existing Ed25519 PEM private key path is required."
    try:
        load_ed25519_private_key(Path(raw_key).expanduser())
    except (OSError, ValueError) as error:
        return str(error)
    return None
