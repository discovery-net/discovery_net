"""Pure state and validation helpers for ``ChainSetupApp``."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from discovery_net.seeding import SeedCatalog, discover_seed_catalog
from discovery_net.setup.intent import (
    TAXONOMY_OPTIONS,
    ResolvedSeedPlan,
    SeedIntent,
    TaxonomyChoice,
    resolve_explicit_packs,
    resolve_seed_intent,
)
from discovery_net.setup.preflight import EnvironmentReport, find_available_port
from discovery_net.setup.seeding_targets import load_ed25519_private_key
from discovery_net.setup.spec import (
    ChainSetupSpec,
    DockerLocalnetBackend,
    InspectorSpec,
    KeyPolicy,
    SeedingSpec,
    validate_chain_id_text,
    validate_moniker_text,
)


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
    intent: SeedIntent
    plan: ResolvedSeedPlan
    custom_mode: bool
    reuse_existing: bool
    license_confirm: LicenseConfirmState
    active_step: str
    compose_file: Path | None


@dataclass(frozen=True, slots=True, kw_only=True)
class RuntimeFormValues:
    """Snapshot of the Step 4 Runtime input fields."""

    chain_id: str
    moniker: str
    raw_dir: str
    rpc_text: str
    insp_text: str
    insp_enabled: bool
    key_policy: KeyPolicy
    raw_key: str


def build_initial_state(
    env: EnvironmentReport,
    *,
    catalog: SeedCatalog | None,
    cwd: Path | None,
    initial_spec: ChainSetupSpec | None,
    compose_file: Path | None,
) -> TuiState:
    """Initialize ``TuiState`` from environment probe and optional seed/config overrides."""
    base_cwd = (cwd or Path.cwd()).resolve()
    resolved_catalog = catalog if catalog is not None else _load_catalog(env)
    spec = initial_spec if initial_spec is not None else _default_spec(env, base_cwd)
    if spec.seeding.intent is None and spec.seeding.pack_ids:
        intent = SeedIntent()
        plan = resolve_explicit_packs(spec.seeding.pack_ids, resolved_catalog)
        preserved_packs = plan.pack_ids or spec.seeding.pack_ids
        seeding_update: dict[str, object] = {
            "packs_dir": resolved_catalog.packs_root if preserved_packs else env.packs_dir,
            "intent": None,
            "pack_ids": preserved_packs,
        }
    else:
        intent = spec.seeding.intent if spec.seeding.intent is not None else SeedIntent()
        plan = resolve_seed_intent(intent, resolved_catalog)
        seeding_update = {
            "packs_dir": resolved_catalog.packs_root if plan.pack_ids else env.packs_dir,
            "intent": intent,
            "pack_ids": plan.pack_ids,
        }
    resolved_spec = spec.model_copy(
        update={"seeding": spec.seeding.model_copy(update=seeding_update)}
    )
    return TuiState(
        env=env,
        catalog=resolved_catalog,
        cwd=base_cwd,
        spec=resolved_spec,
        intent=intent,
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
    """Update ``state.intent``, recompute ``state.plan``, and return if license checkbox reset."""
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
    state.intent, state.plan = new_intent, new_plan
    new_packs = frozenset(p.pack_id for p in new_plan.non_cc0_packs)
    still_confirmed = frozenset(new_plan.non_cc0_licenses).issubset(
        state.license_confirm.licenses
    ) and new_packs.issubset(state.license_confirm.non_cc0_packs)
    reset_confirm = not still_confirmed
    if reset_confirm:
        state.license_confirm.confirmed = False
    packs_dir = state.catalog.packs_root if new_plan.pack_ids else state.env.packs_dir
    seeding = state.spec.seeding.model_copy(
        update={"packs_dir": packs_dir, "intent": new_intent, "pack_ids": new_plan.pack_ids}
    )
    state.spec = state.spec.model_copy(update={"seeding": seeding})
    return reset_confirm


def apply_runtime_form(state: TuiState, form: RuntimeFormValues) -> str | None:
    """Validate and apply Step 4 Runtime fields, returning an error string if invalid."""
    error = validate_runtime_form(form)
    if error is not None:
        return error
    key_path = (
        Path(form.raw_key).expanduser().resolve() if form.key_policy is KeyPolicy.EXISTING else None
    )
    state.spec = ChainSetupSpec(
        chain_id=form.chain_id,
        moniker=form.moniker,
        data_dir=Path(form.raw_dir).expanduser().resolve(),
        backend=DockerLocalnetBackend(
            image=state.spec.backend.image,
            p2p_network=state.spec.backend.p2p_network,
            rpc_port=int(form.rpc_text),
            egress=state.spec.backend.egress,
        ),
        seeding=SeedingSpec(
            packs_dir=state.spec.seeding.packs_dir,
            intent=state.spec.seeding.intent,
            pack_ids=state.spec.seeding.pack_ids,
            key_policy=form.key_policy,
            private_key_path=key_path,
        ),
        inspector=InspectorSpec(
            enabled=form.insp_enabled,
            listen_host=state.spec.inspector.listen_host,
            listen_port=int(form.insp_text),
        ),
    )
    return None


def validate_runtime_form(form: RuntimeFormValues) -> str | None:
    """Validate chain ID, moniker, data dir, ports, and upfront EXISTING PEM key hygiene."""
    for err in (validate_chain_id_text(form.chain_id), validate_moniker_text(form.moniker)):
        if err is not None:
            return err
    if not form.raw_dir or "\x00" in form.raw_dir:
        return "Data directory must be non-blank."
    if not form.rpc_text.isdigit() or not (1 <= int(form.rpc_text) <= 65535):
        return "RPC port must be an integer between 1 and 65535."
    if not form.insp_text.isdigit() or not (1 <= int(form.insp_text) <= 65535):
        return "Inspector port must be an integer between 1 and 65535."
    if form.key_policy is KeyPolicy.EXISTING:
        return _validate_existing_pem(form.raw_key)
    return None


def is_docker_ready(env: EnvironmentReport, compose_file: Path | None) -> bool:
    """Return ``True`` when Docker daemon, Compose v2, and ``compose.yaml`` are ready."""
    return env.docker.available and env.docker_compose.available and compose_file is not None


def dir_is_non_empty(path: Path) -> bool:
    """Return ``True`` when ``path`` exists on disk and contains at least one entry."""
    if not path.exists():
        return False
    if not path.is_dir():
        return True
    try:
        return next(path.iterdir(), None) is not None
    except OSError:
        return True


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


def _load_catalog(env: EnvironmentReport) -> SeedCatalog:
    if env.packs_dir is None:
        return SeedCatalog(packs_root=Path("seed/packs"), packs=())
    return discover_seed_catalog(env.packs_dir)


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
