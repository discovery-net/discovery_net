"""End-to-end orchestrator for provisioning and seeding a Discovery Net chain.

Enforces no-clobber, license acceptance, and upfront ``EXISTING`` PEM key
validation before writing any files or invoking Docker. Uses ``ChainProvisioner``
so the full orchestration flow is unit-testable with fake provisioners.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, replace
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from discovery_net.seeding import (
    PUBLIC_DOMAIN_LICENSE,
    SeedPack,
    SeedTarget,
    apply_seed_packs,
    check_seed_licenses,
    discover_seed_catalog,
    load_seed_packs,
)
from discovery_net.setup.docker_localnet import DockerLocalnetProvisioner
from discovery_net.setup.intent import resolve_seed_intent
from discovery_net.setup.interfaces import (
    ChainProvisioner,
    PartialProvisionState,
    ProvisionedChain,
    ProvisionEvent,
    ProvisioningInterruptedError,
    ProvisionPhase,
    SetupError,
)
from discovery_net.setup.preflight import (
    EnvironmentReport,
    discover_packs_dir,
    probe_environment,
)
from discovery_net.setup.seeding_targets import (
    CometBFTSeedTarget,
    SeedDelta,
    SeedTargetOptions,
    count_seed_delta,
)
from discovery_net.setup.spec import ChainSetupSpec, KeyPolicy, write_setup_spec
from discovery_net.wire.keys import load_ed25519_private_key

type ChunkCallback = Callable[[int, int, str], None]
type SeedTargetFactory = Callable[
    [ProvisionedChain, Ed25519PrivateKey, ChunkCallback | None],
    SeedTarget,
]


@dataclass(frozen=True, slots=True, kw_only=True)
class ProvisionOptions:
    """Runtime execution flags kept separate from persisted ``ChainSetupSpec``."""

    accepted_licenses: frozenset[str] = frozenset()
    reuse_existing: bool = False
    dry_run: bool = False
    write_config: bool | None = None
    compose_file: Path | None = None
    on_event: Callable[[ProvisionEvent], None] | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class ProvisionOutcome:
    """Structured outcome returned by ``provision_chain`` for CLI cards or SDK callers."""

    spec: ChainSetupSpec
    config_path: Path | None
    dry_run: bool
    chain: ProvisionedChain | None
    seeded_packs: tuple[str, ...]
    seed_licenses: tuple[str, ...]
    nodes_to_submit: int
    edges_to_submit: int
    skipped_nodes: int
    skipped_edges: int
    transactions_committed: int
    has_lean_packs: bool


@dataclass(frozen=True, slots=True, kw_only=True)
class _SeedApplyRequest:
    spec: ChainSetupSpec
    chain: ProvisionedChain
    packs: tuple[SeedPack, ...]
    est_chunks: int
    existing_key: Ed25519PrivateKey | None
    config_path: Path | None
    opts: ProvisionOptions
    seed_target_factory: SeedTargetFactory | None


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


def provision_chain(
    spec: ChainSetupSpec,
    *,
    options: ProvisionOptions | None = None,
    provisioner: ChainProvisioner | None = None,
    env: EnvironmentReport | None = None,
    seed_target_factory: SeedTargetFactory | None = None,
) -> ProvisionOutcome:
    """Validate, optionally dry-run, provision, and seed a chain from ``spec``."""
    opts = options if options is not None else ProvisionOptions()
    resolved_spec = spec.model_copy(update={"data_dir": spec.data_dir.resolve()})
    packs, est_chunks = _load_requested_packs(resolved_spec, env)
    if opts.dry_run:
        return _execute_dry_run(resolved_spec, packs, opts=opts)
    existing_key = _validate_live_preconditions(resolved_spec, packs, opts)
    active_provisioner = _prepare_provisioner(resolved_spec, opts, provisioner, env)
    config_path = _maybe_write_config(resolved_spec, opts)
    chain = _run_provisioner(active_provisioner, resolved_spec, packs, config_path, opts)
    delta, tx_count = _apply_seeds(
        _SeedApplyRequest(
            spec=resolved_spec,
            chain=chain,
            packs=packs,
            est_chunks=est_chunks,
            existing_key=existing_key,
            config_path=config_path,
            opts=opts,
            seed_target_factory=seed_target_factory,
        )
    )
    _emit_event(opts, ProvisionPhase.READY, f"Chain {chain.chain_id!r} is ready at {chain.rpc_url}")
    return ProvisionOutcome(
        spec=resolved_spec,
        config_path=config_path,
        dry_run=False,
        chain=chain,
        seeded_packs=tuple(pack.manifest.pack_id for pack in packs),
        seed_licenses=tuple(dict.fromkeys(pack.manifest.license for pack in packs)),
        nodes_to_submit=delta.nodes_to_submit,
        edges_to_submit=delta.edges_to_submit,
        skipped_nodes=delta.skipped_nodes,
        skipped_edges=delta.skipped_edges,
        transactions_committed=tx_count,
        has_lean_packs=any(node.lean is not None for pack in packs for node in pack.nodes),
    )


def _maybe_write_config(spec: ChainSetupSpec, opts: ProvisionOptions) -> Path | None:
    should_write = True if opts.write_config is None else opts.write_config
    if not should_write:
        return None
    config_path = write_setup_spec(spec, spec.data_dir / "chain-setup.json")
    _emit_event(opts, ProvisionPhase.CONFIG, f"Saved {config_path}")
    return config_path


def _prepare_provisioner(
    spec: ChainSetupSpec,
    opts: ProvisionOptions,
    provisioner: ChainProvisioner | None,
    env: EnvironmentReport | None,
) -> ChainProvisioner:
    _emit_event(opts, ProvisionPhase.PREFLIGHT, "Checking Docker localnet prerequisites...")
    report = (
        env
        if env is not None
        else probe_environment(
            packs_dir=spec.seeding.packs_dir,
            compose_file=opts.compose_file,
            rpc_port=spec.backend.rpc_port,
            inspector_port=spec.inspector.listen_port,
        )
    )
    active = (
        provisioner
        if provisioner is not None
        else DockerLocalnetProvisioner(compose_file=opts.compose_file or report.compose_file)
    )
    issues = active.check_ready(spec, report)
    if issues:
        raise SetupError("environment is not ready:\n- " + "\n- ".join(issues))
    return active


def _load_requested_packs(
    spec: ChainSetupSpec,
    env: EnvironmentReport | None,
) -> tuple[tuple[SeedPack, ...], int]:
    intent = spec.seeding.intent
    if intent.taxonomy == "none" and not intent.include_formal_conjectures:
        return (), 0
    packs_dir = _resolve_packs_dir(spec, env)
    if packs_dir is None:
        raise FileNotFoundError(
            "seed packs directory not found; pass --packs-dir or run from a repository checkout"
        )
    plan = resolve_seed_intent(intent, discover_seed_catalog(packs_dir))
    if plan.missing_or_broken:
        raise FileNotFoundError(
            "requested seed pack(s) are unavailable:\n- " + "\n- ".join(plan.missing_or_broken)
        )
    if not plan.pack_ids:
        return (), 0
    return load_seed_packs(packs_dir, plan.pack_ids), max(1, plan.estimated_tx_count)


def _resolve_packs_dir(spec: ChainSetupSpec, env: EnvironmentReport | None) -> Path | None:
    if spec.seeding.packs_dir is not None:
        return spec.seeding.packs_dir
    if env is not None and env.packs_dir is not None:
        return env.packs_dir
    return discover_packs_dir()


def _execute_dry_run(
    spec: ChainSetupSpec,
    packs: tuple[SeedPack, ...],
    *,
    opts: ProvisionOptions,
) -> ProvisionOutcome:
    if opts.write_config:
        cfg_target = spec.data_dir / "chain-setup.json"
        if (dir_is_non_empty(spec.data_dir) or cfg_target.exists()) and not opts.reuse_existing:
            raise FileExistsError(
                f"data directory {spec.data_dir} already exists and is not empty; "
                "choose a different --data-dir or pass --reuse-existing"
            )
    ledger_path = spec.data_dir / spec.moniker / "ledger-data" / "artifact-ledger.sqlite"
    delta = (
        count_seed_delta(packs, ledger_path if ledger_path.is_file() else None)
        if packs
        else SeedDelta(nodes_to_submit=0, edges_to_submit=0, skipped_nodes=0, skipped_edges=0)
    )
    config_path = (
        write_setup_spec(spec, spec.data_dir / "chain-setup.json") if opts.write_config else None
    )
    return ProvisionOutcome(
        spec=spec,
        config_path=config_path,
        dry_run=True,
        chain=None,
        seeded_packs=tuple(pack.manifest.pack_id for pack in packs),
        seed_licenses=tuple(dict.fromkeys(pack.manifest.license for pack in packs)),
        nodes_to_submit=delta.nodes_to_submit,
        edges_to_submit=delta.edges_to_submit,
        skipped_nodes=delta.skipped_nodes,
        skipped_edges=delta.skipped_edges,
        transactions_committed=0,
        has_lean_packs=any(node.lean is not None for pack in packs for node in pack.nodes),
    )


def _validate_live_preconditions(
    spec: ChainSetupSpec,
    packs: tuple[SeedPack, ...],
    opts: ProvisionOptions,
) -> Ed25519PrivateKey | None:
    if dir_is_non_empty(spec.data_dir) and not opts.reuse_existing:
        raise FileExistsError(
            f"data directory {spec.data_dir} already exists and is not empty; "
            "choose a different --data-dir or pass --reuse-existing"
        )
    if packs:
        check_seed_licenses(packs, opts.accepted_licenses)
    if spec.seeding.key_policy is KeyPolicy.EXISTING:
        if spec.seeding.private_key_path is None:
            raise ValueError("private_key_path is required when key_policy is 'existing'")
        return load_ed25519_private_key(spec.seeding.private_key_path)
    return None


def _required_non_cc0(packs: tuple[SeedPack, ...]) -> tuple[str, ...]:
    return tuple(
        dict.fromkeys(
            pack.manifest.license
            for pack in packs
            if pack.manifest.license != PUBLIC_DOMAIN_LICENSE
        )
    )


def _run_provisioner(
    provisioner: ChainProvisioner,
    spec: ChainSetupSpec,
    packs: tuple[SeedPack, ...],
    config_path: Path | None,
    opts: ProvisionOptions,
) -> ProvisionedChain:
    def _forward_progress(message: str) -> None:
        is_rpc = "RPC" in message or "warmup" in message
        _emit_event(opts, ProvisionPhase.RPC_WAIT if is_rpc else ProvisionPhase.DOCKER, message)

    pack_ids = tuple(pack.manifest.pack_id for pack in packs)
    non_cc0 = _required_non_cc0(packs)
    try:
        return provisioner.provision(spec, on_progress=_forward_progress)
    except ProvisioningInterruptedError as error:
        state = replace(
            error.state,
            spec=spec,
            config_path=config_path,
            pack_ids=pack_ids,
            accepted_licenses=non_cc0,
        )
        raise ProvisioningInterruptedError(
            str(error), state=state, interrupted=error.interrupted
        ) from error
    except KeyboardInterrupt as error:
        state = PartialProvisionState(
            data_dir=spec.data_dir,
            spec=spec,
            config_path=config_path,
            pack_ids=pack_ids,
            accepted_licenses=non_cc0,
        )
        raise ProvisioningInterruptedError(
            "Provisioning interrupted by user.", state=state, interrupted=True
        ) from error


def _apply_seeds(request: _SeedApplyRequest) -> tuple[SeedDelta, int]:
    if not request.packs:
        return SeedDelta(nodes_to_submit=0, edges_to_submit=0, skipped_nodes=0, skipped_edges=0), 0
    partial = PartialProvisionState(
        data_dir=request.spec.data_dir,
        spec=request.spec,
        config_path=request.config_path,
        env_file=request.chain.env_file,
        compose_file=request.chain.compose_file,
        containers_started=True,
        chain=request.chain,
        pack_ids=tuple(pack.manifest.pack_id for pack in request.packs),
        accepted_licenses=_required_non_cc0(request.packs),
        stop_command=request.chain.stop_command,
    )
    try:
        return _execute_seeding(request)
    except KeyboardInterrupt as error:
        raise ProvisioningInterruptedError(
            "Seeding interrupted by user; containers are still running.",
            state=partial,
            interrupted=True,
        ) from error
    except (OSError, SetupError, ValueError) as error:
        raise ProvisioningInterruptedError(
            f"Seeding failed after chain started: {error}",
            state=partial,
            interrupted=False,
        ) from error


def _execute_seeding(request: _SeedApplyRequest) -> tuple[SeedDelta, int]:
    signing_key = _resolve_seeding_key(request.spec, request.existing_key)
    chunk_cb = _make_chunk_progress_callback(request.opts, request.est_chunks)
    target = _build_seed_target(request.chain, signing_key, chunk_cb, request.seed_target_factory)
    delta = (
        target.preview_delta(request.packs)
        if isinstance(target, CometBFTSeedTarget)
        else count_seed_delta(request.packs, request.chain.ledger_path)
    )
    summary = (
        f"Seeding {len(request.packs)} pack(s) "
        f"({delta.nodes_to_submit:,} nodes, {delta.edges_to_submit:,} edges)..."
    )
    _emit_event(
        request.opts,
        ProvisionPhase.SEEDING,
        summary,
        completed=0,
        total=request.est_chunks,
    )
    try:
        commits = apply_seed_packs(request.packs, target)
    except RuntimeError as error:
        raise SetupError(str(error)) from error
    return delta, len(commits)


def _resolve_seeding_key(
    spec: ChainSetupSpec,
    existing_key: Ed25519PrivateKey | None,
) -> Ed25519PrivateKey:
    match spec.seeding.key_policy:
        case KeyPolicy.EPHEMERAL:
            return Ed25519PrivateKey.generate()
        case KeyPolicy.EXISTING:
            if existing_key is None:
                raise SetupError("existing private key was not pre-validated")
            return existing_key


def _make_chunk_progress_callback(
    opts: ProvisionOptions,
    est_chunks: int,
) -> ChunkCallback | None:
    if opts.on_event is None:
        return None
    committed_nodes = 0
    committed_edges = 0
    chunk_num = 0

    def _on_chunk(node_count: int, edge_count: int, tx_hash: str) -> None:
        nonlocal committed_nodes, committed_edges, chunk_num
        chunk_num += 1
        committed_nodes += node_count
        committed_edges += edge_count
        msg = (
            f"Committed seed tx #{chunk_num} ({tx_hash[:12]}…): "
            f"{committed_nodes:,} nodes, {committed_edges:,} edges"
        )
        _emit_event(
            opts,
            ProvisionPhase.SEEDING,
            msg,
            completed=chunk_num,
            total=max(est_chunks, chunk_num),
        )

    return _on_chunk


def _build_seed_target(
    chain: ProvisionedChain,
    private_key: Ed25519PrivateKey,
    on_chunk: ChunkCallback | None,
    factory: SeedTargetFactory | None,
) -> SeedTarget:
    if factory is not None:
        return factory(chain, private_key, on_chunk)
    return CometBFTSeedTarget(
        SeedTargetOptions(
            rpc_url=chain.rpc_url,
            private_key=private_key,
            ledger_path=chain.ledger_path,
            on_chunk_submitted=on_chunk,
        )
    )


def _emit_event(
    opts: ProvisionOptions,
    phase: ProvisionPhase,
    message: str,
    *,
    completed: int | None = None,
    total: int | None = None,
) -> None:
    if opts.on_event is not None:
        opts.on_event(
            ProvisionEvent(phase=phase, message=message, completed=completed, total=total)
        )
