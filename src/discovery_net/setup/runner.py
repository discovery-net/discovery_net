"""End-to-end orchestrator for provisioning and seeding a Discovery Net chain.

Enforces no-clobber, license acceptance, and upfront ``EXISTING`` PEM key
validation before writing any files or invoking Docker. Uses ``ChainProvisioner``
so the full orchestration flow is unit-testable with ``FakeProvisioner``.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from discovery_net.seeding import (
    SeedPack,
    SeedTarget,
    apply_seed_packs,
    discover_seed_catalog,
    load_seed_packs,
)
from discovery_net.setup.docker_localnet import DockerLocalnetProvisioner
from discovery_net.setup.intent import SeedIntent, resolve_seed_intent
from discovery_net.setup.interfaces import (
    ChainProvisioner,
    PartialProvisionState,
    ProvisionedChain,
    ProvisionEvent,
    ProvisioningInterruptedError,
    ProvisionPhase,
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
    check_seed_licenses,
    count_seed_delta,
    ensure_generated_private_key,
    load_ed25519_private_key,
)
from discovery_net.setup.spec import ChainSetupSpec, KeyPolicy, write_setup_spec
from discovery_net.submission import SubmissionError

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
    on_progress: Callable[[str], None] | None = None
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
    existing_key: Ed25519PrivateKey | None
    config_path: Path | None
    opts: ProvisionOptions
    seed_target_factory: SeedTargetFactory | None


@dataclass(frozen=True, slots=True, kw_only=True)
class _OutcomeInputs:
    spec: ChainSetupSpec
    packs: tuple[SeedPack, ...]
    delta: SeedDelta
    chain: ProvisionedChain | None = None
    config_path: Path | None = None
    tx_count: int = 0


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
    packs = _load_requested_packs(resolved_spec, env)
    if opts.dry_run:
        return _execute_dry_run(resolved_spec, packs, opts=opts)

    existing_key = _validate_live_preconditions(resolved_spec, packs, opts)
    _emit_event(opts, ProvisionPhase.PREFLIGHT, "Checking Docker localnet prerequisites...")
    active_provisioner = _prepare_provisioner(resolved_spec, opts, provisioner, env)
    config_path = _maybe_write_config(resolved_spec, opts)
    if config_path is not None:
        _emit_event(opts, ProvisionPhase.CONFIG, f"Saved {config_path}")
    chain = _run_provisioner(active_provisioner, resolved_spec, packs, config_path, opts)
    delta, tx_count = _apply_seeds(
        _SeedApplyRequest(
            spec=resolved_spec,
            chain=chain,
            packs=packs,
            existing_key=existing_key,
            config_path=config_path,
            opts=opts,
            seed_target_factory=seed_target_factory,
        )
    )
    _emit_event(opts, ProvisionPhase.READY, f"Chain {chain.chain_id!r} is ready at {chain.rpc_url}")
    return _build_outcome(
        _OutcomeInputs(
            spec=resolved_spec,
            packs=packs,
            delta=delta,
            chain=chain,
            config_path=config_path,
            tx_count=tx_count,
        )
    )


def _maybe_write_config(spec: ChainSetupSpec, opts: ProvisionOptions) -> Path | None:
    should_write = True if opts.write_config is None else opts.write_config
    return write_setup_spec(spec, spec.data_dir / "chain-setup.json") if should_write else None


def _prepare_provisioner(
    spec: ChainSetupSpec,
    opts: ProvisionOptions,
    provisioner: ChainProvisioner | None,
    env: EnvironmentReport | None,
) -> ChainProvisioner:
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
        raise RuntimeError("environment is not ready:\n- " + "\n- ".join(issues))
    return active


def _load_requested_packs(
    spec: ChainSetupSpec,
    env: EnvironmentReport | None,
) -> tuple[SeedPack, ...]:
    pack_ids = spec.seeding.pack_ids
    packs_dir = _resolve_packs_dir(spec, env)
    if not pack_ids and spec.seeding.intent is not None:
        pack_ids = _resolve_intent_pack_ids(spec.seeding.intent, packs_dir)
    if not pack_ids:
        return ()
    if packs_dir is None:
        raise FileNotFoundError(
            "seed packs directory not found; pass --packs-dir or run from a repository checkout"
        )
    return load_seed_packs(packs_dir, pack_ids)


def _resolve_intent_pack_ids(intent: SeedIntent, packs_dir: Path | None) -> tuple[str, ...]:
    if intent.taxonomy == "none" and not intent.include_formal_conjectures:
        return ()
    if packs_dir is None:
        raise FileNotFoundError(
            "seed packs directory not found; pass --packs-dir or run from a repository checkout"
        )
    plan = resolve_seed_intent(intent, discover_seed_catalog(packs_dir))
    if plan.missing_or_broken:
        raise FileNotFoundError(
            "requested seed pack(s) are unavailable:\n- " + "\n- ".join(plan.missing_or_broken)
        )
    return plan.pack_ids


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
        if (_dir_is_non_empty(spec.data_dir) or cfg_target.exists()) and not opts.reuse_existing:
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
    return _build_outcome(
        _OutcomeInputs(spec=spec, packs=packs, delta=delta, config_path=config_path)
    )


def _validate_live_preconditions(
    spec: ChainSetupSpec,
    packs: tuple[SeedPack, ...],
    opts: ProvisionOptions,
) -> Ed25519PrivateKey | None:
    if _dir_is_non_empty(spec.data_dir) and not opts.reuse_existing:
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


def _dir_is_non_empty(path: Path) -> bool:
    if not path.exists():
        return False
    if not path.is_dir():
        return True
    return next(path.iterdir(), None) is not None


def _required_non_cc0(packs: tuple[SeedPack, ...]) -> tuple[str, ...]:
    return tuple(
        dict.fromkeys(pack.manifest.license for pack in packs if pack.manifest.license != "CC0-1.0")
    )


def _run_provisioner(
    provisioner: ChainProvisioner,
    spec: ChainSetupSpec,
    packs: tuple[SeedPack, ...],
    config_path: Path | None,
    opts: ProvisionOptions,
) -> ProvisionedChain:
    def _forward_progress(message: str) -> None:
        phase = (
            ProvisionPhase.RPC_WAIT
            if "RPC" in message or "warmup" in message
            else ProvisionPhase.DOCKER
        )
        _emit_event(opts, phase, message)

    pack_ids = tuple(pack.manifest.pack_id for pack in packs)
    non_cc0 = _required_non_cc0(packs)
    try:
        return provisioner.provision(spec, on_progress=_forward_progress)
    except ProvisioningInterruptedError as error:
        state = PartialProvisionState(
            data_dir=error.state.data_dir,
            spec=spec,
            config_path=config_path,
            env_file=error.state.env_file,
            compose_file=error.state.compose_file,
            p2p_network=error.state.p2p_network,
            containers_started=error.state.containers_started,
            created_network=error.state.created_network,
            chain=error.state.chain,
            pack_ids=pack_ids,
            accepted_licenses=non_cc0,
        )
        raise ProvisioningInterruptedError(
            str(error), state=state, interrupted=error.interrupted
        ) from error
    except KeyboardInterrupt as error:
        raise ProvisioningInterruptedError(
            "Provisioning interrupted by user.",
            state=PartialProvisionState(
                data_dir=spec.data_dir,
                spec=spec,
                config_path=config_path,
                pack_ids=pack_ids,
                accepted_licenses=non_cc0,
            ),
            interrupted=True,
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
        p2p_network=request.chain.p2p_network,
        containers_started=True,
        chain=request.chain,
        pack_ids=tuple(pack.manifest.pack_id for pack in request.packs),
        accepted_licenses=_required_non_cc0(request.packs),
    )
    try:
        return _execute_seeding(request)
    except KeyboardInterrupt as error:
        raise ProvisioningInterruptedError(
            "Seeding interrupted by user; containers are still running.",
            state=partial,
            interrupted=True,
        ) from error
    except (OSError, RuntimeError, SubmissionError, ValueError) as error:
        raise ProvisioningInterruptedError(
            f"Seeding failed after chain started: {error}",
            state=partial,
            interrupted=False,
        ) from error


def _execute_seeding(request: _SeedApplyRequest) -> tuple[SeedDelta, int]:
    signing_key = _resolve_seeding_key(
        request.spec,
        request.existing_key,
        reuse_existing=request.opts.reuse_existing,
    )
    total_nodes = sum(len(pack.nodes) for pack in request.packs)
    total_edges = sum(len(pack.edges) for pack in request.packs)
    est_chunks = max(1, (total_nodes + 255) // 256 + (total_edges + 255) // 256)
    chunk_cb = _make_chunk_progress_callback(request.opts, est_chunks)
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
    _emit_event(request.opts, ProvisionPhase.SEEDING, summary, completed=0, total=est_chunks)
    commits = apply_seed_packs(request.packs, target)
    return delta, len(commits)


def _resolve_seeding_key(
    spec: ChainSetupSpec,
    existing_key: Ed25519PrivateKey | None,
    *,
    reuse_existing: bool,
) -> Ed25519PrivateKey:
    match spec.seeding.key_policy:
        case KeyPolicy.EPHEMERAL:
            return Ed25519PrivateKey.generate()
        case KeyPolicy.GENERATE:
            _, generated = ensure_generated_private_key(
                spec.data_dir, reuse_existing=reuse_existing
            )
            return generated
        case KeyPolicy.EXISTING:
            if existing_key is None:
                raise RuntimeError("existing private key was not pre-validated")
            return existing_key


def _make_chunk_progress_callback(
    opts: ProvisionOptions,
    est_chunks: int,
) -> ChunkCallback | None:
    if opts.on_progress is None and opts.on_event is None:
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


def _build_outcome(inputs: _OutcomeInputs) -> ProvisionOutcome:
    return ProvisionOutcome(
        spec=inputs.spec,
        config_path=inputs.config_path,
        dry_run=inputs.chain is None,
        chain=inputs.chain,
        seeded_packs=tuple(pack.manifest.pack_id for pack in inputs.packs),
        seed_licenses=tuple(dict.fromkeys(pack.manifest.license for pack in inputs.packs)),
        nodes_to_submit=inputs.delta.nodes_to_submit,
        edges_to_submit=inputs.delta.edges_to_submit,
        skipped_nodes=inputs.delta.skipped_nodes,
        skipped_edges=inputs.delta.skipped_edges,
        transactions_committed=inputs.tx_count,
        has_lean_packs=any(node.lean is not None for pack in inputs.packs for node in pack.nodes),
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
    if opts.on_progress is not None:
        opts.on_progress(message)
