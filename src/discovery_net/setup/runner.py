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
from discovery_net.setup.intent import resolve_seed_intent
from discovery_net.setup.interfaces import (
    ChainProvisioner,
    PartialProvisionState,
    ProvisionedChain,
    ProvisioningInterruptedError,
    SetupError,
)
from discovery_net.setup.preflight import discover_packs_dir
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
    on_progress: Callable[[str], None] | None = None

    @property
    def save_config(self) -> bool:
        """Save a setup file by default only for live launches."""
        return not self.dry_run if self.write_config is None else self.write_config

    def report(self, message: str) -> None:
        """Send progress to the caller when requested."""
        if self.on_progress is not None:
            self.on_progress(message)


@dataclass(frozen=True, slots=True, kw_only=True)
class ProvisionOutcome:
    """Summary of a preview or a running chain and its seed transactions."""

    spec: ChainSetupSpec
    config_path: Path | None
    chain: ProvisionedChain | None
    seeded_packs: tuple[str, ...]
    seed_licenses: tuple[str, ...]
    nodes_to_submit: int
    edges_to_submit: int
    skipped_nodes: int
    skipped_edges: int
    transactions_committed: int
    has_lean_packs: bool

    @property
    def dry_run(self) -> bool:
        """Return whether this result describes a preview."""
        return self.chain is None


@dataclass(frozen=True, slots=True, kw_only=True)
class _SeedApplyRequest:
    spec: ChainSetupSpec
    chain: ProvisionedChain
    packs: tuple[SeedPack, ...]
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
    seed_target_factory: SeedTargetFactory | None = None,
) -> ProvisionOutcome:
    """Validate, optionally dry-run, provision, and seed a chain from ``spec``."""
    opts = options if options is not None else ProvisionOptions()
    spec = spec.model_copy(update={"data_dir": spec.data_dir.resolve()})
    packs = _load_requested_packs(spec)
    if not opts.dry_run or opts.save_config:
        _require_writable_target(spec.data_dir, opts)
    if opts.dry_run:
        chain = None
        ledger = spec.data_dir / spec.moniker / "ledger-data" / "artifact-ledger.sqlite"
        delta = count_seed_delta(packs, ledger if packs else None)
        tx_count = 0
        config_path = _save_config(spec, opts)
    else:
        request = _launch_chain(spec, packs, opts, provisioner, seed_target_factory)
        chain = request.chain
        config_path = request.config_path
        delta, tx_count = _apply_seeds(request)
        opts.report(f"Chain {chain.chain_id!r} is ready at {chain.rpc_url}")
    return ProvisionOutcome(
        spec=spec,
        config_path=config_path,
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


def _launch_chain(
    spec: ChainSetupSpec,
    packs: tuple[SeedPack, ...],
    opts: ProvisionOptions,
    provisioner: ChainProvisioner | None,
    seed_target_factory: SeedTargetFactory | None,
) -> _SeedApplyRequest:
    if packs:
        check_seed_licenses(packs, opts.accepted_licenses)
    existing_key = None
    if spec.seeding.key_policy is KeyPolicy.EXISTING:
        if spec.seeding.private_key_path is None:
            raise ValueError("private_key_path is required when key_policy is 'existing'")
        existing_key = load_ed25519_private_key(spec.seeding.private_key_path)
    if provisioner is None:
        from discovery_net.setup.docker import DockerProvisioner

        opts.report("Checking Docker Compose prerequisites...")
        provisioner = DockerProvisioner(compose_file=opts.compose_file)
    config_path = _save_config(spec, opts)
    chain = _run_provisioner(provisioner, spec, packs, config_path, opts)
    return _SeedApplyRequest(
        spec=spec,
        chain=chain,
        packs=packs,
        existing_key=existing_key,
        config_path=config_path,
        opts=opts,
        seed_target_factory=seed_target_factory,
    )


def _save_config(spec: ChainSetupSpec, opts: ProvisionOptions) -> Path | None:
    if not opts.save_config:
        return None
    path = write_setup_spec(spec, spec.data_dir / "chain-setup.json")
    opts.report(f"Saved {path}")
    return path


def _load_requested_packs(spec: ChainSetupSpec) -> tuple[SeedPack, ...]:
    intent = spec.seeding.intent
    if intent.taxonomy == "none" and not intent.include_formal_conjectures:
        return ()
    packs_dir = spec.seeding.packs_dir or discover_packs_dir()
    if packs_dir is None:
        raise FileNotFoundError(
            "seed packs directory not found. Pass --packs-dir or run from a repository checkout"
        )
    pack_ids = resolve_seed_intent(intent, discover_seed_catalog(packs_dir))
    return load_seed_packs(packs_dir, pack_ids)


def _require_writable_target(data_dir: Path, opts: ProvisionOptions) -> None:
    if not opts.reuse_existing and dir_is_non_empty(data_dir):
        raise FileExistsError(
            f"data directory {data_dir} already exists and is not empty. "
            "Choose a different --data-dir or pass --reuse-existing"
        )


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
    pack_ids = tuple(pack.manifest.pack_id for pack in packs)
    non_cc0 = _required_non_cc0(packs)
    try:
        return provisioner.provision(spec, on_progress=opts.on_progress)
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
    chunk_cb = _make_chunk_progress_callback(request.opts)
    target = _build_seed_target(request.chain, signing_key, chunk_cb, request.seed_target_factory)
    delta = (
        target.preview_delta(request.packs)
        if isinstance(target, CometBFTSeedTarget)
        else count_seed_delta(request.packs, request.chain.ledger_path)
    )
    request.opts.report(
        f"Seeding {len(request.packs)} pack(s) "
        f"({delta.nodes_to_submit:,} nodes, {delta.edges_to_submit:,} edges)..."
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


def _make_chunk_progress_callback(opts: ProvisionOptions) -> ChunkCallback | None:
    if opts.on_progress is None:
        return None
    committed_nodes = 0
    committed_edges = 0
    chunk_num = 0

    def _on_chunk(node_count: int, edge_count: int, tx_hash: str) -> None:
        nonlocal committed_nodes, committed_edges, chunk_num
        chunk_num += 1
        committed_nodes += node_count
        committed_edges += edge_count
        opts.report(
            f"Committed seed tx #{chunk_num} ({tx_hash[:12]}…): "
            f"{committed_nodes:,} nodes, {committed_edges:,} edges"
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
