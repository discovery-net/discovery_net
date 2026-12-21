"""Loads, validates, and idempotently applies versioned seed packs.

Resolves ``depends_on`` closures using ``graphlib.TopologicalSorter``, checks
unique identifiers and ``subarea_of`` acyclicity, skips already-committed nodes
and edges from ``SeedTarget.resolve_existing``, and submits net-new records in
bounded topological chunks.
"""

from collections.abc import Mapping, Sequence
from graphlib import CycleError, TopologicalSorter
from pathlib import Path
from types import MappingProxyType

from discovery_net.seeding.interfaces import SeedTarget
from discovery_net.seeding.models import (
    LogicalId,
    Ref,
    SeedEdge,
    SeedManifest,
    SeedNode,
    SeedPack,
    SubmitCommitted,
    SubmitRejected,
)

_MAX_ARTIFACTS_PER_SUBMIT = 256
_MAX_ESTIMATED_BYTES_PER_SUBMIT = 512 * 1024
_ESTIMATED_EDGE_BYTES = 700
_ESTIMATED_NODE_OVERHEAD_BYTES = 600


def load_seed_pack(pack_dir: Path) -> SeedPack:
    """Loads and validates one seed pack directory (``manifest.json`` + JSONL files)."""
    if not pack_dir.is_dir():
        raise FileNotFoundError(f"seed pack directory not found for {pack_dir.name!r}: {pack_dir}")
    manifest_path = pack_dir / "manifest.json"
    if not manifest_path.is_file():
        raise FileNotFoundError(f"missing manifest.json for seed pack {pack_dir.name!r}")
    manifest = SeedManifest.model_validate_json(manifest_path.read_text(encoding="utf-8"))
    nodes = tuple(
        SeedNode.model_validate_json(line) for line in _non_empty_lines(pack_dir / "nodes.jsonl")
    )
    edges = tuple(
        SeedEdge.model_validate_json(line) for line in _non_empty_lines(pack_dir / "edges.jsonl")
    )
    return SeedPack(manifest=manifest, nodes=nodes, edges=edges)


def load_seed_packs(packs_root: Path, pack_ids: Sequence[str]) -> tuple[SeedPack, ...]:
    """Loads ``pack_ids`` plus transitive dependencies in topological order.

    Raises:
        FileNotFoundError: If a requested or depended-upon pack directory is missing.
        ValueError: On dependency cycles, duplicate IDs, dangling edges, or edge cycles.
    """
    loaded: dict[str, SeedPack] = {}
    pending = list(pack_ids)
    while pending:
        pack_id = pending.pop()
        if pack_id in loaded:
            continue
        if not pack_id or Path(pack_id).name != pack_id or pack_id in {".", ".."}:
            raise ValueError(f"invalid seed pack_id: {pack_id!r}")
        pack = load_seed_pack(packs_root / pack_id)
        if pack.manifest.pack_id != pack_id:
            raise ValueError(
                f"pack directory {pack_id!r} does not match manifest pack_id "
                f"{pack.manifest.pack_id!r}"
            )
        loaded[pack_id] = pack
        pending.extend(dep for dep in pack.manifest.depends_on if dep not in loaded)

    sorter: TopologicalSorter[str] = TopologicalSorter()
    for pack_id, pack in sorted(loaded.items()):
        sorter.add(pack_id, *pack.manifest.depends_on)
    try:
        ordered = tuple(loaded[pack_id] for pack_id in sorter.static_order())
    except CycleError as error:
        raise ValueError(f"seed pack dependency cycle: {error}") from error

    _validate_pack_closure(ordered)
    return ordered


def apply_seed_packs(
    packs: Sequence[SeedPack],
    target: SeedTarget,
) -> tuple[SubmitCommitted, ...]:
    """Applies missing nodes and edges from ``packs`` to ``target`` in bounded chunks.

    Raises:
        ValueError: On duplicate ``logical_id`` across packs or edges referencing
            endpoints unavailable before submission.
        RuntimeError: If ``target.submit`` returns ``SubmitRejected``, omits a
            newly submitted node reference, or conflicts with an existing ref.
    """
    _validate_unique_nodes(packs)
    resolved: dict[LogicalId, Ref] = {}
    existing_edges: set[tuple[Ref, Ref]] = set()
    for pack in packs:
        existing = target.resolve_existing(pack)
        resolved.update(existing.nodes)
        existing_edges.update(existing.edges)

    _validate_edge_availability(packs, resolved)
    commits: list[SubmitCommitted] = []
    for pack in packs:
        commits.extend(_apply_one_pack(pack, target, resolved, existing_edges))
    return tuple(commits)


def _apply_one_pack(
    pack: SeedPack,
    target: SeedTarget,
    resolved: dict[LogicalId, Ref],
    existing_edges: set[tuple[Ref, Ref]],
) -> list[SubmitCommitted]:
    pack_id = pack.manifest.pack_id
    commits: list[SubmitCommitted] = []
    pending_nodes = [node for node in pack.nodes if node.logical_id not in resolved]
    for node_chunk in _chunk_nodes(pending_nodes):
        commit = _submit_and_record(pack_id, node_chunk, (), target, resolved)
        commits.append(commit)

    seen_edges = set(existing_edges)
    pending_edges: list[SeedEdge] = []
    for edge in pack.edges:
        pair = (resolved[edge.from_id], resolved[edge.to_id])
        if pair in seen_edges:
            continue
        seen_edges.add(pair)
        pending_edges.append(edge)
    for edge_chunk in _chunk_edges(pending_edges):
        commit = _submit_and_record(pack_id, (), edge_chunk, target, resolved)
        existing_edges.update((resolved[edge.from_id], resolved[edge.to_id]) for edge in edge_chunk)
        commits.append(commit)
    return commits


def _submit_and_record(
    pack_id: str,
    nodes: tuple[SeedNode, ...],
    edges: tuple[SeedEdge, ...],
    target: SeedTarget,
    resolved: dict[LogicalId, Ref],
) -> SubmitCommitted:
    result = target.submit(nodes, edges, resolved=MappingProxyType(resolved))
    if isinstance(result, SubmitRejected):
        raise RuntimeError(
            f"seed submission rejected for pack {pack_id!r} (code {result.code}): {result.reason}"
        )
    missing = [node.logical_id for node in nodes if node.logical_id not in result.node_refs]
    if missing:
        raise RuntimeError(
            f"target omitted committed refs for pack {pack_id!r} (tx {result.tx_hash}): {missing}"
        )
    for logical_id, new_ref in result.node_refs.items():
        if (old_ref := resolved.get(logical_id)) is not None and old_ref != new_ref:
            raise RuntimeError(
                f"target returned conflicting ref for {logical_id!r} in pack {pack_id!r} "
                f"(tx {result.tx_hash}): {new_ref!r} != {old_ref!r}"
            )
    resolved.update(result.node_refs)
    return result


def _chunk_nodes(nodes: Sequence[SeedNode]) -> list[tuple[SeedNode, ...]]:
    chunks: list[tuple[SeedNode, ...]] = []
    current: list[SeedNode] = []
    current_bytes = 0
    for node in nodes:
        estimated = (
            len(node.title.encode("utf-8"))
            + len(node.body.encode("utf-8"))
            + _ESTIMATED_NODE_OVERHEAD_BYTES
        )
        if current and (
            len(current) >= _MAX_ARTIFACTS_PER_SUBMIT
            or current_bytes + estimated > _MAX_ESTIMATED_BYTES_PER_SUBMIT
        ):
            chunks.append(tuple(current))
            current = []
            current_bytes = 0
        current.append(node)
        current_bytes += estimated
    if current:
        chunks.append(tuple(current))
    return chunks


def _chunk_edges(edges: Sequence[SeedEdge]) -> list[tuple[SeedEdge, ...]]:
    per_chunk = min(
        _MAX_ARTIFACTS_PER_SUBMIT, _MAX_ESTIMATED_BYTES_PER_SUBMIT // _ESTIMATED_EDGE_BYTES
    )
    return [tuple(edges[index : index + per_chunk]) for index in range(0, len(edges), per_chunk)]


def _validate_unique_nodes(packs: Sequence[SeedPack]) -> set[LogicalId]:
    owners: dict[LogicalId, str] = {}
    for pack_id, node in ((pack.manifest.pack_id, node) for pack in packs for node in pack.nodes):
        if (existing_owner := owners.get(node.logical_id)) is not None:
            raise ValueError(
                f"duplicate logical_id {node.logical_id!r} in packs "
                f"{existing_owner!r} and {pack_id!r}"
            )
        owners[node.logical_id] = pack_id
    return set(owners)


def _validate_edge_availability(
    packs: Sequence[SeedPack],
    resolved: Mapping[LogicalId, Ref],
) -> None:
    available = set(resolved)
    for pack in packs:
        available.update(node.logical_id for node in pack.nodes)
        missing = [
            ref for edge in pack.edges for ref in (edge.from_id, edge.to_id) if ref not in available
        ]
        if missing:
            unique_missing = list(dict.fromkeys(missing))
            raise ValueError(
                f"pack {pack.manifest.pack_id!r} references unresolved edge endpoints "
                f"before they are available: {unique_missing}"
            )


def _validate_pack_closure(packs: Sequence[SeedPack]) -> None:
    seen_nodes = _validate_unique_nodes(packs)
    edge_sorter: TopologicalSorter[LogicalId] = TopologicalSorter()
    for pack_id, edge in ((pack.manifest.pack_id, edge) for pack in packs for edge in pack.edges):
        if edge.from_id not in seen_nodes or edge.to_id not in seen_nodes:
            raise ValueError(
                f"dangling edge {edge.from_id!r} -> {edge.to_id!r} in pack {pack_id!r}"
            )
        edge_sorter.add(edge.from_id, edge.to_id)
    try:
        edge_sorter.prepare()
    except CycleError as error:
        raise ValueError(f"subarea_of cycle in seed packs: {error}") from error


def _non_empty_lines(path: Path) -> list[str]:
    if not path.exists():
        return []
    return [line for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
