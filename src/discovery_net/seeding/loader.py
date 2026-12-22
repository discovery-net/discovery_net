"""Loads, validates, selects, and idempotently applies versioned seed packs.

Resolves ``depends_on`` closures using ``graphlib.TopologicalSorter``, enforces
transitive flat-``AND`` SPDX allowlists, disjoint alias-group deduplication,
selective DAG checks, Lean context dependency ordering and path-collision
checks, and bounded chunk submission.
"""

import json
import shlex
import unicodedata
from collections.abc import Collection, Mapping, Sequence
from graphlib import CycleError, TopologicalSorter
from pathlib import Path
from types import MappingProxyType
from typing import Final

from discovery_net.seeding.interfaces import SeedTarget
from discovery_net.seeding.models import (
    LogicalId,
    Ref,
    SeedEdge,
    SeedEdgeKind,
    SeedLeanSpec,
    SeedManifest,
    SeedNode,
    SeedNodeKind,
    SeedPack,
    SubmitCommitted,
    SubmitRejected,
)

PUBLIC_DOMAIN_LICENSE: Final[str] = "CC0-1.0"

_MAX_ARTIFACTS_PER_SUBMIT = 256
_MAX_ESTIMATED_BYTES_PER_SUBMIT = 512 * 1024
_MAX_SINGLE_NODE_ENCODED_BYTES = 4 * 1024 * 1024
_ESTIMATED_EDGE_BYTES = 700
_ESTIMATED_NODE_OVERHEAD_BYTES = 600
_UNSUPPORTED_SPDX_TOKENS = frozenset({"OR", "WITH", "and", "or"})
_ABOUT_TARGET_KINDS: frozenset[SeedNodeKind] = frozenset(
    {"mathematical_area", "definition", "claim"}
)
_ABOUT_SOURCE_KINDS: frozenset[SeedNodeKind] = frozenset({"definition", "claim"})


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
    needs_source = any(node.kind != "mathematical_area" for node in nodes) or any(
        edge.kind == "about" for edge in edges
    )
    if needs_source and manifest.source is None:
        raise ValueError(
            f"seed pack {manifest.pack_id!r} requires manifest.source "
            "for statement/context/about content"
        )
    return SeedPack(manifest=manifest, nodes=nodes, edges=edges)


def load_seed_packs(packs_root: Path, pack_ids: Sequence[str]) -> tuple[SeedPack, ...]:
    """Loads ``pack_ids`` plus transitive dependencies in topological order.

    Raises:
        FileNotFoundError: If a requested or depended-upon pack directory is missing.
        ValueError: On dependency cycles, duplicate IDs, invalid endpoints,
            dangling references, Lean path collisions, or DAG cycles.
    """
    ordered = _load_closure_ordered(packs_root, pack_ids)
    _validate_pack_closure(ordered)
    return ordered


def select_seed_packs(
    packs_root: Path,
    pack_ids: Sequence[str],
    *,
    allowed_licenses: Collection[str] | None = None,
    pack_priority: Sequence[str] = (),
    alias_groups: Sequence[tuple[LogicalId, ...]] = (),
    existing_ids: Collection[LogicalId] = (),
) -> tuple[SeedPack, ...]:
    """Selects packs with transitive license checks and explicit alias deduplication.

    ``allowed_licenses`` is an inclusion allowlist (not legal compatibility advice);
    ``None`` leaves requested packs unfiltered beyond explicit ``pack_ids``.
    """
    _validate_pack_priority(packs_root, pack_priority)
    ordered = _load_closure_ordered(packs_root, pack_ids)
    if allowed_licenses is not None:
        _validate_transitive_licenses(ordered, set(allowed_licenses), set(pack_ids))

    existing_set = set(existing_ids)
    rewrites, external_winners = _resolve_alias_rewrites(
        ordered, pack_priority, alias_groups, existing_set
    )
    if rewrites:
        ordered = _rewrite_packs(ordered, rewrites)
    _validate_pack_closure(ordered, external_ids=external_winners)
    return ordered


def apply_seed_packs(
    packs: Sequence[SeedPack],
    target: SeedTarget,
) -> tuple[SubmitCommitted, ...]:
    """Applies missing nodes and edges from ``packs`` to ``target`` in bounded chunks.

    Raises:
        ValueError: On duplicate ``logical_id``, single nodes exceeding 4 MiB,
            or references unavailable before submission.
        RuntimeError: If ``target.submit`` rejects, omits a committed ref, or
            conflicts with a previously resolved ref.
    """
    _validate_unique_nodes(packs)
    resolved: dict[LogicalId, Ref] = {}
    existing_edges: set[tuple[Ref, Ref, SeedEdgeKind]] = set()
    for pack in packs:
        existing = target.resolve_existing(pack)
        _merge_resolved(resolved, existing.nodes, pack.manifest.pack_id, "resolve_existing")
        existing_edges.update(existing.edges)

    _validate_availability(packs, resolved)
    commits: list[SubmitCommitted] = []
    for pack in packs:
        commits.extend(_apply_one_pack(pack, target, resolved, existing_edges))
    return tuple(commits)


def parse_spdx_terms(expression: str) -> tuple[str, ...]:
    """Parse a single SPDX ID or flat uppercase `` AND `` conjunction; fails closed."""
    normalized = " ".join(expression.split())
    if not normalized:
        raise ValueError("license expression must not be blank")
    for token in normalized.split(" "):
        if token in _UNSUPPORTED_SPDX_TOKENS:
            raise ValueError(f"unsupported SPDX operator {token!r} in license {expression!r}")
        if "(" in token or ")" in token or token.startswith("LicenseRef-"):
            raise ValueError(f"unsupported SPDX syntax {token!r} in license {expression!r}")
    parts = tuple(part.strip() for part in normalized.split(" AND "))
    if any(not part or " " in part or part == "AND" for part in parts):
        raise ValueError(f"malformed SPDX AND expression: {expression!r}")
    return tuple(dict.fromkeys(parts))


def license_allowed(expression: str, allowed_licenses: Collection[str]) -> bool:
    """Evaluate a single SPDX ID or flat uppercase `` AND `` conjunction; fails closed.

    Each entry in ``allowed_licenses`` may be either an individual SPDX identifier
    (e.g. ``"Apache-2.0"``) or a flat uppercase `` AND `` conjunction matching a
    pack's ``manifest.license`` (e.g. ``"Apache-2.0 AND CC-BY-4.0"``). Partial
    acceptance never unlocks missing constituent terms.
    """
    required_terms = parse_spdx_terms(expression)
    allowed_terms: set[str] = set()
    for entry in allowed_licenses:
        try:
            allowed_terms.update(parse_spdx_terms(entry))
        except ValueError:
            continue
    return all(term in allowed_terms for term in required_terms)


def check_seed_licenses(
    packs: Sequence[SeedPack],
    accepted_licenses: Collection[str],
) -> None:
    """Raise ``ValueError`` if any non-CC0 pack license lacks explicit acceptance."""
    effective = frozenset(accepted_licenses) | frozenset({PUBLIC_DOMAIN_LICENSE})
    missing: dict[str, list[str]] = {}
    for pack in packs:
        license_id = pack.manifest.license
        if not license_allowed(license_id, effective):
            missing.setdefault(license_id, []).append(pack.manifest.pack_id)
    if missing:
        details = "; ".join(
            f"{license_id} ({', '.join(pack_ids)})"
            for license_id, pack_ids in sorted(missing.items())
        )
        flags = " ".join(
            f"--accept-license {shlex.quote(license_id)}" for license_id in sorted(missing)
        )
        raise ValueError(
            f"seed pack content is written permanently to the ledger; "
            f"accept non-CC0 license(s) to continue: {details}. Pass: {flags}"
        )


def _load_closure_ordered(packs_root: Path, pack_ids: Sequence[str]) -> tuple[SeedPack, ...]:
    loaded: dict[str, SeedPack] = {}
    pending = list(pack_ids)
    while pending:
        pack_id = pending.pop()
        if pack_id in loaded:
            continue
        _validate_safe_pack_id(pack_id)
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
        return tuple(loaded[pack_id] for pack_id in sorter.static_order())
    except CycleError as error:
        raise ValueError(f"seed pack dependency cycle: {error}") from error


def _validate_safe_pack_id(pack_id: str) -> None:
    if not pack_id or Path(pack_id).name != pack_id or pack_id in {".", ".."}:
        raise ValueError(f"invalid seed pack_id: {pack_id!r}")


def _validate_pack_priority(packs_root: Path, pack_priority: Sequence[str]) -> None:
    for pack_id in pack_priority:
        _validate_safe_pack_id(pack_id)
        if not (packs_root / pack_id).is_dir():
            raise ValueError(f"pack_priority references missing pack directory: {pack_id!r}")


def _validate_transitive_licenses(
    packs: Sequence[SeedPack],
    allowed_licenses: set[str],
    requested_ids: set[str],
) -> None:
    required_by: dict[str, str] = {}
    for pack in packs:
        for dep in pack.manifest.depends_on:
            required_by.setdefault(dep, pack.manifest.pack_id)
    for pack in packs:
        pack_id = pack.manifest.pack_id
        if license_allowed(pack.manifest.license, allowed_licenses):
            continue
        owner = required_by.get(pack_id)
        if owner is not None and pack_id not in requested_ids:
            raise ValueError(
                f"license {pack.manifest.license!r} on dependency {pack_id!r} "
                f"(required by {owner!r}) is not in allowed_licenses; "
                f"omit {owner!r} or allow {pack.manifest.license!r}"
            )
        raise ValueError(
            f"license {pack.manifest.license!r} on pack {pack_id!r} "
            f"is not in allowed_licenses; omit {pack_id!r} or allow {pack.manifest.license!r}"
        )


def _validate_alias_groups(alias_groups: Sequence[tuple[LogicalId, ...]]) -> None:
    seen: set[LogicalId] = set()
    for group in alias_groups:
        if len(group) < 2:
            raise ValueError(f"alias group must contain at least 2 logical IDs: {group!r}")
        if len(set(group)) != len(group):
            raise ValueError(f"alias group contains duplicate logical IDs: {group!r}")
        overlap = seen.intersection(group)
        if overlap:
            raise ValueError(f"alias groups must be disjoint; overlapping IDs: {sorted(overlap)}")
        seen.update(group)


def _resolve_alias_rewrites(
    packs: Sequence[SeedPack],
    pack_priority: Sequence[str],
    alias_groups: Sequence[tuple[LogicalId, ...]],
    existing_ids: set[LogicalId],
) -> tuple[dict[LogicalId, LogicalId], set[LogicalId]]:
    _validate_alias_groups(alias_groups)
    node_owner = {
        node.logical_id: (pack_index, pack.manifest.pack_id)
        for pack_index, pack in enumerate(packs)
        for node in pack.nodes
    }
    priority_rank = {pack_id: idx for idx, pack_id in enumerate(pack_priority)}
    rewrites: dict[LogicalId, LogicalId] = {}
    external_winners: set[LogicalId] = set()

    for group in alias_groups:
        winner = _choose_alias_winner(group, node_owner, priority_rank, existing_ids)
        if winner is None:
            continue
        if winner not in node_owner:
            external_winners.add(winner)
        for member in group:
            if member in node_owner and member != winner:
                rewrites[member] = winner
    return rewrites, external_winners


def _choose_alias_winner(
    group: tuple[LogicalId, ...],
    node_owner: Mapping[LogicalId, tuple[int, str]],
    priority_rank: Mapping[str, int],
    existing_ids: set[LogicalId],
) -> LogicalId | None:
    committed = [member for member in group if member in existing_ids]
    if len(committed) > 1:
        raise ValueError(f"multiple alias group members already committed: {committed}")
    present = [member for member in group if member in node_owner]
    if not present:
        return None
    if committed:
        return committed[0]
    fallback = len(priority_rank)
    return min(
        present,
        key=lambda item: (
            priority_rank.get(node_owner[item][1], fallback),
            node_owner[item][0],
            node_owner[item][1],
            item,
        ),
    )


def _rewrite_node_deps(
    node: SeedNode,
    rewrites: Mapping[LogicalId, LogicalId],
) -> SeedNode:
    if node.lean is None or not node.lean.dependencies:
        return node
    mapped = tuple(sorted({rewrites.get(dep, dep) for dep in node.lean.dependencies}))
    if node.logical_id in mapped:
        raise ValueError(f"alias rewrite created self-dependency on {node.logical_id!r}")
    if mapped == node.lean.dependencies:
        return node
    new_lean = SeedLeanSpec(
        toolchain=node.lean.toolchain,
        role=node.lean.role,
        entrypoint=node.lean.entrypoint,
        declaration=node.lean.declaration,
        dependencies=mapped,
    )
    return node.model_copy(update={"lean": new_lean})


def _rewrite_packs(
    packs: Sequence[SeedPack],
    rewrites: Mapping[LogicalId, LogicalId],
) -> tuple[SeedPack, ...]:
    result: list[SeedPack] = []
    for pack in packs:
        kept_nodes = tuple(
            _rewrite_node_deps(node, rewrites)
            for node in pack.nodes
            if node.logical_id not in rewrites
        )
        seen_edges: set[tuple[LogicalId, LogicalId, SeedEdgeKind]] = set()
        rewritten_edges: list[SeedEdge] = []
        for edge in pack.edges:
            from_id = rewrites.get(edge.from_id, edge.from_id)
            to_id = rewrites.get(edge.to_id, edge.to_id)
            key = (from_id, to_id, edge.kind)
            if from_id == to_id or key in seen_edges:
                continue
            seen_edges.add(key)
            rewritten_edges.append(SeedEdge(from_id=from_id, to_id=to_id, kind=edge.kind))
        result.append(
            SeedPack(manifest=pack.manifest, nodes=kept_nodes, edges=tuple(rewritten_edges))
        )
    return tuple(result)


def _apply_one_pack(
    pack: SeedPack,
    target: SeedTarget,
    resolved: dict[LogicalId, Ref],
    existing_edges: set[tuple[Ref, Ref, SeedEdgeKind]],
) -> list[SubmitCommitted]:
    pack_id = pack.manifest.pack_id
    commits: list[SubmitCommitted] = []
    pending_nodes = [node for node in pack.nodes if node.logical_id not in resolved]
    for wave in _node_dependency_waves(pending_nodes):
        for node_chunk in _chunk_nodes(wave):
            commits.append(_submit_and_record(pack_id, node_chunk, (), target, resolved))

    seen_edges = set(existing_edges)
    pending_edges: list[SeedEdge] = []
    for edge in pack.edges:
        key = (resolved[edge.from_id], resolved[edge.to_id], edge.kind)
        if key in seen_edges:
            continue
        seen_edges.add(key)
        pending_edges.append(edge)
    for edge_chunk in _chunk_edges(pending_edges):
        commit = _submit_and_record(pack_id, (), edge_chunk, target, resolved)
        existing_edges.update(
            (resolved[edge.from_id], resolved[edge.to_id], edge.kind) for edge in edge_chunk
        )
        commits.append(commit)
    return commits


def _node_dependency_waves(nodes: Sequence[SeedNode]) -> list[tuple[SeedNode, ...]]:
    """Groups pending nodes into topological waves so Lean deps commit before dependents."""
    by_id = {node.logical_id: node for node in nodes}
    sorter: TopologicalSorter[LogicalId] = TopologicalSorter()
    for node in nodes:
        local_deps = (
            [dep for dep in node.lean.dependencies if dep in by_id] if node.lean is not None else []
        )
        sorter.add(node.logical_id, *local_deps)
    try:
        sorter.prepare()
    except CycleError as error:
        raise ValueError(f"lean dependency cycle in seed pack: {error}") from error
    waves: list[tuple[SeedNode, ...]] = []
    while sorter.is_active():
        ready = sorted(sorter.get_ready())
        waves.append(tuple(by_id[item] for item in ready))
        sorter.done(*ready)
    return waves


def _merge_resolved(
    resolved: dict[LogicalId, Ref],
    updates: Mapping[LogicalId, Ref],
    pack_id: str,
    context: str,
) -> None:
    for logical_id, new_ref in updates.items():
        if (old_ref := resolved.get(logical_id)) is not None and old_ref != new_ref:
            raise RuntimeError(
                f"target returned conflicting ref for {logical_id!r} in pack {pack_id!r} "
                f"({context}): {new_ref!r} != {old_ref!r}"
            )
    resolved.update(updates)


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
    _merge_resolved(resolved, result.node_refs, pack_id, f"tx {result.tx_hash}")
    return result


def _estimate_node_bytes(node: SeedNode) -> int:
    text_bytes = len(node.title.encode("utf-8")) + len(node.body.encode("utf-8"))
    files_bytes = sum(
        len(f.path.encode("utf-8")) + len(f.content.encode("utf-8")) for f in node.files
    )
    lean_bytes = len(json.dumps(node.lean.model_dump()).encode("utf-8")) if node.lean else 0
    return text_bytes + files_bytes + lean_bytes + _ESTIMATED_NODE_OVERHEAD_BYTES


def _chunk_nodes(nodes: Sequence[SeedNode]) -> list[tuple[SeedNode, ...]]:
    chunks: list[tuple[SeedNode, ...]] = []
    current: list[SeedNode] = []
    current_bytes = 0
    for node in nodes:
        estimated = _estimate_node_bytes(node)
        worst_case = 2 * estimated
        if worst_case > _MAX_SINGLE_NODE_ENCODED_BYTES:
            raise ValueError(
                f"seed node {node.logical_id!r} worst-case encoded size ({worst_case} bytes) "
                f"exceeds {_MAX_SINGLE_NODE_ENCODED_BYTES} bytes"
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


def _validate_unique_nodes(packs: Sequence[SeedPack]) -> dict[LogicalId, SeedNode]:
    owners: dict[LogicalId, str] = {}
    nodes_by_id: dict[LogicalId, SeedNode] = {}
    for pack_id, node in ((pack.manifest.pack_id, node) for pack in packs for node in pack.nodes):
        if (existing_owner := owners.get(node.logical_id)) is not None:
            raise ValueError(
                f"duplicate logical_id {node.logical_id!r} in packs "
                f"{existing_owner!r} and {pack_id!r}"
            )
        owners[node.logical_id] = pack_id
        nodes_by_id[node.logical_id] = node
    return nodes_by_id


def _validate_availability(
    packs: Sequence[SeedPack],
    resolved: Mapping[LogicalId, Ref],
) -> None:
    available = set(resolved)
    for pack in packs:
        pack_id = pack.manifest.pack_id
        available.update(node.logical_id for node in pack.nodes)
        missing_deps = [
            dep
            for node in pack.nodes
            if node.lean is not None
            for dep in node.lean.dependencies
            if dep not in available
        ]
        if missing_deps:
            raise ValueError(
                f"pack {pack_id!r} references unresolved lean.dependencies "
                f"before they are available: {list(dict.fromkeys(missing_deps))}"
            )
        missing_edges = [
            ref for edge in pack.edges for ref in (edge.from_id, edge.to_id) if ref not in available
        ]
        if missing_edges:
            raise ValueError(
                f"pack {pack_id!r} references unresolved edge endpoints "
                f"before they are available: {list(dict.fromkeys(missing_edges))}"
            )


def _validate_edge_rule(
    edge: SeedEdge,
    pack_id: str,
    nodes_by_id: Mapping[LogicalId, SeedNode],
    external_ids: frozenset[LogicalId],
) -> None:
    for endpoint in (edge.from_id, edge.to_id):
        if endpoint not in nodes_by_id and endpoint not in external_ids:
            raise ValueError(
                f"dangling edge {edge.from_id!r} -> {edge.to_id!r} in pack {pack_id!r}"
            )
    if edge.from_id in external_ids or edge.to_id in external_ids:
        return
    src_kind = nodes_by_id[edge.from_id].kind
    dst_kind = nodes_by_id[edge.to_id].kind
    if edge.kind == "subarea_of" and (
        src_kind != "mathematical_area" or dst_kind != "mathematical_area"
    ):
        raise ValueError(
            f"subarea_of edge {edge.from_id!r} -> {edge.to_id!r} in pack {pack_id!r} "
            f"requires mathematical_area endpoints, got {src_kind!r} -> {dst_kind!r}"
        )
    if edge.kind == "about" and (
        src_kind not in _ABOUT_SOURCE_KINDS or dst_kind not in _ABOUT_TARGET_KINDS
    ):
        raise ValueError(
            f"about edge {edge.from_id!r} -> {edge.to_id!r} in pack {pack_id!r} "
            f"got invalid endpoint kinds {src_kind!r} -> {dst_kind!r}"
        )


def _validate_lean_dependencies(
    nodes_by_id: Mapping[LogicalId, SeedNode],
    external_ids: frozenset[LogicalId],
) -> None:
    dep_sorter: TopologicalSorter[LogicalId] = TopologicalSorter()
    for node in nodes_by_id.values():
        if node.lean is None:
            continue
        for dep in node.lean.dependencies:
            if dep in external_ids:
                continue
            target = nodes_by_id.get(dep)
            if target is None:
                raise ValueError(f"dangling lean dependency {dep!r} from {node.logical_id!r}")
            if target.kind != "definition" or target.lean is None:
                raise ValueError(
                    f"lean dependency {dep!r} from {node.logical_id!r} "
                    "must reference a definition node"
                )
            if target.lean.toolchain != node.lean.toolchain:
                raise ValueError(
                    f"toolchain mismatch between {node.logical_id!r} ({node.lean.toolchain!r}) "
                    f"and dependency {dep!r} ({target.lean.toolchain!r})"
                )
            dep_sorter.add(node.logical_id, dep)
    try:
        dep_sorter.prepare()
    except CycleError as error:
        raise ValueError(f"lean dependency cycle in seed packs: {error}") from error
    _validate_lean_path_closures(nodes_by_id)


def _merge_path_map(
    target: dict[str, LogicalId],
    source: Mapping[str, LogicalId],
    node_id: LogicalId,
) -> None:
    for folded, owner in source.items():
        if (prev := target.get(folded)) is not None and prev != owner:
            raise ValueError(
                f"Lean file path collision {folded!r} across dependencies of "
                f"{node_id!r}: {prev!r} vs {owner!r}"
            )
        target[folded] = owner


def _add_node_own_paths(target: dict[str, LogicalId], node: SeedNode) -> None:
    for source_file in node.files:
        if not source_file.path.endswith(".lean"):
            continue
        folded = unicodedata.normalize("NFC", source_file.path).casefold()
        if (prev := target.get(folded)) is not None and prev != node.logical_id:
            raise ValueError(
                f"Lean file path collision {source_file.path!r} between "
                f"{node.logical_id!r} and {prev!r}"
            )
        target[folded] = node.logical_id


def _validate_lean_path_closures(nodes_by_id: Mapping[LogicalId, SeedNode]) -> None:
    closure_paths: dict[LogicalId, dict[str, LogicalId]] = {}

    def _collect(node_id: LogicalId) -> dict[str, LogicalId]:
        if (cached := closure_paths.get(node_id)) is not None:
            return cached
        node = nodes_by_id[node_id]
        merged: dict[str, LogicalId] = {}
        deps = node.lean.dependencies if node.lean is not None else ()
        for dep in deps:
            if dep in nodes_by_id:
                _merge_path_map(merged, _collect(dep), node_id)
        _add_node_own_paths(merged, node)
        closure_paths[node_id] = merged
        return merged

    for node_id, node in nodes_by_id.items():
        if node.lean is not None:
            _collect(node_id)


def _validate_pack_closure(
    packs: Sequence[SeedPack],
    *,
    external_ids: Collection[LogicalId] = (),
) -> None:
    nodes_by_id = _validate_unique_nodes(packs)
    external_set = frozenset(external_ids)
    subarea_sorter: TopologicalSorter[LogicalId] = TopologicalSorter()
    for pack_id, edge in ((pack.manifest.pack_id, edge) for pack in packs for edge in pack.edges):
        _validate_edge_rule(edge, pack_id, nodes_by_id, external_set)
        if edge.kind == "subarea_of":
            subarea_sorter.add(edge.from_id, edge.to_id)
    try:
        subarea_sorter.prepare()
    except CycleError as error:
        raise ValueError(f"subarea_of cycle in seed packs: {error}") from error
    _validate_lean_dependencies(nodes_by_id, external_set)


def _non_empty_lines(path: Path) -> list[str]:
    if not path.exists():
        return []
    return [line for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
