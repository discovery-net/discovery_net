"""Pure immutable snapshot normalization and iterative O(V + E) verification planner."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from enum import Enum, auto
from types import MappingProxyType
from typing import Final

from discovery_net.knowledge_graph import (
    RESERVED_LEAN_ROOT_MODULES,
    ArtifactRef,
    Contribution,
    LeanRole,
    LeanSpec,
    validate_lean_module_path,
)
from discovery_net.verification.certificates import (
    ContributionSource,
    FailureKind,
    PipelineCounters,
    ResourcePolicy,
    UnverifiableError,
    VerificationFailure,
    contribution_evidence_digest,
)

_ALLOWED_DEPENDENCY_ROLES: Final[frozenset[LeanRole]] = frozenset(
    {LeanRole.CONTEXT, LeanRole.PROOF}
)
_BASE_RESERVED_ROOTS: Final[frozenset[str]] = frozenset(
    root.casefold() for root in RESERVED_LEAN_ROOT_MODULES
)
_DEFAULT_POLICY: Final = ResourcePolicy()


class _VisitState(Enum):
    UNVISITED = auto()
    VISITING = auto()
    VISITED = auto()


class _FramePhase(Enum):
    ENTER = auto()
    EXIT = auto()


@dataclass(frozen=True, slots=True, kw_only=True)
class VerificationSnapshot:
    """Coherent immutable contribution view with pre-indexed witness lookup."""

    contributions: Mapping[ArtifactRef, Contribution]
    ordered_refs: tuple[ArtifactRef, ...]
    witnesses_by_target: Mapping[ArtifactRef, tuple[ArtifactRef, ...]]
    snapshot_digest: str

    def get(self, reference: ArtifactRef) -> Contribution | None:
        """Return the contribution identified by `reference`, if present."""
        return self.contributions.get(reference)

    def all_contributions(self) -> tuple[tuple[ArtifactRef, Contribution], ...]:
        """Return all contributions in deterministic snapshot order."""
        return tuple((ref, self.contributions[ref]) for ref in self.ordered_refs)

    def witnesses_for(self, target_ref: ArtifactRef) -> tuple[ArtifactRef, ...]:
        """Return all Lean contributions declaring `target == target_ref` in snapshot order."""
        return self.witnesses_by_target.get(target_ref, ())


def normalize_snapshot(source: ContributionSource) -> VerificationSnapshot:
    """Normalize any supported `ContributionSource` into one coherent immutable snapshot."""
    if isinstance(source, VerificationSnapshot):
        return source
    ordered_pairs = _extract_ordered_contributions(source)
    contributions: dict[ArtifactRef, Contribution] = {}
    ordered_refs: list[ArtifactRef] = []
    witnesses: dict[ArtifactRef, list[ArtifactRef]] = {}
    digest_items: list[list[str]] = []
    for ref, contribution in ordered_pairs:
        if ref in contributions:
            continue
        contributions[ref] = contribution
        ordered_refs.append(ref)
        spec = contribution.lean
        digest_items.append(
            [
                ref,
                contribution_evidence_digest(contribution)
                if spec is not None
                else contribution.kind.value,
            ]
        )
        if spec is not None and spec.target is not None:
            witnesses.setdefault(spec.target, []).append(ref)
    frozen_witnesses = MappingProxyType({ref: tuple(refs) for ref, refs in witnesses.items()})
    snapshot_digest = hashlib.sha256(
        json.dumps(digest_items, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return VerificationSnapshot(
        contributions=MappingProxyType(contributions),
        ordered_refs=tuple(ordered_refs),
        witnesses_by_target=frozen_witnesses,
        snapshot_digest=snapshot_digest,
    )


def _extract_ordered_contributions(
    source: ContributionSource,
) -> tuple[tuple[ArtifactRef, Contribution], ...]:
    if isinstance(source, Mapping):
        return tuple(sorted(source.items(), key=lambda item: item[0]))
    if hasattr(source, "all_contributions"):
        return source.all_contributions()
    if hasattr(source, "contributions"):
        return tuple(
            (item.artifact_ref, item.artifact)
            for item in source.contributions()
            if isinstance(item.artifact, Contribution)
        )
    raise TypeError(f"unsupported contribution source type: {type(source).__name__}")


@dataclass(frozen=True, slots=True, kw_only=True)
class PlannedNode:
    """Validated dependency-closure record for one Lean contribution."""

    artifact_ref: ArtifactRef
    contribution: Contribution
    spec: LeanSpec
    dependencies: tuple[ArtifactRef, ...]
    assumptions: tuple[ArtifactRef, ...]
    target: ArtifactRef | None
    self_modules: frozenset[str]
    entrypoint_module: str
    root_segments: frozenset[str]
    dep_module_owners: Mapping[str, tuple[str, ArtifactRef]]
    import_module_owners: Mapping[str, tuple[str, ArtifactRef]]
    transitive_assumptions: tuple[ArtifactRef, ...]
    assumption_decl_names: frozenset[str]


@dataclass(slots=True)
class _PlanDelta:
    nodes: dict[ArtifactRef, PlannedNode]
    order: list[ArtifactRef]
    visit_states: dict[ArtifactRef, _VisitState]
    lean_files: int = 0
    source_bytes: int = 0


@dataclass(frozen=True, slots=True, kw_only=True)
class _TraversalContext:
    snapshot: VerificationSnapshot
    expected_toolchain: str
    existing_nodes: Mapping[ArtifactRef, PlannedNode]
    policy: ResourcePolicy
    base_nodes: int
    base_files: int
    base_bytes: int
    reserved_roots: frozenset[str]
    counters: PipelineCounters | None


class VerificationPlan:
    """Monotonic dependency-ordered verification plan supporting atomic O(ΔV + ΔE) extension."""

    __slots__ = (
        "_lean_file_count",
        "_nodes",
        "_root_ref",
        "_root_segments",
        "_snapshot",
        "_source_bytes",
        "_toolchain",
        "_topo_order",
    )

    def __init__(
        self,
        *,
        snapshot: VerificationSnapshot,
        root_ref: ArtifactRef,
        toolchain: str,
        delta: _PlanDelta,
    ) -> None:
        self._snapshot = snapshot
        self._root_ref = root_ref
        self._toolchain = toolchain
        self._nodes: dict[ArtifactRef, PlannedNode] = dict(delta.nodes)
        self._topo_order: list[ArtifactRef] = list(delta.order)
        self._lean_file_count = delta.lean_files
        self._source_bytes = delta.source_bytes
        segments: set[str] = set()
        for node in delta.nodes.values():
            segments.update(node.root_segments)
        self._root_segments = segments

    @property
    def root_ref(self) -> ArtifactRef:
        """Return the root artifact reference originally planned."""
        return self._root_ref

    @property
    def toolchain(self) -> str:
        """Return the pinned Lean toolchain string shared across the planned closure."""
        return self._toolchain

    @property
    def nodes(self) -> Mapping[ArtifactRef, PlannedNode]:
        """Return a read-only view of all validated planned nodes."""
        return MappingProxyType(self._nodes)

    @property
    def topo_order(self) -> tuple[ArtifactRef, ...]:
        """Return all planned artifact references in dependency-first topological order."""
        return tuple(self._topo_order)

    def node(self, reference: ArtifactRef) -> PlannedNode:
        """Return the validated `PlannedNode` for `reference`."""
        return self._nodes[reference]

    def check_reserved_roots(self, reserved_roots: frozenset[str]) -> None:
        """Verify no planned module collides with `reserved_roots` (case-insensitively)."""
        if not reserved_roots:
            return
        folded = frozenset(root.casefold() for root in reserved_roots)
        if not (self._root_segments & folded):
            return
        for node in self._nodes.values():
            _reject_reserved_roots(node.self_modules, folded)

    def extend(
        self,
        candidate_ref: ArtifactRef,
        *,
        policy: ResourcePolicy = _DEFAULT_POLICY,
        reserved_roots: frozenset[str] = frozenset(),
        counters: PipelineCounters | None = None,
    ) -> tuple[ArtifactRef, ...]:
        """Validate and atomically merge `candidate_ref`'s closure in O(ΔV + ΔE).

        On any `VerificationFailure` or `CLOSURE_LIMIT`, this plan remains unmodified.
        Returns the newly added artifact references in dependency-first topological order.
        """
        if candidate_ref in self._nodes:
            return ()
        delta = _PlanDelta(nodes={}, order=[], visit_states={})
        ctx = _TraversalContext(
            snapshot=self._snapshot,
            expected_toolchain=self._toolchain,
            existing_nodes=self._nodes,
            policy=policy,
            base_nodes=len(self._nodes),
            base_files=self._lean_file_count,
            base_bytes=self._source_bytes,
            reserved_roots=_combined_reserved_roots(reserved_roots),
            counters=counters,
        )
        _traverse_into_delta(candidate_ref, ctx, delta)
        self._nodes.update(delta.nodes)
        self._topo_order.extend(delta.order)
        self._lean_file_count += delta.lean_files
        self._source_bytes += delta.source_bytes
        for node in delta.nodes.values():
            self._root_segments.update(node.root_segments)
        return tuple(delta.order)


def plan_closure(
    snapshot: VerificationSnapshot,
    root_ref: ArtifactRef,
    *,
    policy: ResourcePolicy = _DEFAULT_POLICY,
    reserved_roots: frozenset[str] = frozenset(),
    counters: PipelineCounters | None = None,
) -> VerificationPlan:
    """Iteratively validate and topologically plan the required closure of `root_ref`."""
    root_contrib = _require_lean_contribution(snapshot, root_ref, role_label="target")
    assert root_contrib.lean is not None
    expected_toolchain = root_contrib.lean.toolchain
    delta = _PlanDelta(nodes={}, order=[], visit_states={})
    ctx = _TraversalContext(
        snapshot=snapshot,
        expected_toolchain=expected_toolchain,
        existing_nodes={},
        policy=policy,
        base_nodes=0,
        base_files=0,
        base_bytes=0,
        reserved_roots=_combined_reserved_roots(reserved_roots),
        counters=counters,
    )
    _traverse_into_delta(root_ref, ctx, delta)
    return VerificationPlan(
        snapshot=snapshot,
        root_ref=root_ref,
        toolchain=expected_toolchain,
        delta=delta,
    )


def _combined_reserved_roots(extra_reserved: frozenset[str]) -> frozenset[str]:
    if not extra_reserved:
        return _BASE_RESERVED_ROOTS
    return _BASE_RESERVED_ROOTS | frozenset(root.casefold() for root in extra_reserved)


def _traverse_into_delta(
    root_ref: ArtifactRef,
    ctx: _TraversalContext,
    delta: _PlanDelta,
) -> None:
    stack: list[tuple[ArtifactRef, _FramePhase]] = [(root_ref, _FramePhase.ENTER)]
    while stack:
        current_ref, phase = stack.pop()
        if phase is _FramePhase.EXIT:
            node = _finalize_planned_node(
                ctx.snapshot, current_ref, ctx.existing_nodes, delta.nodes
            )
            delta.nodes[current_ref] = node
            delta.visit_states[current_ref] = _VisitState.VISITED
            delta.order.append(current_ref)
            continue
        _enter_node(current_ref, ctx, delta, stack)


def _enter_node(
    current_ref: ArtifactRef,
    ctx: _TraversalContext,
    delta: _PlanDelta,
    stack: list[tuple[ArtifactRef, _FramePhase]],
) -> None:
    if current_ref in ctx.existing_nodes:
        return
    state = delta.visit_states.get(current_ref, _VisitState.UNVISITED)
    if state is _VisitState.VISITED:
        return
    if state is _VisitState.VISITING:
        raise VerificationFailure(f"cyclic Lean reference graph involving '{current_ref}'")
    contrib = _require_lean_contribution(ctx.snapshot, current_ref, role_label="referenced")
    assert contrib.lean is not None
    spec = contrib.lean
    if spec.toolchain != ctx.expected_toolchain:
        raise VerificationFailure(
            f"inconsistent Lean toolchains in closure: '{current_ref}' pins '{spec.toolchain}', "
            f"expected '{ctx.expected_toolchain}'"
        )
    if ctx.counters is not None:
        ctx.counters.closure_visits += 1
    _account_budget_and_validate_node(current_ref, contrib, ctx, delta)
    delta.visit_states[current_ref] = _VisitState.VISITING
    stack.append((current_ref, _FramePhase.EXIT))
    _push_children(spec, ctx.existing_nodes, delta.visit_states, stack)


def _account_budget_and_validate_node(
    current_ref: ArtifactRef,
    contrib: Contribution,
    ctx: _TraversalContext,
    delta: _PlanDelta,
) -> None:
    assert contrib.lean is not None
    lean_files = tuple(f for f in contrib.files if f.path.endswith(".lean"))
    file_count = len(lean_files)
    byte_count = sum(len(f.content.encode("utf-8")) for f in lean_files)
    if ctx.base_nodes + len(delta.visit_states) + 1 > ctx.policy.max_closure_nodes:
        raise UnverifiableError(
            f"closure node limit exceeded ({ctx.policy.max_closure_nodes})",
            failure_kind=FailureKind.CLOSURE_LIMIT,
        )
    if ctx.base_files + delta.lean_files + file_count > ctx.policy.max_closure_lean_files:
        raise UnverifiableError(
            f"closure Lean file limit exceeded ({ctx.policy.max_closure_lean_files})",
            failure_kind=FailureKind.CLOSURE_LIMIT,
        )
    if ctx.base_bytes + delta.source_bytes + byte_count > ctx.policy.max_closure_source_bytes:
        raise UnverifiableError(
            f"closure source byte limit exceeded ({ctx.policy.max_closure_source_bytes})",
            failure_kind=FailureKind.CLOSURE_LIMIT,
        )
    delta.lean_files += file_count
    delta.source_bytes += byte_count
    self_modules = _extract_self_modules(contrib)
    _reject_reserved_roots(self_modules, ctx.reserved_roots)
    _validate_outgoing_references(ctx.snapshot, current_ref, contrib.lean)


def _push_children(
    spec: LeanSpec,
    existing_nodes: Mapping[ArtifactRef, PlannedNode],
    visit_states: Mapping[ArtifactRef, _VisitState],
    stack: list[tuple[ArtifactRef, _FramePhase]],
) -> None:
    children: list[ArtifactRef] = [*spec.dependencies, *spec.assumptions]
    if spec.target is not None:
        children.append(spec.target)
    for child in reversed(children):
        if child in existing_nodes:
            continue
        child_state = visit_states.get(child, _VisitState.UNVISITED)
        if child_state is _VisitState.VISITING:
            raise VerificationFailure(f"cyclic Lean reference graph involving '{child}'")
        if child_state is _VisitState.UNVISITED:
            stack.append((child, _FramePhase.ENTER))


def _require_lean_contribution(
    snapshot: VerificationSnapshot,
    reference: ArtifactRef,
    *,
    role_label: str,
) -> Contribution:
    contribution = snapshot.get(reference)
    if contribution is None:
        raise VerificationFailure(f"missing {role_label} contribution '{reference}'")
    if contribution.lean is None:
        raise VerificationFailure(f"{role_label} contribution '{reference}' has no LeanSpec")
    return contribution


def _validate_outgoing_references(
    snapshot: VerificationSnapshot,
    source_ref: ArtifactRef,
    spec: LeanSpec,
) -> None:
    for dep_ref in spec.dependencies:
        if dep_ref == source_ref:
            raise VerificationFailure(f"self-referencing Lean dependency '{dep_ref}'")
        dep = _require_lean_contribution(snapshot, dep_ref, role_label="dependency")
        assert dep.lean is not None
        if dep.lean.role not in _ALLOWED_DEPENDENCY_ROLES:
            raise VerificationFailure(
                f"Lean dependency '{dep_ref}' has unsupported role '{dep.lean.role.value}'"
            )
    for assumption_ref in spec.assumptions:
        if assumption_ref == source_ref:
            raise VerificationFailure(f"self-referencing Lean assumption '{assumption_ref}'")
        assumption = _require_lean_contribution(snapshot, assumption_ref, role_label="assumption")
        assert assumption.lean is not None
        if assumption.lean.role is not LeanRole.STATEMENT or not assumption.lean.declaration:
            raise VerificationFailure(
                f"Lean assumption '{assumption_ref}' must be a Lean statement with a declaration"
            )
    if spec.target is not None:
        if spec.target == source_ref:
            raise VerificationFailure(f"self-referencing Lean target '{spec.target}'")
        target = _require_lean_contribution(snapshot, spec.target, role_label="target")
        assert target.lean is not None
        if target.lean.role is not LeanRole.STATEMENT or not target.lean.declaration:
            raise VerificationFailure(
                f"Lean target '{spec.target}' must be a Lean statement with a declaration"
            )


def _extract_self_modules(contribution: Contribution) -> frozenset[str]:
    assert contribution.lean is not None
    lean_files = tuple(f for f in contribution.files if f.path.endswith(".lean"))
    if not lean_files:
        raise VerificationFailure("Lean contribution contains no '.lean' source files")
    seen_folded: dict[str, str] = {}
    modules: list[str] = []
    for source_file in lean_files:
        module = _module_name_from_path(source_file.path)
        folded = module.casefold()
        if folded in seen_folded:
            raise VerificationFailure(
                f"case-insensitive Lean module collision: '{seen_folded[folded]}' vs '{module}'"
            )
        seen_folded[folded] = module
        modules.append(module)
    entrypoint_mod = _module_name_from_path(contribution.lean.entrypoint)
    if entrypoint_mod not in modules:
        raise VerificationFailure(
            f"entrypoint '{contribution.lean.entrypoint}' is missing from contribution files"
        )
    return frozenset(modules)


def _module_name_from_path(rel_path: str) -> str:
    try:
        validate_lean_module_path(rel_path)
    except ValueError as error:
        raise VerificationFailure(f"invalid Lean module path '{rel_path}': {error}") from error
    return rel_path[: -len(".lean")].replace("/", ".")


def _reject_reserved_roots(
    modules: frozenset[str],
    reserved_roots: frozenset[str],
) -> None:
    for module in sorted(modules):
        root_segment = module.partition(".")[0]
        if root_segment.casefold() in reserved_roots:
            raise VerificationFailure(
                f"Lean module '{module}' collides with reserved library root '{root_segment}'"
            )


def _finalize_planned_node(
    snapshot: VerificationSnapshot,
    current_ref: ArtifactRef,
    existing_nodes: Mapping[ArtifactRef, PlannedNode],
    delta_nodes: Mapping[ArtifactRef, PlannedNode],
) -> PlannedNode:
    contrib = snapshot.get(current_ref)
    assert contrib is not None and contrib.lean is not None
    spec = contrib.lean
    lookup = _node_lookup(existing_nodes, delta_nodes)
    dep_owners = _merge_dep_module_owners(spec, lookup)
    self_modules = _extract_self_modules(contrib)
    entrypoint_module = _module_name_from_path(spec.entrypoint)
    import_owners = _merge_self_into_import_owners(current_ref, self_modules, dep_owners)
    if spec.target is not None:
        _check_target_dep_conflicts(dep_owners, lookup(spec.target).dep_module_owners)
    transitive_assumptions, assumption_decl_names = _collect_transitive_assumptions(spec, lookup)
    return PlannedNode(
        artifact_ref=current_ref,
        contribution=contrib,
        spec=spec,
        dependencies=spec.dependencies,
        assumptions=spec.assumptions,
        target=spec.target,
        self_modules=self_modules,
        entrypoint_module=entrypoint_module,
        root_segments=frozenset(mod.partition(".")[0].casefold() for mod in self_modules),
        dep_module_owners=dep_owners,
        import_module_owners=import_owners,
        transitive_assumptions=transitive_assumptions,
        assumption_decl_names=assumption_decl_names,
    )


def _node_lookup(
    existing_nodes: Mapping[ArtifactRef, PlannedNode],
    delta_nodes: Mapping[ArtifactRef, PlannedNode],
) -> Callable[[ArtifactRef], PlannedNode]:
    def _get(ref: ArtifactRef) -> PlannedNode:
        node = existing_nodes.get(ref)
        return delta_nodes[ref] if node is None else node

    return _get


def _merge_dep_module_owners(
    spec: LeanSpec,
    lookup: Callable[[ArtifactRef], PlannedNode],
) -> Mapping[str, tuple[str, ArtifactRef]]:
    import_parents = (*spec.dependencies, *spec.assumptions)
    if not import_parents:
        return MappingProxyType({})
    if len(import_parents) == 1:
        return lookup(import_parents[0]).import_module_owners
    merged: dict[str, tuple[str, ArtifactRef]] = {}
    for parent_ref in import_parents:
        _merge_owner_map(merged, lookup(parent_ref).import_module_owners)
    return MappingProxyType(merged)


def _merge_owner_map(
    merged: dict[str, tuple[str, ArtifactRef]],
    incoming: Mapping[str, tuple[str, ArtifactRef]],
) -> None:
    for folded, (exact_mod, owner_ref) in incoming.items():
        existing = merged.get(folded)
        if existing is not None and existing[1] != owner_ref:
            raise VerificationFailure(
                f"Lean module path collision '{exact_mod}' "
                f"between '{existing[1]}' and '{owner_ref}'"
            )
        if existing is None:
            merged[folded] = (exact_mod, owner_ref)


def _merge_self_into_import_owners(
    current_ref: ArtifactRef,
    self_modules: frozenset[str],
    dep_owners: Mapping[str, tuple[str, ArtifactRef]],
) -> Mapping[str, tuple[str, ArtifactRef]]:
    merged = dict(dep_owners)
    for module in sorted(self_modules):
        folded = module.casefold()
        existing = merged.get(folded)
        if existing is not None and existing[1] != current_ref:
            raise VerificationFailure(
                f"Lean module path collision '{module}' between '{existing[1]}' and '{current_ref}'"
            )
        merged[folded] = (module, current_ref)
    return MappingProxyType(merged)


def _check_target_dep_conflicts(
    proof_dep_owners: Mapping[str, tuple[str, ArtifactRef]],
    target_dep_owners: Mapping[str, tuple[str, ArtifactRef]],
) -> None:
    for folded, (exact_mod, owner_ref) in proof_dep_owners.items():
        target_entry = target_dep_owners.get(folded)
        if target_entry is not None and target_entry[1] != owner_ref:
            raise VerificationFailure(
                f"Lean dependency module collision '{exact_mod}' between target and proof"
            )


def _collect_transitive_assumptions(
    spec: LeanSpec,
    lookup: Callable[[ArtifactRef], PlannedNode],
) -> tuple[tuple[ArtifactRef, ...], frozenset[str]]:
    assumptions: set[ArtifactRef] = set(spec.assumptions)
    decl_names: set[str] = set()
    for dep_ref in spec.dependencies:
        dep_node = lookup(dep_ref)
        assumptions.update(dep_node.transitive_assumptions)
        decl_names.update(dep_node.assumption_decl_names)
    for assumption_ref in spec.assumptions:
        assumption_node = lookup(assumption_ref)
        assumptions.update(assumption_node.transitive_assumptions)
        decl_names.update(assumption_node.assumption_decl_names)
        if assumption_node.spec.declaration is not None:
            decl_names.add(assumption_node.spec.declaration)
    return tuple(sorted(assumptions)), frozenset(decl_names)
