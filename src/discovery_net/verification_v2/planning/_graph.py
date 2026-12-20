"""Pure context-intrinsic structural DAG resolver and transactional Unit of Work.

Implements Phase 1 of ``Plan.extend`` over an immutable ``VerificationContext``:
edge-role checks, toolchain uniformity, cycle detection, persistent radix-trie
scope composition, external import resolution, dual-metered premise merging,
and atomic staging deltas.

This module knows nothing about caller ``Observation`` records, ``Checked`` /
``Rejected`` verdicts, or ``PlanningFailure`` formatting, and never mutates
``Plan`` caches directly. Callers commit or discard the returned ``GraphDelta``.
"""

from bisect import bisect_left
from contextlib import ExitStack
from dataclasses import dataclass, field
from typing import Final

from ..budget import Budget
from ..models import Artifact, Axiom, Claim, Definition, Proof, Ref, Refutation, Source
from . import _modules
from ._intrinsic import (
    IntrinsicCause,
    IntrinsicError,
    IntrinsicOk,
    IntrinsicResult,
    artifact_edges,
    compute_intrinsic,
)
from ._modules import ModuleError, ModuleLayout, ScopeHandle

_NODE_LIVE_BYTES: Final[int] = 256


@dataclass(frozen=True, slots=True)
class PlannedJob:
    """A structurally validated artifact ready for local checking.

    Attributes:
        artifact: Original immutable artifact record.
        compilation_order: Artifact source files ordered by intra-artifact imports.
        premises: Effective assumptions required by this artifact, including inherited ones.
    """

    artifact: Artifact
    compilation_order: tuple[Source, ...]
    premises: tuple[Ref, ...]


@dataclass(frozen=True, slots=True)
class DagMissing:
    """Memoized context-intrinsic summary for a node with a missing prerequisite."""

    culprit: Ref
    scope: ScopeHandle
    premises: tuple[Ref, ...]
    toolchain: str
    closure_size: int


@dataclass(frozen=True, slots=True)
class DagInvalid:
    """Memoized context-intrinsic structural validation error."""

    culprit: Ref
    cause: IntrinsicCause


type DagMemo = DagMissing | DagInvalid


@dataclass(frozen=True, slots=True)
class CommittedNode:
    """Structurally complete, validated node retained in ``Plan._committed``."""

    job: PlannedJob
    scope: ScopeHandle
    children: tuple[Ref, ...]
    closure_size: int

    @property
    def premises(self) -> tuple[Ref, ...]:
        """Returns the effective premises of this committed job."""
        return self.job.premises

    @property
    def toolchain(self) -> str:
        """Returns the toolchain identifier of this committed job."""
        return self.job.artifact.toolchain


@dataclass(frozen=True, slots=True)
class PlanCaches:
    """Shared view of ``Plan``'s immutable context tables and persistent memo caches."""

    by_ref: dict[Ref, Artifact]
    layout: ModuleLayout
    intrinsic: dict[Ref, IntrinsicResult]
    dag_memo: dict[Ref, DagMemo]
    committed: dict[Ref, CommittedNode]


@dataclass(slots=True)
class GraphDelta:
    """Uncommitted transactional delta staged by one Phase 1 structural resolve."""

    intrinsic: dict[Ref, IntrinsicResult] = field(default_factory=dict)
    dag_memo: dict[Ref, DagMemo] = field(default_factory=dict)
    committed: dict[Ref, CommittedNode] = field(default_factory=dict)
    boundary_committed: dict[Ref, None] = field(default_factory=dict)

    def commit_dag(self, caches: PlanCaches, budget: Budget) -> None:
        """Atomically commits intrinsic and DAG-memo updates after checking ``budget``."""
        budget.check()
        caches.intrinsic.update(self.intrinsic)
        caches.dag_memo.update(self.dag_memo)

    def commit_complete(self, caches: PlanCaches, budget: Budget) -> None:
        """Atomically commits intrinsic and complete-node updates after checking ``budget``."""
        budget.check()
        caches.intrinsic.update(self.intrinsic)
        caches.committed.update(self.committed)


@dataclass(frozen=True, slots=True)
class CompleteOutcome:
    """Phase 1 outcome when ``root`` and all prerequisites are structurally complete."""

    delta: GraphDelta


@dataclass(frozen=True, slots=True)
class MissingOutcome:
    """Phase 1 outcome when ``root`` is structurally valid but misses a prerequisite."""

    missing: DagMissing
    delta: GraphDelta


@dataclass(frozen=True, slots=True)
class InvalidOutcome:
    """Phase 1 outcome when ``root`` or a reachable prerequisite is structurally invalid."""

    culprit: Ref
    cause: IntrinsicCause
    delta: GraphDelta


type ResolveOutcome = CompleteOutcome | MissingOutcome | InvalidOutcome


@dataclass(slots=True)
class _Frame:
    artifact: Artifact
    intrinsic: IntrinsicOk
    index: int = 0


def _valid_dep_role(artifact: Artifact, target_art: Artifact) -> bool:
    if isinstance(artifact, Proof | Refutation):
        return isinstance(target_art, Definition | Proof)
    return isinstance(target_art, Definition)


def _valid_target_role(artifact: Artifact, target_art: Artifact) -> bool:
    if isinstance(artifact, Refutation):
        return isinstance(target_art, Claim | Axiom)
    return isinstance(target_art, Claim)


def _check_edge_roles(
    artifact: Artifact,
    by_ref: dict[Ref, Artifact],
) -> bool:
    deps, assumps, target = artifact_edges(artifact)
    for dep in deps:
        target_art = by_ref.get(dep)
        if target_art is not None and not _valid_dep_role(artifact, target_art):
            return False
    for assump in assumps:
        target_art = by_ref.get(assump)
        if target_art is not None and not isinstance(target_art, Claim | Axiom):
            return False
    if target is None:
        return True
    target_art = by_ref.get(target)
    return target_art is None or _valid_target_role(artifact, target_art)


def _merge_single_parent_premise(
    parent: tuple[Ref, ...],
    direct_ref: Ref,
    budget: Budget,
    live_stack: ExitStack,
) -> tuple[Ref, ...]:
    idx = bisect_left(parent, direct_ref)
    if idx < len(parent) and parent[idx] == direct_ref:
        budget.charge(1)
        return parent
    budget.charge(1 + len(parent))
    new_len = len(parent) + 1
    live_stack.enter_context(budget.reserve(40 + 8 * new_len))
    return (*parent[:idx], direct_ref, *parent[idx:])


def _merge_multi_premises(
    parents: list[tuple[Ref, ...]],
    direct: list[Ref],
    budget: Budget,
    live_stack: ExitStack,
) -> tuple[Ref, ...]:
    m_upper = sum(len(item) for item in parents) + len(direct)
    budget.charge(1 + m_upper)
    with budget.reserve(64 * m_upper + 256):
        merged: set[Ref] = set(direct)
        for item in parents:
            merged.update(item)
        size = len(merged)
        reused = next((item for item in parents if len(item) == size), None)
        if reused is not None:
            return reused
        result = tuple(sorted(merged))
    live_stack.enter_context(budget.reserve(40 + 8 * len(result)))
    return result


def _check_node_imports(
    intrinsic: IntrinsicOk,
    scope: ScopeHandle,
    layout: ModuleLayout,
    budget: Budget,
) -> bool:
    if intrinsic.has_reserved_external:
        return False
    if scope.open_imports:
        return True
    has_module = _modules.has_module
    for mod in intrinsic.external_needed:
        budget.charge(1)
        if not has_module(scope.imp_strict, layout, mod):
            return False
    return True


def _missing_culprit(edge: Ref, caches: PlanCaches, delta: GraphDelta) -> Ref | None:
    if edge not in caches.by_ref:
        return edge
    memo = delta.dag_memo.get(edge)
    if memo is None:
        memo = caches.dag_memo.get(edge)
    return memo.culprit if isinstance(memo, DagMissing) else None


def _min_missing_edge(
    intrinsic: IntrinsicOk,
    caches: PlanCaches,
    delta: GraphDelta,
) -> Ref | None:
    best: Ref | None = None
    for edge in intrinsic.all_edges:
        cand = _missing_culprit(edge, caches, delta)
        if cand is not None and (best is None or cand < best):
            best = cand
    return best


class _GraphResolver:
    """Iterative postorder structural DFS over immutable context caches."""

    __slots__ = ("_active_index", "_budget", "_caches", "_delta", "_live_stack", "_stack")

    def __init__(self, caches: PlanCaches, budget: Budget, live_stack: ExitStack) -> None:
        self._caches = caches
        self._budget = budget
        self._live_stack = live_stack
        self._delta = GraphDelta()
        self._stack: list[_Frame] = []
        self._active_index: dict[Ref, int] = {}

    def _get_intrinsic(self, ref: Ref, artifact: Artifact) -> IntrinsicResult:
        cached = self._caches.intrinsic.get(ref)
        if cached is not None:
            return cached
        pending = self._delta.intrinsic.get(ref)
        if pending is not None:
            return pending
        result = compute_intrinsic(ref, artifact, self._budget)
        self._delta.intrinsic[ref] = result
        return result

    def _resolved_child(self, ref: Ref) -> CommittedNode | DagMissing:
        committed = self._caches.committed.get(ref)
        if committed is not None:
            return committed
        pending = self._delta.committed.get(ref)
        if pending is not None:
            return pending
        memo = self._delta.dag_memo.get(ref)
        if memo is None:
            memo = self._caches.dag_memo[ref]
        if isinstance(memo, DagMissing):
            return memo
        raise AssertionError(f"unexpected invalid memo for resolved child {ref!r}")

    def _enter_node(self, ref: Ref) -> InvalidOutcome | None:
        if ref in self._caches.committed:
            self._delta.boundary_committed[ref] = None
            return None
        if ref in self._delta.committed or ref in self._delta.dag_memo:
            return None
        memo = self._caches.dag_memo.get(ref)
        if isinstance(memo, DagInvalid):
            self._budget.charge(1)
            return InvalidOutcome(memo.culprit, memo.cause, self._delta)
        if isinstance(memo, DagMissing):
            self._budget.charge(1)
            return None
        if ref in self._active_index:
            start = self._active_index[ref]
            culprit = min(frame.artifact.ref for frame in self._stack[start:])
            return InvalidOutcome(culprit, "cycle", self._delta)
        return self._push_unvisited(ref)

    def _push_unvisited(self, ref: Ref) -> InvalidOutcome | None:
        self._budget.charge(1)
        self._live_stack.enter_context(self._budget.reserve(_NODE_LIVE_BYTES))
        art = self._caches.by_ref[ref]
        intrinsic = self._get_intrinsic(ref, art)
        if isinstance(intrinsic, IntrinsicError):
            self._delta.dag_memo[ref] = DagInvalid(ref, intrinsic.cause)
            return InvalidOutcome(ref, intrinsic.cause, self._delta)
        if not _check_edge_roles(art, self._caches.by_ref):
            self._delta.dag_memo[ref] = DagInvalid(ref, "invalid_edge")
            return InvalidOutcome(ref, "invalid_edge", self._delta)
        self._active_index[ref] = len(self._stack)
        self._stack.append(_Frame(artifact=art, intrinsic=intrinsic))
        return None

    def _build_node_scope(self, artifact: Artifact, intrinsic: IntrinsicOk) -> ScopeHandle:
        layout = self._caches.layout
        by_ref = self._caches.by_ref
        merge_tries = _modules.merge_tries
        self_trie = _modules.build_self_trie(
            intrinsic.mod_to_folded, artifact.ref, layout, budget=self._budget
        )
        imp_strict = None
        open_imports = False
        deps, assumps, _ = artifact_edges(artifact)
        for edge in (*deps, *assumps):
            if edge not in by_ref:
                open_imports = True
                continue
            c_scope = self._resolved_child(edge).scope
            open_imports = open_imports or c_scope.open_imports
            imp_strict = merge_tries(imp_strict, c_scope.imp_full, layout.root_shift, self._budget)
        imp_full = merge_tries(imp_strict, self_trie, layout.root_shift, self._budget)
        return ScopeHandle(self_trie, imp_strict, imp_full, open_imports)

    def _check_comparison_scope(self, target: Ref | None, scope: ScopeHandle) -> None:
        if target is None or target not in self._caches.by_ref:
            return
        t_scope = self._resolved_child(target).scope
        shift = self._caches.layout.root_shift
        _modules.check_compatible(scope.imp_strict, t_scope.imp_full, shift, self._budget)
        _modules.check_compatible(scope.self_trie, t_scope.imp_strict, shift, self._budget)

    def _build_node_premises(self, artifact: Artifact) -> tuple[Ref, ...]:
        if not isinstance(artifact, Proof | Refutation):
            return ()
        by_ref = self._caches.by_ref
        parents: list[tuple[Ref, ...]] = []
        seen_ids: set[int] = set()
        for dep in artifact.dependencies:
            if dep not in by_ref:
                continue
            prem = self._resolved_child(dep).premises
            if prem and id(prem) not in seen_ids:
                seen_ids.add(id(prem))
                parents.append(prem)
        direct = [ref for ref in artifact.assumptions if ref in by_ref]
        if not parents and not direct:
            return ()
        if len(parents) == 1 and not direct:
            self._budget.charge(1)
            return parents[0]
        if len(parents) == 1 and len(direct) == 1:
            return _merge_single_parent_premise(
                parents[0], direct[0], self._budget, self._live_stack
            )
        return _merge_multi_premises(parents, direct, self._budget, self._live_stack)

    def _finish_frame(self, frame: _Frame) -> InvalidOutcome | None:
        artifact = frame.artifact
        ref = artifact.ref
        intrinsic = frame.intrinsic
        by_ref = self._caches.by_ref
        for edge in intrinsic.all_edges:
            if edge in by_ref and self._resolved_child(edge).toolchain != artifact.toolchain:
                self._delta.dag_memo[ref] = DagInvalid(ref, "invalid_edge")
                return InvalidOutcome(ref, "invalid_edge", self._delta)
        _, _, target = artifact_edges(artifact)
        try:
            scope = self._build_node_scope(artifact, intrinsic)
            self._check_comparison_scope(target, scope)
        except ModuleError as err:
            self._delta.dag_memo[ref] = DagInvalid(ref, err.cause)
            return InvalidOutcome(ref, err.cause, self._delta)
        if not _check_node_imports(intrinsic, scope, self._caches.layout, self._budget):
            self._delta.dag_memo[ref] = DagInvalid(ref, "unsupported_import")
            return InvalidOutcome(ref, "unsupported_import", self._delta)
        self._store_validated_node(frame, scope)
        return None

    def _store_validated_node(self, frame: _Frame, scope: ScopeHandle) -> None:
        artifact = frame.artifact
        ref = artifact.ref
        intrinsic = frame.intrinsic
        by_ref = self._caches.by_ref
        premises = self._build_node_premises(artifact)
        present_sizes = sum(
            self._resolved_child(edge).closure_size
            for edge in intrinsic.all_edges
            if edge in by_ref
        )
        closure_size = min(len(by_ref), 1 + present_sizes)
        min_missing = _min_missing_edge(intrinsic, self._caches, self._delta)
        if min_missing is not None:
            self._delta.dag_memo[ref] = DagMissing(
                min_missing, scope, premises, artifact.toolchain, closure_size
            )
            return
        job = PlannedJob(artifact, intrinsic.compilation_order, premises)
        self._delta.committed[ref] = CommittedNode(
            job=job,
            scope=scope,
            children=intrinsic.all_edges,
            closure_size=closure_size,
        )

    def _step_frame(self, frame: _Frame) -> InvalidOutcome | None:
        if frame.index < len(frame.intrinsic.all_edges):
            child = frame.intrinsic.all_edges[frame.index]
            frame.index += 1
            if child in self._caches.by_ref:
                return self._enter_node(child)
            return None
        self._stack.pop()
        del self._active_index[frame.artifact.ref]
        return self._finish_frame(frame)

    def run(self, root: Ref) -> ResolveOutcome:
        """Resolves structural validity and stages uncommitted updates for ``root``."""
        failure = self._enter_node(root)
        if failure is not None:
            return failure
        while self._stack:
            failure = self._step_frame(self._stack[-1])
            if failure is not None:
                return failure
        missing = self._delta.dag_memo.get(root)
        if missing is None:
            missing = self._caches.dag_memo.get(root)
        if isinstance(missing, DagMissing):
            return MissingOutcome(missing, self._delta)
        return CompleteOutcome(self._delta)


def resolve_graph(
    root: Ref,
    caches: PlanCaches,
    *,
    budget: Budget,
    live_stack: ExitStack,
) -> ResolveOutcome:
    """Runs Phase 1 pure structural DAG resolution for ``root`` without mutating ``caches``."""
    return _GraphResolver(caches, budget, live_stack).run(root)
