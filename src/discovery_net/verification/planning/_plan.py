"""Incremental dependency planner, observation overlay, and atomic commit facade.

Implements ``PlanningFailure`` and ``Plan`` (re-exporting ``PlannedJob`` from
``._graph``) over immutable ``VerificationContext`` graphs:

- Phase 0 validates caller ``Observation`` for ``root`` eagerly.
- Phase 1 (``._graph.resolve_graph``) resolves the pure context-intrinsic DAG
  into an uncommitted ``GraphDelta`` without inspecting observations.
- Phase 2 overlays caller observations (emission walk for complete graphs,
  bounded scan or flat edge walk for missing graphs) and enforces the 4-way
  asymmetric atomic commit policy.
"""

from collections.abc import Mapping
from contextlib import ExitStack
from dataclasses import dataclass
from enum import StrEnum
from typing import Final, Literal, assert_never

from ..budget import Budget
from ..models import (
    Artifact,
    Checked,
    LocalOutcome,
    Observation,
    Ref,
    Rejected,
    VerificationContext,
)
from ._graph import (
    CommittedNode,
    CompleteOutcome,
    DagMemo,
    GraphDelta,
    InvalidOutcome,
    MissingOutcome,
    PlanCaches,
    resolve_graph,
)
from ._graph import PlannedJob as PlannedJob
from ._intrinsic import IntrinsicOk, IntrinsicResult, index_artifacts, safe_raw_edges, valid_ref
from ._modules import MAX_REF_LEN, ModuleLayout

type FailureKind = Literal["missing", "invalid"]

_COMMITTED_CHARGE_BATCH: Final[int] = 32
_CLOSURE_NODE_BYTES: Final[int] = 128


@dataclass(frozen=True, slots=True)
class PlanningFailure:
    """Structural validation error or missing prerequisite found during planning.

    Attributes:
        culprit: Artifact identifier responsible for the failure.
        kind: Whether the culprit is missing from context or structurally invalid.
        cause: Machine-readable reason planning failed.
        known_premises: Validated premises discovered before planning stopped.
    """

    culprit: Ref
    kind: FailureKind
    cause: str
    known_premises: tuple[Ref, ...] = ()


class _ScanStatus(StrEnum):
    UNSCANNED = "unscanned"
    CLEAN = "clean"
    SUSPICIOUS = "suspicious"


class _ObservationIndex:
    """Per-call validated cache and bounded-scan policy over caller observations."""

    __slots__ = (
        "_budget",
        "_by_ref",
        "_cache",
        "_observed",
        "_scan_status",
        "min_rejected",
    )

    def __init__(
        self,
        observed: Mapping[Ref, Observation],
        by_ref: dict[Ref, Artifact],
        budget: Budget,
    ) -> None:
        self._observed = observed
        self._by_ref = by_ref
        self._budget = budget
        self._cache: dict[Ref, LocalOutcome | None] = {}
        self._scan_status = _ScanStatus.UNSCANNED
        self.min_rejected: Ref | None = None

    def lookup(self, ref: Ref) -> LocalOutcome | None:
        if ref in self._cache:
            return self._cache[ref]
        obs = self._observed.get(ref)
        if obs is None:
            self._cache[ref] = None
            return None
        if obs.ref != ref:
            raise ValueError("observation ref mismatch")
        outcome = obs.result
        self._cache[ref] = outcome
        if isinstance(outcome, Rejected):
            if self.min_rejected is None or ref < self.min_rejected:
                self.min_rejected = ref
            self._scan_status = _ScanStatus.SUSPICIOUS
        return outcome

    def _scan_once(self) -> None:
        self._scan_status = _ScanStatus.CLEAN
        by_ref = self._by_ref
        cache = self._cache
        observed = self._observed
        self._budget.charge(len(observed))
        for key in observed:
            if key in cache or len(key) > MAX_REF_LEN or key not in by_ref:
                continue
            obs = observed[key]
            if obs.ref != key or isinstance(obs.result, Rejected):
                self._scan_status = _ScanStatus.SUSPICIOUS
                return
            cache[key] = obs.result

    def can_skip_missing_walk(self, closure_size: int) -> bool:
        if self.min_rejected is not None:
            return False
        obs_len = len(self._observed)
        if obs_len == 0:
            return True
        if obs_len > closure_size:
            return False
        if self._scan_status is _ScanStatus.UNSCANNED:
            self._scan_once()
        return self._scan_status is _ScanStatus.CLEAN


def _push_committed_child(
    work: list[tuple[Ref, CommittedNode, int]],
    committed: dict[Ref, CommittedNode],
    seen: set[Ref],
) -> bool:
    curr, node, idx = work[-1]
    if idx >= len(node.children):
        return False
    work[-1] = (curr, node, idx + 1)
    nxt = node.children[idx]
    if nxt not in seen:
        seen.add(nxt)
        work.append((nxt, committed[nxt], 0))
    return True


def _emit_committed_from(
    start: Ref,
    committed: dict[Ref, CommittedNode],
    seen: set[Ref],
    obs_index: _ObservationIndex,
    budget: Budget,
) -> list[PlannedJob]:
    seen.add(start)
    work: list[tuple[Ref, CommittedNode, int]] = [(start, committed[start], 0)]
    emitted: list[PlannedJob] = []
    pending_charge = 0
    while work:
        if _push_committed_child(work, committed, seen):
            continue
        curr, node, _idx = work.pop()
        pending_charge += 1
        if pending_charge >= _COMMITTED_CHARGE_BATCH:
            budget.charge(pending_charge)
            pending_charge = 0
        if not isinstance(obs_index.lookup(curr), Checked):
            emitted.append(node.job)
    if pending_charge:
        budget.charge(pending_charge)
    return emitted


def _emit_committed_postorder(
    boundary: dict[Ref, None],
    committed: dict[Ref, CommittedNode],
    obs_index: _ObservationIndex,
    budget: Budget,
) -> list[PlannedJob]:
    emitted: list[PlannedJob] = []
    seen: set[Ref] = set()
    for start in boundary:
        if start not in seen:
            emitted.extend(_emit_committed_from(start, committed, seen, obs_index, budget))
    return emitted


def _present_children(ref: Ref, caches: PlanCaches, delta: GraphDelta) -> tuple[Ref, ...]:
    committed = caches.committed.get(ref)
    if committed is not None:
        return committed.children
    pending = delta.committed.get(ref)
    if pending is not None:
        return pending.children
    intr = delta.intrinsic.get(ref)
    if intr is None:
        intr = caches.intrinsic.get(ref)
    if isinstance(intr, IntrinsicOk):
        return intr.all_edges
    raise AssertionError(f"missing validated edges for present node {ref!r}")


def _enqueue_present(
    children: tuple[Ref, ...],
    by_ref: dict[Ref, Artifact],
    seen: set[Ref],
    work: list[Ref],
) -> None:
    for nxt in children:
        if nxt in by_ref and nxt not in seen:
            seen.add(nxt)
            work.append(nxt)


def _walk_missing_observations(
    root: Ref,
    caches: PlanCaches,
    delta: GraphDelta,
    obs_index: _ObservationIndex,
    budget: Budget,
) -> None:
    by_ref = caches.by_ref
    seen: set[Ref] = {root}
    work: list[Ref] = [root]
    pending_charge = 0
    while work:
        curr = work.pop()
        pending_charge += 1
        if pending_charge >= _COMMITTED_CHARGE_BATCH:
            budget.charge(pending_charge)
            pending_charge = 0
        obs_index.lookup(curr)
        _enqueue_present(_present_children(curr, caches, delta), by_ref, seen, work)
    if pending_charge:
        budget.charge(pending_charge)


def _collect_closure_neighbors(
    edges: tuple[Ref, ...],
    by_ref: dict[Ref, Artifact],
    visited: set[Ref],
    budget: Budget,
    live_stack: ExitStack,
) -> list[Ref]:
    added: list[Ref] = []
    for nxt in edges:
        budget.charge(1)
        if nxt in by_ref and nxt not in visited:
            live_stack.enter_context(budget.reserve(_CLOSURE_NODE_BYTES))
            visited.add(nxt)
            added.append(nxt)
    return added


class Plan:
    """Incremental dependency planner for one verification request.

    Validates edge roles, cycles, module scopes, source compilation order, and
    inherited premises across successive roots within a single context.
    Extensions commit atomically: a failed or interrupted call leaves previously
    committed jobs intact.
    """

    __slots__ = ("_by_ref", "_caches", "_committed", "_dag_memo", "_intrinsic", "_layout")

    def __init__(self, context: VerificationContext, *, budget: Budget) -> None:
        artifacts = context.artifacts
        budget.charge(1 + len(artifacts))
        with budget.reserve(256 * len(artifacts)):
            by_ref, total_files = index_artifacts(artifacts)
        if total_files:
            budget.charge(total_files)
        with budget.reserve(128 * total_files):
            layout = ModuleLayout.from_artifacts(artifacts, budget=budget)
        self._by_ref: dict[Ref, Artifact] = by_ref
        self._layout: ModuleLayout = layout
        self._intrinsic: dict[Ref, IntrinsicResult] = {}
        self._dag_memo: dict[Ref, DagMemo] = {}
        self._committed: dict[Ref, CommittedNode] = {}
        self._caches: PlanCaches = PlanCaches(
            by_ref=self._by_ref,
            layout=self._layout,
            intrinsic=self._intrinsic,
            dag_memo=self._dag_memo,
            committed=self._committed,
        )

    def required_closure(self, roots: frozenset[Ref], *, budget: Budget) -> frozenset[Ref]:
        """Returns all present mandatory prerequisites reachable from ``roots``.

        Raises:
            ValueError: If any element of ``roots`` is not a valid ``Ref``.
            BudgetExceeded: If ``budget`` is exhausted while traversing the graph.
        """
        budget.charge(1 + len(roots))
        for ref in roots:
            if not valid_ref(ref):
                raise ValueError("invalid root ref")
        visited: set[Ref] = {ref for ref in roots if ref in self._by_ref}
        stack = list(visited)
        with ExitStack() as live_stack:
            if stack:
                live_stack.enter_context(budget.reserve(_CLOSURE_NODE_BYTES * len(stack)))
            while stack:
                curr = stack.pop()
                budget.charge(1)
                edges = safe_raw_edges(self._by_ref[curr])
                stack.extend(
                    _collect_closure_neighbors(edges, self._by_ref, visited, budget, live_stack)
                )
        return frozenset(visited)

    def _finalize_missing(
        self,
        root: Ref,
        outcome: MissingOutcome,
        obs_index: _ObservationIndex,
        budget: Budget,
    ) -> PlanningFailure:
        dm = outcome.missing
        if not obs_index.can_skip_missing_walk(dm.closure_size):
            _walk_missing_observations(root, self._caches, outcome.delta, obs_index, budget)
        if obs_index.min_rejected is not None:
            return PlanningFailure(obs_index.min_rejected, "invalid", "rejected_input", ())
        outcome.delta.commit_dag(self._caches, budget)
        return PlanningFailure(dm.culprit, "missing", "missing_input", dm.premises)

    def _finalize_complete(
        self,
        delta: GraphDelta,
        obs_index: _ObservationIndex,
        budget: Budget,
    ) -> tuple[PlannedJob, ...] | PlanningFailure:
        emitted = _emit_committed_postorder(
            delta.boundary_committed, self._committed, obs_index, budget
        )
        for ref, node in delta.committed.items():
            if not isinstance(obs_index.lookup(ref), Checked):
                emitted.append(node.job)
        if obs_index.min_rejected is not None:
            return PlanningFailure(obs_index.min_rejected, "invalid", "rejected_input", ())
        delta.commit_complete(self._caches, budget)
        return tuple(emitted)

    def extend(
        self,
        root: Ref,
        observed: Mapping[Ref, Observation],
        *,
        budget: Budget,
    ) -> tuple[PlannedJob, ...] | PlanningFailure:
        """Plans unchecked prerequisites for ``root`` in dependency order.

        Returns newly planned jobs ready for checking, or a ``PlanningFailure``
        preserving any known premises if a prerequisite is missing or invalid.

        Raises:
            ValueError: If ``root`` is not a valid ``Ref`` or an inspected
                observation mismatches its key.
            BudgetExceeded: If ``budget`` is exhausted during planning.
        """
        if not valid_ref(root):
            raise ValueError("invalid root ref")
        budget.charge(1)
        if root not in self._by_ref:
            return PlanningFailure(root, "missing", "missing_input", ())
        obs_index = _ObservationIndex(observed, self._by_ref, budget)
        obs_index.lookup(root)
        with ExitStack() as live_stack:
            outcome = resolve_graph(root, self._caches, budget=budget, live_stack=live_stack)
            match outcome:
                case InvalidOutcome(culprit=culprit, cause=cause, delta=delta):
                    delta.commit_dag(self._caches, budget)
                    return PlanningFailure(culprit, "invalid", cause, ())
                case MissingOutcome():
                    return self._finalize_missing(root, outcome, obs_index, budget)
                case CompleteOutcome(delta=delta):
                    return self._finalize_complete(delta, obs_index, budget)
                case _:
                    assert_never(outcome)
