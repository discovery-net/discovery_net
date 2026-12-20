"""Incremental dependency planner, structural validator, and premise builder.

Implements ``PlannedJob``, ``PlanningFailure``, and ``Plan`` over immutable
``VerificationContext`` graphs with iterative postorder DFS, two-layer
context-intrinsic memoization, dual-metered premise merging, and atomic
transactional rollback.
"""

from bisect import bisect_left
from collections.abc import Mapping
from contextlib import ExitStack
from dataclasses import dataclass
from enum import StrEnum
from typing import Final, Literal

from ..budget import Budget
from ..models import (
    Artifact,
    Axiom,
    Checked,
    Claim,
    Definition,
    LocalOutcome,
    Observation,
    Proof,
    Ref,
    Refutation,
    Rejected,
    Source,
    VerificationContext,
)
from ._intrinsic import (
    IntrinsicError,
    IntrinsicOk,
    IntrinsicResult,
    artifact_edges,
    compute_intrinsic,
    index_artifacts,
    safe_raw_edges,
    valid_ref,
)
from ._modules import (
    MAX_REF_LEN,
    ModuleError,
    ModuleLayout,
    ScopeHandle,
    build_self_trie,
    check_compatible,
    has_module,
    merge_tries,
)

type FailureKind = Literal["missing", "invalid"]

_NODE_LIVE_BYTES: Final[int] = 256
_COMMITTED_CHARGE_BATCH: Final[int] = 32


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


class _Visit(StrEnum):
    VISITING = "visiting"
    DONE = "done"


@dataclass(frozen=True, slots=True)
class _DagMissing:
    culprit: Ref
    scope: ScopeHandle
    premises: tuple[Ref, ...]
    toolchain: str
    closure_size: int


@dataclass(frozen=True, slots=True)
class _DagInvalid:
    culprit: Ref
    cause: str


type _DagMemo = _DagMissing | _DagInvalid


@dataclass(frozen=True, slots=True)
class _CommittedNode:
    job: PlannedJob
    scope: ScopeHandle
    children: tuple[Ref, ...]
    toolchain: str
    closure_size: int


@dataclass(slots=True)
class _Frame:
    ref: Ref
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


def _validate_observation(ref: Ref, obs: Observation) -> LocalOutcome:
    if obs.ref != ref:
        raise ValueError("observation ref mismatch")
    return obs.result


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


class _ExtendRun:
    """Per-call transactional execution state for ``Plan.extend``."""

    __slots__ = (
        "active_index",
        "active_path",
        "boundary_committed",
        "boundary_seen",
        "budget",
        "live_stack",
        "local_missing",
        "obs_cache",
        "obs_has_suspicious",
        "obs_scan_done",
        "observed",
        "pending_committed",
        "pending_dag",
        "pending_intrinsic",
        "pending_order",
        "plan",
        "rejected_refs",
        "rejected_seen",
        "stack",
        "visit_state",
    )

    def __init__(
        self,
        plan: "Plan",
        observed: Mapping[Ref, Observation],
        budget: Budget,
        live_stack: ExitStack,
    ) -> None:
        self.plan = plan
        self.observed = observed
        self.budget = budget
        self.live_stack = live_stack
        self.pending_intrinsic: dict[Ref, IntrinsicResult] = {}
        self.pending_dag: dict[Ref, _DagMemo] = {}
        self.pending_committed: dict[Ref, _CommittedNode] = {}
        self.pending_order: list[Ref] = []
        self.local_missing: dict[Ref, _DagMissing] = {}
        self.boundary_committed: list[Ref] = []
        self.boundary_seen: set[Ref] = set()
        self.visit_state: dict[Ref, _Visit] = {}
        self.active_path: list[Ref] = []
        self.active_index: dict[Ref, int] = {}
        self.obs_cache: dict[Ref, LocalOutcome | None] = {}
        self.obs_scan_done = False
        self.obs_has_suspicious = False
        self.rejected_refs: list[Ref] = []
        self.rejected_seen: set[Ref] = set()
        self.stack: list[_Frame] = []

    def _record_rejected(self, ref: Ref, outcome: LocalOutcome | None) -> None:
        if isinstance(outcome, Rejected) and ref not in self.rejected_seen:
            self.rejected_seen.add(ref)
            self.rejected_refs.append(ref)

    def _lookup_obs(self, ref: Ref) -> LocalOutcome | None:
        if ref in self.obs_cache:
            outcome = self.obs_cache[ref]
            self._record_rejected(ref, outcome)
            return outcome
        obs = self.observed.get(ref)
        if obs is None:
            self.obs_cache[ref] = None
            return None
        outcome = _validate_observation(ref, obs)
        self.obs_cache[ref] = outcome
        self._record_rejected(ref, outcome)
        return outcome

    def _scan_observed_once(self) -> None:
        self.obs_scan_done = True
        by_ref = self.plan._by_ref
        self.budget.charge(len(self.observed))
        for key, obs in self.observed.items():
            if len(key) > MAX_REF_LEN or key not in by_ref:
                continue
            if obs.ref != key or isinstance(obs.result, Rejected):
                self.obs_has_suspicious = True
                return
            self.obs_cache[key] = obs.result

    def _enqueue_present_children(self, curr: Ref, seen: set[Ref], work: list[Ref]) -> None:
        by_ref = self.plan._by_ref
        for nxt in self._present_children(curr):
            if nxt in by_ref and nxt not in seen:
                seen.add(nxt)
                work.append(nxt)

    def _check_subclosure_obs(self, start: Ref) -> None:
        seen: set[Ref] = {start}
        work: list[Ref] = [start]
        while work:
            curr = work.pop()
            self.budget.charge(1)
            self._lookup_obs(curr)
            self._enqueue_present_children(curr, seen, work)

    def _present_children(self, ref: Ref) -> tuple[Ref, ...]:
        committed = self.plan._committed.get(ref)
        if committed is not None:
            return committed.children
        intr = self.pending_intrinsic.get(ref) or self.plan._intrinsic.get(ref)
        if isinstance(intr, IntrinsicOk):
            return intr.all_edges
        return safe_raw_edges(self.plan._by_ref[ref])

    def _try_missing_memo(self, ref: Ref, memo: _DagMissing) -> bool:
        obs_len = len(self.observed)
        if obs_len == 0:
            self.budget.charge(1)
            self.local_missing[ref] = memo
            return True
        if obs_len > memo.closure_size:
            self._check_subclosure_obs(ref)
            self.local_missing[ref] = memo
            return True
        if not self.obs_scan_done:
            self._scan_observed_once()
        if self.obs_has_suspicious:
            return False
        self.budget.charge(1)
        self.local_missing[ref] = memo
        return True

    def _get_intrinsic(self, ref: Ref, artifact: Artifact) -> IntrinsicResult:
        cached = self.plan._intrinsic.get(ref)
        if cached is not None:
            return cached
        cached = self.pending_intrinsic.get(ref)
        if cached is not None:
            return cached
        result = compute_intrinsic(ref, artifact, self.budget)
        self.pending_intrinsic[ref] = result
        return result

    def _enter_node(self, ref: Ref) -> PlanningFailure | None:
        if ref in self.plan._committed:
            if ref not in self.boundary_seen:
                self.boundary_seen.add(ref)
                self.boundary_committed.append(ref)
            return None
        if ref in self.pending_committed or ref in self.local_missing:
            return None
        memo = self.plan._dag_memo.get(ref)
        if isinstance(memo, _DagInvalid):
            self.budget.charge(1)
            return PlanningFailure(memo.culprit, "invalid", memo.cause, ())
        if isinstance(memo, _DagMissing) and self._try_missing_memo(ref, memo):
            return None
        if self.visit_state.get(ref) is _Visit.VISITING:
            start = self.active_index[ref]
            culprit = min(self.active_path[start:])
            return PlanningFailure(culprit, "invalid", "cycle", ())
        return self._push_unvisited(ref)

    def _push_unvisited(self, ref: Ref) -> PlanningFailure | None:
        self.budget.charge(1)
        self.live_stack.enter_context(self.budget.reserve(_NODE_LIVE_BYTES))
        art = self.plan._by_ref[ref]
        intrinsic = self._get_intrinsic(ref, art)
        if isinstance(intrinsic, IntrinsicError):
            self.pending_dag[ref] = _DagInvalid(ref, intrinsic.cause)
            return PlanningFailure(ref, "invalid", intrinsic.cause, ())
        if not _check_edge_roles(art, self.plan._by_ref):
            self.pending_dag[ref] = _DagInvalid(ref, "invalid_edge")
            return PlanningFailure(ref, "invalid", "invalid_edge", ())
        self.visit_state[ref] = _Visit.VISITING
        self.active_index[ref] = len(self.active_path)
        self.active_path.append(ref)
        self.stack.append(_Frame(ref=ref, artifact=art, intrinsic=intrinsic))
        return None

    def _child_scope(self, ref: Ref) -> ScopeHandle:
        committed = self.plan._committed.get(ref)
        if committed is not None:
            return committed.scope
        pending = self.pending_committed.get(ref)
        if pending is not None:
            return pending.scope
        return self.local_missing[ref].scope

    def _child_premises(self, ref: Ref) -> tuple[Ref, ...]:
        committed = self.plan._committed.get(ref)
        if committed is not None:
            return committed.job.premises
        pending = self.pending_committed.get(ref)
        if pending is not None:
            return pending.job.premises
        return self.local_missing[ref].premises

    def _child_toolchain(self, ref: Ref) -> str:
        committed = self.plan._committed.get(ref)
        if committed is not None:
            return committed.toolchain
        pending = self.pending_committed.get(ref)
        if pending is not None:
            return pending.toolchain
        return self.local_missing[ref].toolchain

    def _child_closure_size(self, ref: Ref) -> int:
        committed = self.plan._committed.get(ref)
        if committed is not None:
            return committed.closure_size
        pending = self.pending_committed.get(ref)
        if pending is not None:
            return pending.closure_size
        return self.local_missing[ref].closure_size

    def _build_node_scope(self, artifact: Artifact, intrinsic: IntrinsicOk) -> ScopeHandle:
        layout = self.plan._layout
        by_ref = self.plan._by_ref
        self_trie = build_self_trie(
            intrinsic.mod_to_folded, artifact.ref, layout, budget=self.budget
        )
        imp_strict = None
        open_imports = False
        deps, assumps, _ = artifact_edges(artifact)
        for edge in (*deps, *assumps):
            if edge not in by_ref:
                open_imports = True
                continue
            c_scope = self._child_scope(edge)
            open_imports = open_imports or c_scope.open_imports
            imp_strict = merge_tries(imp_strict, c_scope.imp_full, layout.root_shift, self.budget)
        imp_full = merge_tries(imp_strict, self_trie, layout.root_shift, self.budget)
        return ScopeHandle(self_trie, imp_strict, imp_full, open_imports)

    def _check_node_imports(self, intrinsic: IntrinsicOk, scope: ScopeHandle) -> bool:
        if intrinsic.has_reserved_external:
            return False
        if scope.open_imports:
            return True
        layout = self.plan._layout
        for mod in intrinsic.external_needed:
            self.budget.charge(1)
            if not has_module(scope.imp_strict, layout, mod):
                return False
        return True

    def _build_node_premises(self, artifact: Artifact) -> tuple[Ref, ...]:
        if not isinstance(artifact, Proof | Refutation):
            return ()
        by_ref = self.plan._by_ref
        parents: list[tuple[Ref, ...]] = []
        seen_ids: set[int] = set()
        for dep in artifact.dependencies:
            if dep not in by_ref:
                continue
            prem = self._child_premises(dep)
            if prem and id(prem) not in seen_ids:
                seen_ids.add(id(prem))
                parents.append(prem)
        direct = [ref for ref in artifact.assumptions if ref in by_ref]
        if not parents and not direct:
            return ()
        if len(parents) == 1 and not direct:
            self.budget.charge(1)
            return parents[0]
        if len(parents) == 1 and len(direct) == 1:
            return _merge_single_parent_premise(parents[0], direct[0], self.budget, self.live_stack)
        return _merge_multi_premises(parents, direct, self.budget, self.live_stack)

    def _min_missing_edge(self, intrinsic: IntrinsicOk) -> Ref | None:
        by_ref = self.plan._by_ref
        best: Ref | None = None
        for edge in intrinsic.all_edges:
            cand: Ref | None
            if edge not in by_ref:
                cand = edge
            elif edge in self.local_missing:
                cand = self.local_missing[edge].culprit
            else:
                cand = None
            if cand is not None and (best is None or cand < best):
                best = cand
        return best

    def _check_comparison_scope(self, target: Ref | None, scope: ScopeHandle) -> None:
        if target is None or target not in self.plan._by_ref:
            return
        t_scope = self._child_scope(target)
        shift = self.plan._layout.root_shift
        check_compatible(scope.imp_strict, t_scope.imp_full, shift, self.budget)
        check_compatible(scope.self_trie, t_scope.imp_strict, shift, self.budget)

    def _finish_frame(self, frame: _Frame) -> PlanningFailure | None:
        ref = frame.ref
        artifact = frame.artifact
        intrinsic = frame.intrinsic
        by_ref = self.plan._by_ref
        for edge in intrinsic.all_edges:
            if edge in by_ref and self._child_toolchain(edge) != artifact.toolchain:
                self.pending_dag[ref] = _DagInvalid(ref, "invalid_edge")
                return PlanningFailure(ref, "invalid", "invalid_edge", ())
        _, _, target = artifact_edges(artifact)
        try:
            scope = self._build_node_scope(artifact, intrinsic)
            self._check_comparison_scope(target, scope)
        except ModuleError as err:
            self.pending_dag[ref] = _DagInvalid(ref, err.cause)
            return PlanningFailure(ref, "invalid", err.cause, ())
        if not self._check_node_imports(intrinsic, scope):
            self.pending_dag[ref] = _DagInvalid(ref, "unsupported_import")
            return PlanningFailure(ref, "invalid", "unsupported_import", ())
        self._store_validated_node(frame, scope)
        return None

    def _store_validated_node(self, frame: _Frame, scope: ScopeHandle) -> None:
        ref = frame.ref
        artifact = frame.artifact
        intrinsic = frame.intrinsic
        by_ref = self.plan._by_ref
        premises = self._build_node_premises(artifact)
        present_sizes = sum(self._child_closure_size(e) for e in intrinsic.all_edges if e in by_ref)
        closure_size = min(len(by_ref), 1 + present_sizes)
        min_missing = self._min_missing_edge(intrinsic)
        if min_missing is not None:
            dm = _DagMissing(min_missing, scope, premises, artifact.toolchain, closure_size)
            self.local_missing[ref] = dm
            self.pending_dag[ref] = dm
            return
        job = PlannedJob(artifact, intrinsic.compilation_order, premises)
        self.pending_committed[ref] = _CommittedNode(
            job=job,
            scope=scope,
            children=intrinsic.all_edges,
            toolchain=artifact.toolchain,
            closure_size=closure_size,
        )
        self.pending_order.append(ref)

    def _step_dfs_frame(self, frame: _Frame) -> PlanningFailure | None:
        if frame.index < len(frame.intrinsic.all_edges):
            child = frame.intrinsic.all_edges[frame.index]
            frame.index += 1
            if child in self.plan._by_ref:
                return self._enter_node(child)
            return None
        self.stack.pop()
        self.active_path.pop()
        del self.active_index[frame.ref]
        self.visit_state[frame.ref] = _Visit.DONE
        return self._finish_frame(frame)

    def _run_dfs(self, root: Ref) -> PlanningFailure | None:
        failure = self._enter_node(root)
        if failure is not None:
            return failure
        while self.stack:
            failure = self._step_dfs_frame(self.stack[-1])
            if failure is not None:
                return failure
        return None

    def _push_committed_child(
        self,
        work: list[tuple[Ref, _CommittedNode, int]],
        state: dict[Ref, _Visit],
    ) -> bool:
        curr, node, idx = work[-1]
        if idx >= len(node.children):
            return False
        work[-1] = (curr, node, idx + 1)
        nxt = node.children[idx]
        if nxt not in state:
            state[nxt] = _Visit.VISITING
            work.append((nxt, self.plan._committed[nxt], 0))
        return True

    def _walk_committed_from(
        self,
        start: Ref,
        state: dict[Ref, _Visit],
        emitted: list[PlannedJob],
        emit: bool,
    ) -> None:
        state[start] = _Visit.VISITING
        work: list[tuple[Ref, _CommittedNode, int]] = [(start, self.plan._committed[start], 0)]
        pending_charge = 0
        while work:
            if self._push_committed_child(work, state):
                continue
            curr, node, _idx = work.pop()
            state[curr] = _Visit.DONE
            pending_charge += 1
            if pending_charge >= _COMMITTED_CHARGE_BATCH:
                self.budget.charge(pending_charge)
                pending_charge = 0
            outcome = self._lookup_obs(curr)
            if emit and not isinstance(outcome, Checked):
                emitted.append(node.job)
        if pending_charge:
            self.budget.charge(pending_charge)

    def _walk_committed(self, emit: bool) -> list[PlannedJob]:
        emitted: list[PlannedJob] = []
        state: dict[Ref, _Visit] = {}
        for start in self.boundary_committed:
            if start not in state:
                self._walk_committed_from(start, state, emitted, emit)
        return emitted

    def _finalize_missing(self, dm: _DagMissing) -> PlanningFailure:
        obs_len = len(self.observed)
        if obs_len > 0 and obs_len <= dm.closure_size and not self.obs_scan_done:
            self._scan_observed_once()
        need_walk = obs_len > 0 and not (self.obs_scan_done and not self.obs_has_suspicious)
        if need_walk:
            self._walk_committed(emit=False)
            for ref in self.pending_order:
                self._lookup_obs(ref)
            for ref in self.local_missing:
                self._lookup_obs(ref)
        if self.rejected_refs:
            return PlanningFailure(min(self.rejected_refs), "invalid", "rejected_input", ())
        self.budget.check()
        self.plan._intrinsic.update(self.pending_intrinsic)
        self.plan._dag_memo.update(self.pending_dag)
        return PlanningFailure(dm.culprit, "missing", "missing_input", dm.premises)

    def _finalize_success(self) -> tuple[PlannedJob, ...] | PlanningFailure:
        emitted = self._walk_committed(emit=True)
        for ref in self.pending_order:
            outcome = self._lookup_obs(ref)
            if not isinstance(outcome, Checked):
                emitted.append(self.pending_committed[ref].job)
        if self.rejected_refs:
            return PlanningFailure(min(self.rejected_refs), "invalid", "rejected_input", ())
        self.budget.check()
        self.plan._intrinsic.update(self.pending_intrinsic)
        self.plan._committed.update(self.pending_committed)
        return tuple(emitted)

    def execute(self, root: Ref) -> tuple[PlannedJob, ...] | PlanningFailure:
        self._lookup_obs(root)
        failure = self._run_dfs(root)
        if failure is not None:
            self.budget.check()
            self.plan._intrinsic.update(self.pending_intrinsic)
            self.plan._dag_memo.update(self.pending_dag)
            return failure
        if root in self.local_missing:
            return self._finalize_missing(self.local_missing[root])
        return self._finalize_success()


class Plan:
    """Incremental dependency planner for one verification request.

    Validates edge roles, cycles, module scopes, source compilation order, and
    inherited premises across successive roots within a single context.
    Extensions commit atomically: a failed or interrupted call leaves previously
    committed jobs intact.
    """

    __slots__ = ("_by_ref", "_committed", "_dag_memo", "_intrinsic", "_layout")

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
        self._dag_memo: dict[Ref, _DagMemo] = {}
        self._committed: dict[Ref, _CommittedNode] = {}

    def _push_closure_neighbors(
        self,
        curr: Ref,
        visited: set[Ref],
        stack: list[Ref],
        budget: Budget,
        live_stack: ExitStack,
    ) -> None:
        for nxt in safe_raw_edges(self._by_ref[curr]):
            budget.charge(1)
            if nxt in self._by_ref and nxt not in visited:
                visited.add(nxt)
                stack.append(nxt)
                live_stack.enter_context(budget.reserve(128))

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
                live_stack.enter_context(budget.reserve(128 * len(stack)))
            while stack:
                curr = stack.pop()
                budget.charge(1)
                self._push_closure_neighbors(curr, visited, stack, budget, live_stack)
        return frozenset(visited)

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
        with ExitStack() as live_stack:
            return _ExtendRun(self, observed, budget, live_stack).execute(root)
