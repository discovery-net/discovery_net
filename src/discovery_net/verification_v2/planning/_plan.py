"""Incremental dependency planner, structural validator, and premise builder.

Implements ``PlannedJob``, ``PlanningFailure``, and ``Plan`` over immutable
``VerificationContext`` graphs with iterative postorder DFS, two-layer
context-intrinsic memoization, dual-metered premise merging, and atomic
transactional rollback.
"""

import heapq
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
    Blocked,
    Checked,
    Claim,
    Definition,
    Incomplete,
    LocalOutcome,
    Observation,
    Proof,
    Ref,
    Refutation,
    Rejected,
    Source,
    VerificationContext,
)
from ._imports import HeaderError, extract_imports
from ._modules import (
    ModuleError,
    ModuleLayout,
    ScopeHandle,
    build_self_trie,
    check_compatible,
    folded_name,
    has_module,
    index_artifact_modules,
    is_library_module,
    is_reserved_root,
    merge_tries,
)

type FailureKind = Literal["missing", "invalid"]
type IntrinsicCause = Literal[
    "invalid_artifact",
    "invalid_edge",
    "cycle",
    "unsupported_import",
    "module_collision",
]

_ARTIFACT_TYPES: Final[tuple[type[object], ...]] = (Definition, Claim, Axiom, Proof, Refutation)
_OUTCOME_TYPES: Final[tuple[type[object], ...]] = (Checked, Rejected, Blocked, Incomplete)
_STATEMENT_TYPES: Final[tuple[type[object], ...]] = (Claim, Axiom)
_WITNESS_DEP_TYPES: Final[tuple[type[object], ...]] = (Definition, Proof)
_MAX_REF_LEN: Final[int] = 512
_NODE_LIVE_BYTES: Final[int] = 256
_COMMITTED_CHARGE_BATCH: Final[int] = 32
_MISSING: Final[object] = object()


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
class _IntrinsicError:
    cause: IntrinsicCause


@dataclass(frozen=True, slots=True)
class _IntrinsicOk:
    toolchain: str
    compilation_order: tuple[Source, ...]
    mod_to_folded: dict[str, str]
    external_needed: tuple[str, ...]
    has_reserved_external: bool
    dependencies: tuple[Ref, ...]
    assumptions: tuple[Ref, ...]
    target: Ref | None
    all_edges: tuple[Ref, ...]


type _IntrinsicResult = _IntrinsicOk | _IntrinsicError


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
    intrinsic: _IntrinsicOk
    index: int = 0


def _valid_utf8(text: str) -> bool:
    if text.isascii():
        return True
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def _valid_ref(value: object) -> bool:
    if type(value) is not str:
        return False
    if not value or len(value) > _MAX_REF_LEN or "\x00" in value or not value.strip():
        return False
    return _valid_utf8(value)


def _valid_nonblank(value: object) -> bool:
    if type(value) is not str:
        return False
    if not value or "\x00" in value or not value.strip():
        return False
    return _valid_utf8(value)


def _read_attr(obj: object, name: str) -> tuple[bool, object]:
    try:
        return True, getattr(obj, name)
    except AttributeError:
        return False, None


def _safe_raw_edges(artifact: Artifact) -> tuple[Ref, ...]:
    edges: list[Ref] = []
    ok, deps = _read_attr(artifact, "dependencies")
    if ok and type(deps) is tuple:
        edges.extend(item for item in deps if _valid_ref(item))
    if type(artifact) not in (Proof, Refutation):
        return tuple(edges)
    ok_a, assumptions = _read_attr(artifact, "assumptions")
    if ok_a and type(assumptions) is tuple:
        edges.extend(item for item in assumptions if _valid_ref(item))
    ok_t, target = _read_attr(artifact, "target")
    if ok_t and _valid_ref(target):
        edges.append(target)  # type: ignore[arg-type]
    return tuple(edges)


def _index_artifacts(
    artifacts: tuple[Artifact, ...],
) -> tuple[dict[Ref, Artifact], int]:
    by_ref: dict[Ref, Artifact] = {}
    total_files = 0
    for item in artifacts:
        if type(item) not in _ARTIFACT_TYPES:
            raise TypeError("context.artifacts must contain exact Artifact instances")
        ok, ref = _read_attr(item, "ref")
        if not ok or not _valid_ref(ref):
            raise ValueError("invalid artifact ref")
        typed_ref: Ref = ref  # type: ignore[assignment]
        if typed_ref in by_ref:
            raise ValueError("duplicate_ref")
        by_ref[typed_ref] = item
        ok_s, sources = _read_attr(item, "sources")
        if ok_s and type(sources) is tuple:
            total_files += len(sources)
    return by_ref, total_files


def _folded_source_path(src: object, budget: Budget) -> str | None:
    if type(src) is not Source:
        return None
    ok_p, path = _read_attr(src, "path")
    if not ok_p or type(path) is not str:
        return None
    if len(path) > _MAX_REF_LEN:
        budget.charge(len(path) // 1024)
    if not path.endswith(".lean") or "\x00" in path or "\\" in path or not _valid_utf8(path):
        return None
    return folded_name(path[:-5].replace("/", "."))


def _collect_artifact_folded(item: Artifact, budget: Budget) -> set[str]:
    ok_s, sources = _read_attr(item, "sources")
    if not ok_s or type(sources) is not tuple:
        return set()
    folded_set: set[str] = set()
    for src in sources:
        folded = _folded_source_path(src, budget)
        if folded is not None:
            folded_set.add(folded)
    return folded_set


def _record_folded_names(
    names: set[str],
    fids: dict[str, int],
    seen_once: set[str],
    shared_names: set[str],
) -> None:
    for folded in names:
        if folded not in fids:
            fids[folded] = len(fids)
        if folded in seen_once:
            shared_names.add(folded)
        else:
            seen_once.add(folded)


def _build_layout(artifacts: tuple[Artifact, ...], budget: Budget) -> ModuleLayout:
    fids: dict[str, int] = {}
    seen_once: set[str] = set()
    shared_names: set[str] = set()
    for item in artifacts:
        names = _collect_artifact_folded(item, budget)
        _record_folded_names(names, fids, seen_once, shared_names)
    count = len(fids)
    root_shift = 12 if count <= 65_536 else max(12, ((count - 1).bit_length() - 1) // 4 * 4)
    return ModuleLayout(fids=fids, shared_names=frozenset(shared_names), root_shift=root_shift)


def _valid_ref_tuple(value: object) -> tuple[Ref, ...] | None:
    if type(value) is not tuple:
        return None
    for item in value:
        if not _valid_ref(item):
            return None
    return value


def _extract_edges(
    artifact: Artifact,
) -> tuple[tuple[Ref, ...], tuple[Ref, ...], Ref | None] | None:
    ok_d, raw_deps = _read_attr(artifact, "dependencies")
    deps = _valid_ref_tuple(raw_deps) if ok_d else None
    if deps is None:
        return None
    if type(artifact) not in (Proof, Refutation):
        return deps, (), None
    ok_a, raw_assumps = _read_attr(artifact, "assumptions")
    assumps = _valid_ref_tuple(raw_assumps) if ok_a else None
    if assumps is None:
        return None
    ok_t, raw_target = _read_attr(artifact, "target")
    if not ok_t:
        return None
    if type(artifact) is Refutation:
        return (deps, assumps, raw_target) if _valid_ref(raw_target) else None  # type: ignore[return-value]
    if raw_target is not None and not _valid_ref(raw_target):
        return None
    return deps, assumps, raw_target  # type: ignore[return-value]


def _check_local_edges(
    ref: Ref,
    deps: tuple[Ref, ...],
    assumps: tuple[Ref, ...],
    target: Ref | None,
) -> tuple[Ref, ...] | None:
    seen: set[Ref] = {ref}
    ordered: list[Ref] = []
    for edge in (*deps, *assumps):
        if edge in seen:
            return None
        seen.add(edge)
        ordered.append(edge)
    if target is not None:
        if target in seen:
            return None
        ordered.append(target)
    return tuple(ordered)


def _add_local_edges(
    mod: str,
    imports: tuple[str, ...],
    mod_to_src: dict[str, Source],
    dependents: dict[str, list[str]],
    indegree: dict[str, int],
) -> bool:
    src_path = mod_to_src[mod].path
    for imp in imports:
        if imp not in mod_to_src:
            continue
        if imp == mod:
            return False
        dep_path = mod_to_src[imp].path
        dependents[dep_path].append(src_path)
        indegree[src_path] += 1
    return True


def _release_dependents(
    children: list[str],
    indegree: dict[str, int],
    heap: list[str],
) -> None:
    for nxt in children:
        indegree[nxt] -= 1
        if indegree[nxt] == 0:
            heapq.heappush(heap, nxt)


def _drain_kahn_heap(
    heap: list[str],
    dependents: dict[str, list[str]],
    indegree: dict[str, int],
    path_to_src: dict[str, Source],
) -> list[Source]:
    order: list[Source] = []
    while heap:
        path = heapq.heappop(heap)
        order.append(path_to_src[path])
        _release_dependents(dependents[path], indegree, heap)
    return order


def _kahn_order(
    mod_to_src: dict[str, Source],
    mod_imports: dict[str, tuple[str, ...]],
) -> tuple[Source, ...] | None:
    path_to_src = {src.path: src for src in mod_to_src.values()}
    indegree: dict[str, int] = {src.path: 0 for src in mod_to_src.values()}
    dependents: dict[str, list[str]] = {src.path: [] for src in mod_to_src.values()}
    for mod, imports in mod_imports.items():
        if not _add_local_edges(mod, imports, mod_to_src, dependents, indegree):
            return None
    heap = [path for path, deg in indegree.items() if deg == 0]
    heapq.heapify(heap)
    order = _drain_kahn_heap(heap, dependents, indegree, path_to_src)
    return tuple(order) if len(order) == len(mod_to_src) else None


def _read_basic_fields(
    artifact: Artifact,
) -> tuple[str, str, tuple[Source, ...]] | None:
    ok_tc, toolchain = _read_attr(artifact, "toolchain")
    ok_ep, entrypoint = _read_attr(artifact, "entrypoint")
    ok_src, sources = _read_attr(artifact, "sources")
    if not (ok_tc and ok_ep and ok_src):
        return None
    if not _valid_nonblank(toolchain) or not _valid_nonblank(entrypoint):
        return None
    if type(sources) is not tuple or not sources:
        return None
    if type(artifact) is not Definition:
        ok_decl, decl = _read_attr(artifact, "declaration")
        if not ok_decl or not _valid_nonblank(decl):
            return None
    return toolchain, entrypoint, sources  # type: ignore[return-value]


def _collect_external_imports(
    imps: tuple[str, ...],
    mod_to_src: dict[str, Source],
    toolchain: str,
    external: list[str],
    ext_seen: set[str],
) -> bool:
    has_reserved = False
    for imp in imps:
        if imp in mod_to_src or is_library_module(imp, toolchain) or imp in ext_seen:
            continue
        ext_seen.add(imp)
        external.append(imp)
        if is_reserved_root(imp.partition(".")[0]):
            has_reserved = True
    return has_reserved


def _scan_artifact_imports(
    mod_to_src: dict[str, Source],
    toolchain: str,
    budget: Budget,
) -> tuple[dict[str, tuple[str, ...]], tuple[str, ...], bool]:
    mod_imports: dict[str, tuple[str, ...]] = {}
    external: list[str] = []
    ext_seen: set[str] = set()
    has_reserved = False
    for mod, src in mod_to_src.items():
        imps = extract_imports(src, budget=budget)
        mod_imports[mod] = imps
        if _collect_external_imports(imps, mod_to_src, toolchain, external, ext_seen):
            has_reserved = True
    return mod_imports, tuple(external), has_reserved


def _compute_intrinsic(ref: Ref, artifact: Artifact, budget: Budget) -> _IntrinsicResult:
    fields = _read_basic_fields(artifact)
    edges = _extract_edges(artifact)
    if fields is None or edges is None:
        return _IntrinsicError("invalid_artifact")
    toolchain, entrypoint, sources = fields
    deps, assumps, target = edges
    try:
        mod_to_src, mod_to_folded = index_artifact_modules(sources)
    except ModuleError as err:
        return _IntrinsicError(err.cause)
    if not any(src.path == entrypoint for src in mod_to_src.values()):
        return _IntrinsicError("invalid_artifact")
    all_edges = _check_local_edges(ref, deps, assumps, target)
    if all_edges is None:
        return _IntrinsicError("invalid_edge")
    try:
        mod_imports, external_needed, has_reserved = _scan_artifact_imports(
            mod_to_src, toolchain, budget
        )
    except HeaderError as err:
        return _IntrinsicError(err.cause)
    order = _kahn_order(mod_to_src, mod_imports)
    if order is None:
        return _IntrinsicError("cycle")
    return _IntrinsicOk(
        toolchain=toolchain,
        compilation_order=order,
        mod_to_folded=mod_to_folded,
        external_needed=external_needed,
        has_reserved_external=has_reserved,
        dependencies=deps,
        assumptions=assumps,
        target=target,
        all_edges=all_edges,
    )


def _check_edge_roles(
    artifact: Artifact,
    intrinsic: _IntrinsicOk,
    by_ref: dict[Ref, Artifact],
) -> bool:
    art_type = type(artifact)
    allowed_deps = _WITNESS_DEP_TYPES if art_type in (Proof, Refutation) else (Definition,)
    for dep in intrinsic.dependencies:
        target_art = by_ref.get(dep)
        if target_art is not None and type(target_art) not in allowed_deps:
            return False
    for assump in intrinsic.assumptions:
        target_art = by_ref.get(assump)
        if target_art is not None and type(target_art) not in _STATEMENT_TYPES:
            return False
    if intrinsic.target is None:
        return True
    target_art = by_ref.get(intrinsic.target)
    if target_art is None:
        return True
    allowed_target = _STATEMENT_TYPES if art_type is Refutation else (Claim,)
    return type(target_art) in allowed_target


def _validate_observation(ref: Ref, raw_obs: object) -> LocalOutcome:
    if type(raw_obs) is not Observation:
        raise TypeError("observed values must be Observation instances")
    try:
        obs_ref = raw_obs.ref
        obs_res = raw_obs.result
        obs_prem = raw_obs.premises
    except AttributeError as err:
        raise ValueError("malformed Observation") from err
    if type(obs_ref) is not str or obs_ref != ref:
        raise ValueError("observation ref mismatch")
    if type(obs_res) not in _OUTCOME_TYPES:
        raise TypeError("invalid observation result")
    if type(obs_prem) is not tuple:
        raise TypeError("invalid observation premises")
    return obs_res


def _try_parse_observation(ref: Ref, raw_obs: object) -> LocalOutcome | None:
    if type(raw_obs) is not Observation:
        return None
    try:
        obs_ref = raw_obs.ref
        obs_res = raw_obs.result
        obs_prem = raw_obs.premises
    except AttributeError:
        return None
    if type(obs_ref) is not str or obs_ref != ref or type(obs_prem) is not tuple:
        return None
    if type(obs_res) not in _OUTCOME_TYPES:
        return None
    return obs_res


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
        self.pending_intrinsic: dict[Ref, _IntrinsicResult] = {}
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
        if type(outcome) is Rejected and ref not in self.rejected_seen:
            self.rejected_seen.add(ref)
            self.rejected_refs.append(ref)

    def _lookup_obs(self, ref: Ref) -> LocalOutcome | None:
        if ref in self.obs_cache:
            outcome = self.obs_cache[ref]
            self._record_rejected(ref, outcome)
            return outcome
        raw = self.observed.get(ref, _MISSING)
        if raw is _MISSING:
            self.obs_cache[ref] = None
            return None
        outcome = _validate_observation(ref, raw)
        self.obs_cache[ref] = outcome
        self._record_rejected(ref, outcome)
        return outcome

    def _scan_observed_once(self) -> None:
        self.obs_scan_done = True
        by_ref = self.plan._by_ref
        self.budget.charge(len(self.observed))
        for key, raw_obs in self.observed.items():
            if type(key) is not str:
                self.obs_has_suspicious = True
                return
            if len(key) > _MAX_REF_LEN or key not in by_ref:
                continue
            outcome = _try_parse_observation(key, raw_obs)
            if outcome is None:
                self.obs_has_suspicious = True
                return
            self.obs_cache[key] = outcome
            if type(outcome) is Rejected:
                self.obs_has_suspicious = True
                return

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
        if isinstance(intr, _IntrinsicOk):
            return intr.all_edges
        return _safe_raw_edges(self.plan._by_ref[ref])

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

    def _get_intrinsic(self, ref: Ref, artifact: Artifact) -> _IntrinsicResult:
        cached = self.plan._intrinsic.get(ref)
        if cached is not None:
            return cached
        cached = self.pending_intrinsic.get(ref)
        if cached is not None:
            return cached
        result = _compute_intrinsic(ref, artifact, self.budget)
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
        if isinstance(intrinsic, _IntrinsicError):
            self.pending_dag[ref] = _DagInvalid(ref, intrinsic.cause)
            return PlanningFailure(ref, "invalid", intrinsic.cause, ())
        if not _check_edge_roles(art, intrinsic, self.plan._by_ref):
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

    def _build_node_scope(self, ref: Ref, intrinsic: _IntrinsicOk) -> ScopeHandle:
        layout = self.plan._layout
        by_ref = self.plan._by_ref
        self_trie = build_self_trie(intrinsic.mod_to_folded, ref, layout, budget=self.budget)
        imp_strict = None
        open_imports = False
        for edge in (*intrinsic.dependencies, *intrinsic.assumptions):
            if edge not in by_ref:
                open_imports = True
                continue
            c_scope = self._child_scope(edge)
            open_imports = open_imports or c_scope.open_imports
            imp_strict = merge_tries(imp_strict, c_scope.imp_full, layout.root_shift, self.budget)
        imp_full = merge_tries(imp_strict, self_trie, layout.root_shift, self.budget)
        return ScopeHandle(self_trie, imp_strict, imp_full, open_imports)

    def _check_node_imports(self, intrinsic: _IntrinsicOk, scope: ScopeHandle) -> bool:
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

    def _build_node_premises(self, artifact: Artifact, intrinsic: _IntrinsicOk) -> tuple[Ref, ...]:
        if type(artifact) not in (Proof, Refutation):
            return ()
        by_ref = self.plan._by_ref
        parents: list[tuple[Ref, ...]] = []
        seen_ids: set[int] = set()
        for dep in intrinsic.dependencies:
            if dep not in by_ref:
                continue
            prem = self._child_premises(dep)
            if prem and id(prem) not in seen_ids:
                seen_ids.add(id(prem))
                parents.append(prem)
        direct = [ref for ref in intrinsic.assumptions if ref in by_ref]
        if not parents and not direct:
            return ()
        if len(parents) == 1 and not direct:
            self.budget.charge(1)
            return parents[0]
        if len(parents) == 1 and len(direct) == 1:
            return _merge_single_parent_premise(parents[0], direct[0], self.budget, self.live_stack)
        return _merge_multi_premises(parents, direct, self.budget, self.live_stack)

    def _min_missing_edge(self, intrinsic: _IntrinsicOk) -> Ref | None:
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
        intrinsic = frame.intrinsic
        by_ref = self.plan._by_ref
        for edge in intrinsic.all_edges:
            if edge in by_ref and self._child_toolchain(edge) != intrinsic.toolchain:
                self.pending_dag[ref] = _DagInvalid(ref, "invalid_edge")
                return PlanningFailure(ref, "invalid", "invalid_edge", ())
        try:
            scope = self._build_node_scope(ref, intrinsic)
            self._check_comparison_scope(intrinsic.target, scope)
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
        intrinsic = frame.intrinsic
        by_ref = self.plan._by_ref
        premises = self._build_node_premises(frame.artifact, intrinsic)
        present_sizes = sum(self._child_closure_size(e) for e in intrinsic.all_edges if e in by_ref)
        closure_size = min(len(by_ref), 1 + present_sizes)
        min_missing = self._min_missing_edge(intrinsic)
        if min_missing is not None:
            dm = _DagMissing(min_missing, scope, premises, intrinsic.toolchain, closure_size)
            self.local_missing[ref] = dm
            self.pending_dag[ref] = dm
            return
        job = PlannedJob(frame.artifact, intrinsic.compilation_order, premises)
        self.pending_committed[ref] = _CommittedNode(
            job=job,
            scope=scope,
            children=intrinsic.all_edges,
            toolchain=intrinsic.toolchain,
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
            if emit and type(outcome) is not Checked:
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
            if type(outcome) is not Checked:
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
        if type(budget) is not Budget:
            raise TypeError("budget must be a Budget instance")
        if type(context) is not VerificationContext:
            raise TypeError("context must be a VerificationContext instance")
        ok, artifacts = _read_attr(context, "artifacts")
        if not ok:
            raise ValueError("malformed_context")
        if type(artifacts) is not tuple:
            raise TypeError("context.artifacts must be a tuple")
        budget.charge(1 + len(artifacts))
        with budget.reserve(256 * len(artifacts)):
            by_ref, total_files = _index_artifacts(artifacts)
        if total_files:
            budget.charge(total_files)
        with budget.reserve(128 * total_files):
            layout = _build_layout(artifacts, budget)
        self._by_ref: dict[Ref, Artifact] = by_ref
        self._layout: ModuleLayout = layout
        self._intrinsic: dict[Ref, _IntrinsicResult] = {}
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
        for nxt in _safe_raw_edges(self._by_ref[curr]):
            budget.charge(1)
            if nxt in self._by_ref and nxt not in visited:
                visited.add(nxt)
                stack.append(nxt)
                live_stack.enter_context(budget.reserve(128))

    def required_closure(self, roots: frozenset[Ref], *, budget: Budget) -> frozenset[Ref]:
        """Returns all present mandatory prerequisites reachable from ``roots``.

        Raises:
            TypeError: If ``budget`` is not a ``Budget`` or ``roots`` is not a ``frozenset``.
            ValueError: If any element of ``roots`` is not a valid ``Ref``.
            BudgetExceeded: If ``budget`` is exhausted while traversing the graph.
        """
        if type(budget) is not Budget:
            raise TypeError("budget must be a Budget instance")
        if type(roots) is not frozenset:
            raise TypeError("roots must be a frozenset")
        budget.charge(1 + len(roots))
        for ref in roots:
            if not _valid_ref(ref):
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
            TypeError: If ``budget`` is not a ``Budget``, ``observed`` is not a
                ``Mapping``, or an inspected observation has an invalid type.
            ValueError: If ``root`` is not a valid ``Ref`` or an inspected
                observation is malformed or mismatches its key.
            BudgetExceeded: If ``budget`` is exhausted during planning.
        """
        if type(budget) is not Budget:
            raise TypeError("budget must be a Budget instance")
        if not _valid_ref(root):
            raise ValueError("invalid root ref")
        if not isinstance(observed, Mapping):
            raise TypeError("observed must be a Mapping")
        budget.charge(1)
        if root not in self._by_ref:
            return PlanningFailure(root, "missing", "missing_input", ())
        with ExitStack() as live_stack:
            return _ExtendRun(self, observed, budget, live_stack).execute(root)
