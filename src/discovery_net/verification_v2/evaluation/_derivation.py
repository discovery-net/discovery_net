"""Named-derivation validation and iterative DAG evaluation.

Validates a ``Derivation`` envelope (exact types, known references, unique
``(consumer, premise)`` bindings, and strict discharge acyclicity), then checks
the reachable derivation DAG once per witness against the exact same
``_solver.Analysis`` interval bounds used by ``assess()``.
"""

from collections.abc import Iterator
from dataclasses import dataclass
from enum import IntEnum, StrEnum
from typing import Final

from ..budget import Budget
from ..models import (
    Artifact,
    Axiom,
    Claim,
    Definition,
    Derivation,
    Discharge,
    Proof,
    Ref,
    Refutation,
)
from ._compiler import (
    CompiledSlice,
    ContextSnapshot,
    LocalStatus,
    build_snapshot,
    compile_slice,
    known_premises,
    read_slot,
    require_ref,
    validate_budget,
    validate_request_and_observations,
)
from ._solver import Analysis, Truth, WorkTracker, solve

_DISCHARGE_BYTES: Final[int] = 160


class OutcomeKind(StrEnum):
    """Internal derivation verdict mirroring public ``DerivationStatus``."""

    CLOSED = "closed"
    CONDITIONAL = "conditional"
    FAILED = "failed"
    INCOMPLETE = "incomplete"


class _VisitState(IntEnum):
    UNVISITED = 0
    ACTIVE = 1
    DONE = 2


@dataclass(frozen=True, slots=True)
class DerivationOutcome:
    """Internal derivation evaluation result converted at the public boundary."""

    status: OutcomeKind
    open_premises: tuple[Ref, ...]
    defeated_premises: tuple[Ref, ...]


@dataclass(slots=True)
class _EvalFlags:
    open_premises: set[Ref]
    defeated: set[Ref]
    failed: bool = False
    possible_failure: bool = False
    conditional: bool = False
    pending_obstruction: bool = False


@dataclass(frozen=True, slots=True)
class _ReachableDag:
    visited: set[Ref]
    order: list[Ref]
    premises_by_witness: dict[Ref, tuple[Ref, ...]]
    seed_statements: set[Ref]


@dataclass(frozen=True, slots=True)
class _EvalContext:
    snapshot: ContextSnapshot
    compiled: CompiledSlice
    analysis: Analysis
    discharge_map: dict[Ref, dict[Ref, Ref]]


def _validate_derivation_envelope(derivation: object) -> tuple[Ref, tuple[object, ...]]:
    if type(derivation) is not Derivation:
        raise TypeError("derivation must be an exact Derivation instance")
    root_witness = require_ref(read_slot(derivation, "root_witness"), "derivation.root_witness")
    raw_discharges = read_slot(derivation, "discharges")
    if type(raw_discharges) is not tuple:
        raise TypeError("derivation.discharges must be an exact tuple")
    return root_witness, raw_discharges


def _parse_discharge(raw: object, by_ref: dict[Ref, Artifact]) -> tuple[Ref, Ref, Ref]:
    if type(raw) is not Discharge:
        raise TypeError("derivation.discharges must contain exact Discharge instances")
    consumer = require_ref(read_slot(raw, "consumer"), "discharge.consumer")
    premise = require_ref(read_slot(raw, "premise"), "discharge.premise")
    witness = require_ref(read_slot(raw, "witness"), "discharge.witness")
    if consumer not in by_ref or premise not in by_ref or witness not in by_ref:
        raise ValueError("discharge references an unknown artifact")
    return consumer, premise, witness


def _dfs_acyclic(
    start: Ref,
    discharge_map: dict[Ref, dict[Ref, Ref]],
    visit_states: dict[Ref, _VisitState],
    work: WorkTracker,
) -> None:
    visit_states[start] = _VisitState.ACTIVE
    stack: list[tuple[Ref, Iterator[Ref]]] = [(start, iter(discharge_map.get(start, {}).values()))]
    while stack:
        node, children = stack[-1]
        work.tick(1)
        nxt = next(children, None)
        if nxt is None:
            visit_states[node] = _VisitState.DONE
            stack.pop()
            continue
        state = visit_states.get(nxt, _VisitState.UNVISITED)
        if state is _VisitState.ACTIVE:
            raise ValueError(f"cycle detected in derivation discharges at {nxt!r}")
        if state is _VisitState.UNVISITED:
            visit_states[nxt] = _VisitState.ACTIVE
            stack.append((nxt, iter(discharge_map.get(nxt, {}).values())))


def _build_discharge_map(
    root_witness: Ref,
    raw_discharges: tuple[object, ...],
    by_ref: dict[Ref, Artifact],
    work: WorkTracker,
) -> dict[Ref, dict[Ref, Ref]]:
    if root_witness not in by_ref:
        raise ValueError(f"unknown root_witness {root_witness!r}")
    discharge_map: dict[Ref, dict[Ref, Ref]] = {}
    for raw in raw_discharges:
        work.tick(1)
        consumer, premise, witness = _parse_discharge(raw, by_ref)
        per_consumer = discharge_map.setdefault(consumer, {})
        if premise in per_consumer:
            raise ValueError(f"duplicate discharge for ({consumer!r}, {premise!r})")
        per_consumer[premise] = witness
    visit_states: dict[Ref, _VisitState] = {}
    for start in sorted(discharge_map):
        if visit_states.get(start, _VisitState.UNVISITED) is _VisitState.UNVISITED:
            _dfs_acyclic(start, discharge_map, visit_states, work)
    work.flush()
    return discharge_map


def _valid_root_binding(root: Ref, root_witness: Ref, by_ref: dict[Ref, Artifact]) -> bool:
    root_art = by_ref[root]
    rw_art = by_ref[root_witness]
    if type(root_art) is Definition or not isinstance(rw_art, Proof | Refutation):
        return False
    if isinstance(root_art, Proof | Refutation):
        return root_witness == root
    if type(root_art) is Claim:
        return rw_art.target == root
    if type(root_art) is Axiom:
        return type(rw_art) is Refutation and rw_art.target == root
    return False


def _premises_finalized(ref: Ref, snapshot: ContextSnapshot) -> bool:
    if snapshot.status[ref] is LocalStatus.CHECKED:
        return True
    artifact = snapshot.by_ref[ref]
    return all(
        dep in snapshot.by_ref and snapshot.status[dep] is LocalStatus.CHECKED
        for dep in artifact.dependencies
    )


def _valid_discharge_edge(premise: Ref, witness: Ref, by_ref: dict[Ref, Artifact]) -> bool:
    if type(by_ref[premise]) is not Claim:
        return False
    witness_art = by_ref[witness]
    return type(witness_art) is Proof and witness_art.target == premise


def _expand_witness_discharges(
    witness_ref: Ref,
    body_set: frozenset[Ref],
    ctx_snapshot: ContextSnapshot,
    discharge_map: dict[Ref, dict[Ref, Ref]],
    dag: _ReachableDag,
) -> list[Ref]:
    finalized = _premises_finalized(witness_ref, ctx_snapshot)
    children: list[Ref] = []
    for prem, child in sorted(discharge_map.get(witness_ref, {}).items()):
        if finalized and prem not in body_set:
            continue
        if not _valid_discharge_edge(prem, child, ctx_snapshot.by_ref):
            continue
        dag.seed_statements.add(prem)
        if child not in dag.visited:
            dag.visited.add(child)
            children.append(child)
    return children


def _collect_reachable_dag(
    root: Ref,
    root_witness: Ref,
    snapshot: ContextSnapshot,
    discharge_map: dict[Ref, dict[Ref, Ref]],
    work: WorkTracker,
) -> _ReachableDag:
    dag = _ReachableDag(
        visited={root_witness},
        order=[],
        premises_by_witness={},
        seed_statements=set(),
    )
    if type(snapshot.by_ref[root]) is Claim and type(snapshot.by_ref[root_witness]) is Proof:
        dag.seed_statements.add(root)
    queue: list[Ref] = [root_witness]
    while queue:
        current = queue.pop()
        work.tick(1)
        dag.order.append(current)
        if snapshot.status[current] is LocalStatus.REJECTED:
            dag.premises_by_witness[current] = ()
            continue
        body = known_premises(current, snapshot, work)
        dag.premises_by_witness[current] = body
        dag.seed_statements.update(body)
        queue.extend(
            _expand_witness_discharges(current, frozenset(body), snapshot, discharge_map, dag)
        )
    return dag


def _check_proof_root_target(root: Ref, ctx: _EvalContext, flags: _EvalFlags) -> None:
    ids = ctx.compiled.atoms[root]
    neg_lo = ctx.analysis.lower[ids.negative]
    neg_hi = ctx.analysis.upper[ids.negative]
    if neg_lo is Truth.TRUE:
        flags.failed = True
        return
    if neg_hi is Truth.TRUE:
        flags.possible_failure = True
        return
    if neg_lo is Truth.UNDEFINED:
        flags.conditional = True
        return
    if neg_hi is Truth.UNDEFINED:
        flags.pending_obstruction = True


def _eval_undischarged_premise(premise: Ref, ctx: _EvalContext, flags: _EvalFlags) -> None:
    status = ctx.snapshot.status[premise]
    if status is LocalStatus.REJECTED:
        flags.failed = True
        return
    ids = ctx.compiled.atoms[premise]
    if ctx.analysis.lower[ids.negative] is Truth.TRUE:
        flags.failed = True
        flags.defeated.add(premise)
        return
    if status is not LocalStatus.CHECKED:
        flags.possible_failure = True
        return
    flags.open_premises.add(premise)
    flags.conditional = True
    if ctx.analysis.upper[ids.negative] is Truth.TRUE:
        flags.possible_failure = True


def _eval_discharged_premise(
    premise: Ref, witness: Ref, ctx: _EvalContext, flags: _EvalFlags
) -> None:
    ids = ctx.compiled.atoms[premise]
    neg_lo = ctx.analysis.lower[ids.negative]
    neg_hi = ctx.analysis.upper[ids.negative]
    if not _valid_discharge_edge(premise, witness, ctx.snapshot.by_ref):
        flags.failed = True
        if neg_lo is Truth.TRUE:
            flags.defeated.add(premise)
        return
    status = ctx.snapshot.status[premise]
    if status is LocalStatus.REJECTED:
        flags.failed = True
        return
    if neg_lo is Truth.TRUE:
        flags.failed = True
        flags.defeated.add(premise)
        return
    if status is not LocalStatus.CHECKED or neg_hi is Truth.TRUE:
        flags.possible_failure = True
        return
    if neg_lo is Truth.UNDEFINED:
        flags.conditional = True
        flags.open_premises.add(premise)
        return
    if neg_hi is Truth.UNDEFINED:
        flags.pending_obstruction = True


def _eval_witness_discharges(
    witness_ref: Ref,
    body_set: frozenset[Ref],
    ctx: _EvalContext,
    flags: _EvalFlags,
) -> None:
    finalized = _premises_finalized(witness_ref, ctx.snapshot)
    for prem, child in ctx.discharge_map.get(witness_ref, {}).items():
        if prem in body_set:
            continue
        if finalized or not _valid_discharge_edge(prem, child, ctx.snapshot.by_ref):
            flags.failed = True
            continue
        if ctx.analysis.lower[ctx.compiled.atoms[prem].negative] is Truth.TRUE:
            flags.failed = True


def _eval_witness(
    witness_ref: Ref,
    body: tuple[Ref, ...],
    ctx: _EvalContext,
    flags: _EvalFlags,
) -> None:
    status = ctx.snapshot.status[witness_ref]
    if status is LocalStatus.REJECTED:
        flags.failed = True
        return
    if status is not LocalStatus.CHECKED:
        flags.possible_failure = True
    w_discharges = ctx.discharge_map.get(witness_ref, {})
    _eval_witness_discharges(witness_ref, frozenset(body), ctx, flags)
    for prem in body:
        if prem in w_discharges:
            _eval_discharged_premise(prem, w_discharges[prem], ctx, flags)
        else:
            _eval_undischarged_premise(prem, ctx, flags)


def _finalize_flags(flags: _EvalFlags) -> DerivationOutcome:
    defeated = tuple(sorted(flags.defeated))
    open_premises = tuple(sorted(flags.open_premises - flags.defeated))
    if flags.failed:
        status = OutcomeKind.FAILED
    elif flags.possible_failure:
        status = OutcomeKind.INCOMPLETE
    elif flags.conditional:
        status = OutcomeKind.CONDITIONAL
    elif flags.pending_obstruction:
        status = OutcomeKind.INCOMPLETE
    else:
        status = OutcomeKind.CLOSED
    return DerivationOutcome(
        status=status,
        open_premises=open_premises,
        defeated_premises=defeated,
    )


def _evaluate_dag(
    root: Ref,
    root_witness: Ref,
    dag: _ReachableDag,
    ctx: _EvalContext,
    work: WorkTracker,
) -> DerivationOutcome:
    flags = _EvalFlags(open_premises=set(), defeated=set())
    if any(consumer not in dag.visited for consumer in ctx.discharge_map):
        flags.failed = True
    if (
        type(ctx.snapshot.by_ref[root]) is Claim
        and type(ctx.snapshot.by_ref[root_witness]) is Proof
    ):
        _check_proof_root_target(root, ctx, flags)
    for witness_ref in dag.order:
        work.tick(1)
        _eval_witness(witness_ref, dag.premises_by_witness[witness_ref], ctx, flags)
    work.flush()
    return _finalize_flags(flags)


def evaluate_derivation(
    request: object,
    derivation: object,
    observations: object,
    *,
    budget: Budget,
) -> DerivationOutcome:
    """Validates and evaluates a named derivation over fixed observations."""
    checked_budget = validate_budget(budget)
    reserve_bytes = validate_request_and_observations(request, observations)
    root_witness, raw_discharges = _validate_derivation_envelope(derivation)
    work = WorkTracker(checked_budget)
    total_bytes = reserve_bytes + max(1, len(raw_discharges)) * _DISCHARGE_BYTES
    with checked_budget.reserve(total_bytes):
        root, snapshot = build_snapshot(request, observations, work)
        discharge_map = _build_discharge_map(root_witness, raw_discharges, snapshot.by_ref, work)
        if not _valid_root_binding(root, root_witness, snapshot.by_ref):
            work.flush()
            return DerivationOutcome(OutcomeKind.FAILED, (), ())
        dag = _collect_reachable_dag(root, root_witness, snapshot, discharge_map, work)
        compiled = compile_slice(dag.seed_statements, snapshot, work)
        analysis = solve(compiled.required, compiled.possible, budget=checked_budget, work=work)
        ctx = _EvalContext(
            snapshot=snapshot,
            compiled=compiled,
            analysis=analysis,
            discharge_map=discharge_map,
        )
        return _evaluate_dag(root, root_witness, dag, ctx, work)
