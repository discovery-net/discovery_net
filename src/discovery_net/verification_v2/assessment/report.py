"""Project one solver result onto ordinary, citation and provenance views."""

from collections import defaultdict, deque
from collections.abc import Mapping
from dataclasses import replace

from ..contracts import Artifact, Kind, Ref, Route
from ..inference.model import Solver, Truth, Work
from . import citation, compiler, coverage, verdict
from .model import (
    Assessment,
    Completeness,
    Conflict,
    Evaluation,
    Fact,
    Obligation,
    RouteAssessment,
    Sign,
    Snapshot,
    State,
    Status,
    Support,
)


def _rounds(state: State, rows: tuple[Support, ...], work: Work) -> dict[Ref, int]:
    """Measure witness heights on the already solved positive dependency graph.

    Each usable head expands once at its minimum height. Both signs retain
    their grounding round even when the conclusion itself is quarantined.
    """
    consumers: dict[Ref, list[Support]] = defaultdict(list)
    missing: dict[Ref, int] = {}
    ready: deque[tuple[Support, int]] = deque()
    for row in rows:
        work.spend(1 + len(row.premises))
        missing[row.witness] = len(row.premises)
        if not row.premises:
            ready.append((row, 1))
        for premise in row.premises:
            consumers[premise].append(row)

    heights = {}
    while ready:
        work.spend()
        row, depth = ready.popleft()
        heights[row.witness] = depth
        if row.sign == "negative" or state.usable(row.target).observed != Truth.TRUE:
            continue
        waiting = consumers.pop(row.target, [])
        work.spend(2 * len(waiting))
        for consumer in waiting:
            missing[consumer.witness] -= 1
        ready.extend((item, depth + 1) for item in waiting if not missing[item.witness])
    return heights


def _ranked(state: State, rows: tuple[Support, ...]) -> tuple[Support, ...]:
    work = Work(state.snapshot.meter)
    heights = _rounds(state, rows, work)
    work.spend(len(rows) * (2 + len(rows).bit_length()))
    ordered = sorted(rows, key=lambda row: (heights.get(row.witness, len(rows) + 1), row.witness))
    return tuple(replace(row, grounding_round=heights.get(row.witness)) for row in ordered)


def _conflicts(state: State, rows: tuple[Support, ...]) -> tuple[Conflict, ...]:
    work = Work(state.snapshot.meter)
    work.spend(len(rows) * (2 + len(rows).bit_length()))
    positive: dict[Ref, list[Ref]] = defaultdict(list)
    negative: dict[Ref, list[Ref]] = defaultdict(list)
    provisional: set[Ref] = set()
    for row in rows:
        if row.grounding_round is None:
            continue
        side = positive if row.sign == "positive" else negative
        side[row.target].append(row.witness)
        work.spend(len(row.premises))
        if any(state.usable(p).lower is not Truth.TRUE for p in row.premises):
            provisional.add(row.target)
    return tuple(
        Conflict(
            ref, tuple(positive[ref]), tuple(negative[ref]), established=ref not in provisional
        )
        for ref in sorted(positive.keys() & negative.keys())
    )


def _rejected_inputs(snapshot: Snapshot) -> tuple[tuple[Ref, Ref], ...]:
    """Explain derived rejections separately from the original local observations."""
    work = Work(snapshot.meter)
    work.spend(len(snapshot.facts))
    rows = [
        (ref, fact.culprit)
        for ref, fact in snapshot.facts.items()
        if fact.outcome == "rejected"
        and fact.cause == "rejected_input"
        and fact.culprit is not None
    ]
    work.spend(len(rows) * (1 + len(rows).bit_length()))
    return tuple(sorted(rows))


def assess(snapshot: Snapshot, *, solve: Solver) -> Evaluation:
    """Use one shared interpretation for all fields and remaining work."""
    state, rows = compiler.infer(snapshot, solve)
    ordinary = verdict.assess(state)
    selected = citation.assess(state)
    scope = coverage.review(state, ordinary, selected)
    if ordinary.completeness.outcome_settled and scope.complete:
        ordinary = replace(ordinary, completeness=Completeness(True, True))
    supports = _ranked(state, rows)
    return Evaluation(
        assessment=ordinary,
        supports=supports,
        obligations=scope.obligations,
        conflicts=_conflicts(state, supports),
        route=selected.assessment if selected else None,
        outstanding=scope.questions,
        rejected_inputs=_rejected_inputs(snapshot),
    )


def interrupted_route(route: Route, root: Artifact, digest: bytes) -> RouteAssessment:
    """No part of an unfinished inference can certify a selected use."""
    sign: Sign | None = None
    if root.kind == Kind.PROOF:
        sign = "positive"
    elif root.kind == Kind.REFUTATION:
        sign = "negative"
    selected = {route.root_witness}
    selected.update(edge.witness for edge in route.discharges)
    return RouteAssessment(
        selection=route,
        selection_digest=digest,
        sign=sign,
        outcome="incomplete",
        completeness=Completeness(False),
        open_leaves=(),
        defeated=(),
        unexamined=tuple(sorted(selected)),
        instances=(),
        grounded=None,
        blockers=(),
    )


def interrupted(
    item: Artifact, facts: Mapping[Ref, Fact], cause: str, route: RouteAssessment | None
) -> Evaluation:
    """Project only pre-reserved, local information on interruption."""
    fact = facts.get(item.ref)
    rejected = fact is not None and fact.outcome == "rejected"
    status: Status = "failed" if rejected else "unverifiable"
    body = set(item.assumptions) if not rejected else set()
    if fact is not None and not rejected:
        body.update(fact.premises)
    remaining = tuple(sorted(p for p in body if p in facts and facts[p].outcome == "accepted"))
    assessment = Assessment(
        kind=item.kind,
        status=status,
        declaration=item.declaration,
        target=item.target,
        grounded=(),
        refuted=(),
        remaining=remaining,
        observed_status=status,
        certified_sign=None,
        completeness=Completeness(rejected),
    )
    return Evaluation(
        assessment=assessment,
        supports=(),
        obligations=(Obligation(item.ref, "incomplete", cause),),
        conflicts=(),
        route=route,
        outstanding=(),
    )
