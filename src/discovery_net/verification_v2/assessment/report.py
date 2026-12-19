"""Project one solver result onto ordinary, citation and provenance views."""

from collections import defaultdict, deque
from collections.abc import Mapping
from dataclasses import replace

from ..contracts import Artifact, Kind, Ref, Route
from ..inference.model import Solver, Truth, Work
from . import citation, compiler, coverage, verdict
from .model import (
    Assessment,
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


def _conflicts(snapshot: Snapshot, rows: tuple[Support, ...]) -> tuple[Conflict, ...]:
    work = Work(snapshot.meter)
    work.spend(len(rows) * (2 + len(rows).bit_length()))
    positive: dict[Ref, list[Ref]] = defaultdict(list)
    negative: dict[Ref, list[Ref]] = defaultdict(list)
    for row in rows:
        if row.grounding_round is not None:
            side = positive if row.sign == "positive" else negative
            side[row.target].append(row.witness)
    return tuple(
        Conflict(ref, tuple(positive[ref]), tuple(negative[ref]))
        for ref in sorted(positive.keys() & negative.keys())
    )


def assess(snapshot: Snapshot, *, solve: Solver) -> Evaluation:
    """Use one shared interpretation for all fields and remaining work."""
    state, rows = compiler.infer(snapshot, solve)
    ordinary = verdict.assess(state)
    selected = citation.assess(state)
    scope = coverage.review(state, ordinary, selected)
    settled = verdict.settled(state, ordinary)
    supports = _ranked(state, rows)
    return Evaluation(
        assessment=ordinary,
        supports=supports,
        obligations=scope.obligations,
        conflicts=_conflicts(snapshot, supports),
        conclusion_settled=settled,
        within_context_complete=settled and scope.complete,
        route=selected,
        questions=scope.questions,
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
        complete=False,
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
    body = set(item.assumptions)
    if fact is not None:
        body.update(fact.premises)
    remaining = tuple(sorted(p for p in body if p in facts and facts[p].outcome == "accepted"))
    assessment = Assessment(
        item.kind, status, item.declaration, item.target, (), (), remaining, status, None
    )
    return Evaluation(
        assessment, (), (Obligation(item.ref, "incomplete", cause),), (), rejected, False, route, ()
    )
