"""Discover outstanding checks from the admitted reverse index and exact bodies."""

from collections import defaultdict
from collections.abc import Iterator
from dataclasses import dataclass
from enum import IntFlag, auto
from typing import Literal

from ..contracts import Kind, Ref
from ..inference.model import Truth
from .model import Assessment, Obligation, RouteAssessment, Snapshot, State


@dataclass(frozen=True, slots=True)
class Coverage:
    """Ordinary explanation coverage, with outstanding checks for both scopes."""

    complete: bool
    questions: tuple[Ref, ...]
    obligations: tuple[Obligation, ...]


class _Use(IntFlag):
    VERDICT = auto()
    EXPLANATION = auto()
    ROUTE = auto()


@dataclass(frozen=True, slots=True)
class _Need:
    claim: Ref
    candidate: Ref | None
    reason: Literal["statement", "candidate", "selected", "defeated_sibling"]
    uses: _Use


class _Discovery:
    def __init__(self, state: State) -> None:
        self.state = state
        self.snapshot = state.snapshot
        self.needs: list[_Need] = []
        self.todo: list[tuple[Ref, _Use]] = []
        self.visited: set[tuple[Ref, _Use]] = set()
        self.named: set[Ref] = set()

    def ordinary(self, assessment: Assessment) -> None:
        root = self.snapshot.root
        uses = _Use.EXPLANATION
        if assessment.status == "unverifiable" or self.snapshot.local:
            uses |= _Use.VERDICT
        if root.kind in (Kind.CLAIM, Kind.AXIOM):
            self.todo.append((root.ref, uses))
        elif root.kind == Kind.DEFINITION:
            if self.snapshot.fact(root.ref).outcome != "accepted":
                self.needs.append(_Need(root.ref, None, "statement", uses))
        else:
            self._candidate(root.target or root.ref, root.ref, uses)

    def selected(self, witness: Ref) -> None:
        self.snapshot.meter.charge(1)
        if witness in self.named:
            return
        self.named.add(witness)
        target = self.snapshot.artifacts[witness].target
        if target is not None and target in self.state.atoms:
            self.todo.append((target, _Use.ROUTE))
        self._candidate(target or witness, witness, _Use.ROUTE, selected=True)

    def _defeated(self, body: tuple[Ref, ...]) -> set[Ref]:
        defeated: set[Ref] = set()
        for premise in body:
            self.snapshot.meter.charge(1)
            if self.state.negative(premise).lower == Truth.TRUE:
                defeated.add(premise)
        return defeated

    def _candidate(self, claim: Ref, witness: Ref, uses: _Use, *, selected: bool = False) -> None:
        if not selected and uses == _Use.ROUTE and witness in self.named:
            return
        outcome = self.snapshot.fact(witness).outcome
        if outcome != "accepted":
            self.needs.append(_Need(claim, witness, "selected" if selected else "candidate", uses))
            if outcome == "rejected":
                return

        # Even a timed-out check can have known required premises. Defeat must
        # persist across completions to exclude a sibling from this occurrence.
        # The sibling can still be reached through another edge or the route.
        body = self.snapshot.body(witness)
        defeated = self._defeated(body) if uses != _Use.ROUTE and len(body) > 1 else set()
        for premise in body:
            self.snapshot.meter.charge(1)
            if defeated and premise not in defeated:
                self.needs.append(_Need(premise, witness, "defeated_sibling", _Use(0)))
            else:
                self.todo.append((premise, uses))

    def expand(self) -> None:
        while self.todo:
            self.snapshot.meter.charge(1)
            goal, uses = self.todo.pop()
            if (goal, uses) in self.visited:
                continue
            self.visited.add((goal, uses))
            self.needs.append(_Need(goal, None, "statement", uses))
            if uses != _Use.ROUTE and self.snapshot.fact(goal).outcome != "accepted":
                continue
            for witness in self.snapshot.by_target.get(goal, ()):
                self.snapshot.meter.charge(1)
                self._candidate(goal, witness, uses)


def _open(state: State, goal: Ref) -> Obligation | None:
    negative = state.negative(goal).observed
    if negative == Truth.TRUE or state.usable(goal).observed == Truth.TRUE:
        return None
    if negative == Truth.UNDEFINED:
        return Obligation(goal, "unresolved_negative")
    if state.snapshot.artifacts[goal].kind == Kind.AXIOM:
        return Obligation(goal, "custom_axiom")
    return Obligation(goal, "open_claim")


def _positive_premises(state: State, goal: Ref) -> Iterator[Ref]:
    """A refuted premise blocks a proof independently of positive cycles."""
    snapshot = state.snapshot
    for witness in snapshot.by_target.get(goal, ()):
        snapshot.meter.charge(1)
        if snapshot.artifacts[witness].kind != Kind.PROOF:
            continue
        if snapshot.fact(witness).outcome != "accepted":
            continue
        body = snapshot.body(witness)
        snapshot.meter.charge(len(body))
        if not any(state.negative(p).observed == Truth.TRUE for p in body):
            snapshot.meter.charge(len(body))
            yield from body


def _mark_cycles(state: State, obligations: dict[Ref, Obligation]) -> None:
    """Remove sinks to leave open claims depending on a positive support cycle."""
    snapshot = state.snapshot
    snapshot.meter.charge(len(obligations))
    counts = {ref: 0 for ref, row in obligations.items() if row.kind == "open_claim"}
    consumers: dict[Ref, list[Ref]] = defaultdict(list)
    for goal in counts:
        snapshot.meter.charge(1)
        inputs = {p for p in _positive_premises(state, goal) if p in counts}
        counts[goal] = len(inputs)
        for premise in inputs:
            snapshot.meter.charge(1)
            consumers[premise].append(goal)
    snapshot.meter.charge(len(counts))
    sinks = [goal for goal, count in counts.items() if not count]

    def discard(sink: Ref) -> None:
        for consumer in consumers.get(sink, ()):
            snapshot.meter.charge(1)
            counts[consumer] -= 1
            if not counts[consumer]:
                sinks.append(consumer)

    while sinks:
        snapshot.meter.charge(1)
        discard(sinks.pop())
    for goal, count in counts.items():
        snapshot.meter.charge(1)
        if count:
            obligations[goal] = Obligation(goal, "circular_dependence")


def _obligation(state: State, need: _Need) -> Obligation | None:
    ref = need.candidate or need.claim
    fact = state.snapshot.fact(ref)
    if fact.cause == "missing_input" and fact.culprit is not None:
        return Obligation(fact.culprit, "missing_input", fact.cause)
    if fact.outcome in ("unattempted", "incomplete"):
        return Obligation(ref, fact.outcome, fact.cause)
    if fact.outcome == "accepted" and need.candidate is None:
        return _open(state, need.claim)
    return None


def _questions(snapshot: Snapshot, jobs: dict[Ref, tuple[int, Ref]]) -> tuple[Ref, ...]:
    snapshot.meter.charge(len(jobs) * (1 + len(jobs).bit_length()))
    return tuple(sorted(jobs, key=lambda witness: (*jobs[witness], witness)))


def review(state: State, assessment: Assessment, route: RouteAssessment | None) -> Coverage:
    """Use the same pending rows for scheduling and ordinary completeness."""
    discovery = _Discovery(state)
    discovery.ordinary(assessment)
    if route is not None and not route.complete:
        discovery.selected(route.selection.root_witness)
        for edge in route.selection.discharges:
            discovery.selected(edge.witness)
    discovery.expand()

    snapshot = state.snapshot
    obligations: dict[Ref, Obligation] = {}
    jobs: dict[Ref, tuple[int, Ref]] = {}
    complete = True
    for need in discovery.needs:
        snapshot.meter.charge(1)
        if not need.uses:
            continue
        if row := _obligation(state, need):
            obligations[row.ref] = row
        candidate = need.candidate
        outcome = snapshot.fact(candidate or need.claim).outcome
        if outcome in ("unattempted", "incomplete") and need.uses & _Use.EXPLANATION:
            complete = False
        if snapshot.local or candidate is None or outcome != "unattempted":
            continue
        if candidate == snapshot.root.ref or (
            snapshot.route and candidate == snapshot.route.root_witness
        ):
            priority = (0, need.claim)
        else:
            priority = (1 if need.reason == "selected" else 2, need.claim)
        jobs[candidate] = min(priority, jobs.get(candidate, priority))

    _mark_cycles(state, obligations)
    snapshot.meter.charge(len(obligations) * (1 + len(obligations).bit_length()))
    ordered = tuple(obligations[ref] for ref in sorted(obligations))
    return Coverage(complete, _questions(snapshot, jobs), ordered)
