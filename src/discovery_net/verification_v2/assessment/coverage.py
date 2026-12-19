"""Discover relevant checks using the admitted index and the current bounds."""

from collections import defaultdict
from collections.abc import Iterator
from dataclasses import dataclass

from ..contracts import Artifact, Kind, Ref
from ..inference.model import Truth, Work
from .citation import Citation
from .model import Assessment, Obligation, Purpose, Question, State

_EXPLANATIONS = Purpose.EXPLANATION | Purpose.ROUTE_EXPLANATION
type _Signature = tuple[Kind, frozenset[Ref], frozenset[Ref]]


@dataclass(frozen=True, slots=True)
class Coverage:
    """Ordinary explanation coverage, with outstanding checks for both scopes."""

    complete: bool
    questions: tuple[Question, ...]
    obligations: tuple[Obligation, ...]


def _signature(work: Work, witness: Artifact) -> _Signature:
    """Within a single target, equal mandatory inputs imply equal effective bodies."""
    work.spend(len(witness.assumptions) + len(witness.dependencies))
    return witness.kind, frozenset(witness.assumptions), frozenset(witness.dependencies)


def _represented(state: State, goal: Ref, work: Work) -> set[_Signature]:
    """A conflict explanation seeks distinct rules, keeping every observed witness."""
    snapshot = state.snapshot
    signatures: set[_Signature] = set()
    for ref in snapshot.by_target.get(goal, ()):
        work.spend()
        if snapshot.fact(ref).outcome != "accepted":
            continue
        body = snapshot.body(ref)
        work.spend(len(body))
        if all(state.usable(p).lower is Truth.TRUE for p in body):
            signatures.add(_signature(work, snapshot.artifacts[ref]))
    return signatures


def _input_uses(uses: Purpose) -> Purpose:
    """An available prerequisite can independently rule out its blocked consumer."""
    return Purpose.REQUIRED_INPUT | (uses & (_EXPLANATIONS | Purpose.DECISIVE_CHALLENGE))


class _Discovery:
    def __init__(self, state: State) -> None:
        self.state = state
        self.work = Work(state.snapshot.meter)
        self.snapshot = state.snapshot
        self.complete = True
        self.obligations: dict[Ref, Obligation] = {}
        self.jobs: dict[Ref, Purpose] = {}
        self.todo: list[tuple[Ref, Purpose, Kind | None]] = []
        self.visited: set[tuple[Ref, Purpose, Kind | None]] = set()
        self.blocked: list[tuple[Ref, Purpose]] = []

    def ordinary(self, assessment: Assessment) -> None:
        root = self.snapshot.root
        uses = Purpose.EXPLANATION
        if not assessment.completeness.outcome_settled:
            uses |= Purpose.UNRESOLVED_SUPPORT
        if root.kind in (Kind.CLAIM, Kind.AXIOM):
            self.todo.append((root.ref, uses, None))
        else:
            self._candidate(root.ref, uses, direct=True)

    def selected(self, citation: Citation) -> None:
        """Only the named steps and opposition to their endpoints can affect a citation."""
        route = citation.assessment
        if route.complete:
            return
        if route.outcome == "failed":
            # A checked derivation defeated at one endpoint can still explain
            # the other endpoints. Do not extend invalid or unchecked paths.
            self.work.spend(len(route.blockers))
            if route.unexamined or any(row.kind == "rejected_check" for row in route.blockers):
                return
        root = route.selection.root_witness
        for ref in citation.ready:
            self.work.spend()
            named = Purpose.SELECTED_WITNESS
            if ref == root:
                named |= Purpose.SELECTED_ROOT
            self._check(ref, named | Purpose.ROUTE_EXPLANATION)

        uses = Purpose.ROUTE_EXPLANATION
        if not route.completeness.outcome_settled:
            uses |= Purpose.DECISIVE_CHALLENGE
        for statement, role in citation.opponents:
            self.work.spend()
            self.todo.append((statement, uses, role))

    def _check(self, ref: Ref, uses: Purpose) -> None:
        fact = self.snapshot.fact(ref)
        if fact.outcome not in ("unattempted", "incomplete"):
            return
        if uses & Purpose.EXPLANATION:
            self.complete = False
        if fact.cause == "missing_input" and fact.culprit is not None:
            self.obligations[fact.culprit] = Obligation(fact.culprit, "missing_input", fact.cause)
            if not self.snapshot.local:
                self.blocked.append((ref, _input_uses(uses)))
            return
        self.obligations[ref] = Obligation(ref, fact.outcome, fact.cause)
        if fact.outcome == "unattempted" and not self.snapshot.local:
            self.jobs[ref] = self.jobs.get(ref, Purpose(0)) | uses

    def _prerequisites(self) -> None:
        """A missing sibling cannot protect a check from definitive rejection.

        Follow only encountered incomplete closures. A fresh import is itself
        a question and its acquisition will plan the rest of its closure.
        """
        seen: set[tuple[Ref, Purpose]] = set()
        while self.blocked:
            self.work.spend()
            consumer, uses = self.blocked.pop()
            if (consumer, uses) in seen:
                continue
            seen.add((consumer, uses))
            artifact = self.snapshot.artifacts[consumer]
            self.work.spend(1 + len(artifact.assumptions) + len(artifact.dependencies))
            available = (ref for ref in artifact.required if ref in self.snapshot.artifacts)
            for ref in available:
                self._check(ref, uses)

    def _candidate(self, ref: Ref, uses: Purpose, *, direct: bool = False) -> None:
        self._check(ref, uses)
        if self.snapshot.fact(ref).outcome == "rejected":
            return

        # A stable defeat rules out the conjunction. Keep every premise of
        # the root, because its report promises an individual classification.
        body = self.snapshot.body(ref)
        self.work.spend(2 * len(body))
        defeated = not direct and any(self.state.negative(p).lower is Truth.TRUE for p in body)
        if defeated:
            # An optional conflict can still explain the defeat, but it
            # cannot rescue this rule or outrank another live alternative.
            uses &= _EXPLANATIONS
        for premise in body:
            if not defeated or self.state.negative(premise).lower is Truth.TRUE:
                self.todo.append((premise, uses, None))

    def _blocked_candidate(self, ref: Ref, uses: Purpose) -> None:
        """An interrupted check can still expose a refutable open input.

        Seek that explanation only for observed blockers. A settled defeat
        ends the branch, including work on independent siblings.
        """
        if self.snapshot.fact(ref).outcome != "incomplete":
            return
        body = self.snapshot.body(ref)
        self.work.spend(2 * len(body))
        if any(self.state.negative(p).lower is Truth.TRUE for p in body):
            return
        for p in body:
            if (
                self.state.usable(p).upper is Truth.FALSE
                and self.state.negative(p).upper is not Truth.FALSE
            ):
                self.todo.append((p, uses & _EXPLANATIONS, Kind.REFUTATION))

    def expand(self) -> None:
        while self.todo:
            self.work.spend()
            item = self.todo.pop()
            if item in self.visited:
                continue
            self.visited.add(item)
            goal, uses, kind = item
            fact = self.snapshot.fact(goal)
            if fact.outcome == "rejected":
                continue
            if fact.outcome == "accepted" and (row := _open(self.state, goal)):
                self.obligations[goal] = row
            elif uses & Purpose.EXPLANATION:
                self._check(goal, _input_uses(uses))
            self._alternatives(goal, uses, kind)
        self._prerequisites()

    def _alternatives(self, goal: Ref, uses: Purpose, kind: Kind | None) -> None:
        positive, negative = self.state.positive(goal), self.state.negative(goal)
        conflict = positive.lower is negative.lower is Truth.TRUE
        represented = _represented(self.state, goal, self.work) if conflict else set()
        for ref in self.snapshot.by_target.get(goal, ()):
            self.work.spend()
            item = self.snapshot.artifacts[ref]
            role = item.kind
            if kind is not None and role != kind:
                continue
            own, other = (positive, negative) if role == Kind.PROOF else (negative, positive)
            checked = self.snapshot.fact(ref).outcome == "accepted"
            # A stable side makes even observed conditional alternatives
            # irrelevant to this goal. Their evidence stays in the report.
            # A conflict still needs all distinct grounded explanations.
            if own.lower is Truth.TRUE and not conflict:
                continue
            if conflict and not checked and _signature(self.work, item) in represented:
                continue
            if not checked and ref not in self.state.viable:
                self._blocked_candidate(ref, uses)
                continue
            reasons = uses
            if own.lower is Truth.TRUE:
                reasons &= _EXPLANATIONS
            elif other.observed is Truth.TRUE and uses & Purpose.UNRESOLVED_SUPPORT:
                reasons |= Purpose.DECISIVE_CHALLENGE
            self._candidate(ref, reasons)

    def result(self) -> Coverage:
        _mark_cycles(self.state, self.obligations, self.work)
        count = len(self.obligations) + len(self.jobs)
        self.work.spend(count)
        # The coordinator sorts its final obligations once under the output
        # reserve. The scheduler ranks by explicit keys, never discovery order.
        if self.snapshot.canonical:
            self.work.spend(count * count.bit_length())
            obligations = tuple(self.obligations[ref] for ref in sorted(self.obligations))
            jobs = sorted(self.jobs)
        else:
            obligations = tuple(self.obligations.values())
            jobs = list(self.jobs)
        questions = tuple(
            Question(ref, self.snapshot.artifacts[ref].target or ref, self.jobs[ref])
            for ref in jobs
        )
        return Coverage(self.complete, questions, obligations)


def _open(state: State, goal: Ref) -> Obligation | None:
    negative = state.negative(goal).observed
    if negative == Truth.TRUE or state.usable(goal).observed == Truth.TRUE:
        return None
    if negative == Truth.UNDEFINED:
        return Obligation(goal, "unresolved_negative")
    if state.snapshot.artifacts[goal].kind == Kind.AXIOM:
        return Obligation(goal, "custom_axiom")
    return Obligation(goal, "open_claim")


def _positive_premises(state: State, goal: Ref, work: Work) -> Iterator[Ref]:
    """A refuted premise blocks a proof independently of positive cycles."""
    snapshot = state.snapshot
    for witness in snapshot.by_target.get(goal, ()):
        work.spend()
        if snapshot.artifacts[witness].kind != Kind.PROOF:
            continue
        if snapshot.fact(witness).outcome != "accepted":
            continue
        body = snapshot.body(witness)
        work.spend(len(body))
        if not any(state.negative(p).observed == Truth.TRUE for p in body):
            work.spend(len(body))
            yield from body


def _mark_cycles(state: State, obligations: dict[Ref, Obligation], work: Work) -> None:
    """Remove sinks to leave open claims depending on a positive support cycle."""
    work.spend(len(obligations))
    counts = {ref: 0 for ref, row in obligations.items() if row.kind == "open_claim"}
    consumers: dict[Ref, list[Ref]] = defaultdict(list)
    for goal in counts:
        work.spend()
        inputs = {p for p in _positive_premises(state, goal, work) if p in counts}
        counts[goal] = len(inputs)
        for premise in inputs:
            work.spend()
            consumers[premise].append(goal)
    work.spend(len(counts))
    sinks = [goal for goal, count in counts.items() if not count]

    def discard(sink: Ref) -> None:
        for consumer in consumers.get(sink, ()):
            work.spend()
            counts[consumer] -= 1
            if not counts[consumer]:
                sinks.append(consumer)

    while sinks:
        work.spend()
        discard(sinks.pop())
    for goal, count in counts.items():
        work.spend()
        if count:
            obligations[goal] = Obligation(goal, "circular_dependence")


def review(state: State, assessment: Assessment, route: Citation | None) -> Coverage:
    """Combine all uses before scheduling a single check per artifact."""
    discovery = _Discovery(state)
    discovery.ordinary(assessment)
    if route is not None:
        discovery.selected(route)
    discovery.expand()
    return discovery.result()
