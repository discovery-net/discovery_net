"""Coordinate one bounded, ephemeral assessment over a prevalidated context.

The coordinator acquires evidence. Only evaluation decides what follows from it.
No input, decision or inverse index is shared between calls.
"""

from collections import Counter
from contextlib import ExitStack
from dataclasses import dataclass
from itertools import islice
from typing import Literal

from .context import ContextIndex
from .contracts import Artifact, Ref, Route
from .evaluation import Evaluation, EvaluationOptions, Fact, evaluate, interrupted
from .evidence import EvidenceResolver, LocalObservation
from .identity import _selection_digest
from .planning import Plan, PlanningFailure
from .resources import Budget, BudgetExceeded

type Purpose = Literal["assessment", "local", "route"]
type Mode = Literal["reuse", "rebuild", "rebuild_closure", "replay"]


@dataclass(frozen=True, slots=True)
class Query:
    """A scoped mathematical question and the authorized work for this call."""

    root: Ref
    purpose: Purpose
    route: Route | None
    mode: Mode
    max_candidates: int
    hints: tuple[Ref, ...]

    def selected(self) -> frozenset[Ref]:
        """Identify jobs that must bypass reuse during a named reproduction."""
        if self.route is None:
            return frozenset((self.root,))
        refs = {self.root, self.route.root_witness}
        refs.update(edge.witness for edge in self.route.discharges)
        return frozenset(refs)


@dataclass(frozen=True, slots=True)
class Decision:
    """A complete evaluation step together with its local observations."""

    evaluation: Evaluation
    observations: tuple[tuple[Ref, LocalObservation], ...]
    local: LocalObservation
    stop_reason: str


class Coordinator:
    """Plan each selected closure once, acquiring jobs in dependency order."""

    def __init__(
        self, index: ContextIndex, query: Query, resolver: EvidenceResolver, budget: Budget
    ) -> None:
        self._index = index
        self._query = query
        self._selected = query.selected()
        self._resolver = resolver
        self._budget = budget
        self._retained = ExitStack()
        self._plan = Plan(index, budget=budget)
        self._options = EvaluationOptions(
            local=query.purpose == "local",
            charge=budget.charge,
            witnesses_by_target=index.witnesses_by_target,
            route_digest=(
                _selection_digest(query.route, budget=budget) if query.route is not None else None
            ),
        )
        self._observations: dict[Ref, LocalObservation] = {}
        self._facts: dict[Ref, Fact] = {}
        self._attempts: Counter[Ref | None] = Counter()
        self._settled: tuple[Evaluation, int] | None = None

    def run(self) -> Decision:
        """Acquire the mandatory closure and then only relevant alternatives."""
        with self._retained:
            return self._assess()

    def _assess(self) -> Decision:
        try:
            self._acquire(self._query.root)
            return self._search()
        except BudgetExceeded as exc:
            # Discard an interrupted fixed point. Never strengthen a prior answer.
            if self._settled is not None:
                prior, count = self._settled
                return self._finish(prior, exc.cause.value, count)
            stopped = interrupted(
                self._query.root,
                self._index.by_ref,
                self._facts,
                route=self._query.route,
                cause=exc.cause.value,
                route_digest=self._options.route_digest,
            )
            return self._finish(stopped, exc.cause.value)

    def _search(self) -> Decision:
        query = self._query
        while True:
            decision = evaluate(
                query.root,
                self._index.by_ref,
                self._facts,
                route=query.route,
                options=self._options,
            )
            self._budget.check()
            if query.purpose == "local" or not decision.questions:
                return self._finish(
                    decision, "settled" if decision.within_context_complete else "incomplete"
                )
            if decision.conclusion_settled and (decision.route is None or decision.route.complete):
                # Observations are append-only. Keep just the cursor for a settled snapshot.
                self._settled = decision, len(self._observations)
            witness = self._choose(decision.questions)
            if not self._admit_candidate(witness):
                return self._finish(decision, "candidate_limit")
            self._acquire(witness)

    def _admit_candidate(self, witness: Ref) -> bool:
        if witness in self._selected:
            return True
        if self._attempts.total() >= self._query.max_candidates:
            return False
        self._attempts[self._index.by_ref[witness].target] += 1
        return True

    def _choose(self, questions: tuple[Ref, ...]) -> Ref:
        # Hints can reorder candidates of the same goal only. Never substitute an
        # alternative for an explicitly selected citation or reorder across goals.
        if questions[0] in self._selected:
            return questions[0]
        self._budget.charge(len(questions) + len(self._query.hints))
        by_ref = self._index.by_ref
        # Evaluation may find new goals between attempts. Rebuilding its queues
        # must not return the scheduling turn to the first goal on every call.
        first = min(questions, key=lambda ref: self._attempts[by_ref[ref].target])
        if not self._query.hints:
            return first
        eligible = set(questions)
        for hint in self._query.hints:
            if hint in eligible and by_ref[hint].target == by_ref[first].target:
                return hint
        return first

    def _acquire(self, ref: Ref) -> None:
        self._budget.charge()
        additions = self._plan.extend(ref)
        if isinstance(additions, PlanningFailure):
            status: Literal["incomplete", "rejected"] = (
                "incomplete" if additions.incomplete else "rejected"
            )
            self._record(
                ref,
                LocalObservation(status, cause=additions.cause, subject=ref, culprit=additions.ref),
            )
            return
        for job in self._plan.unobserved(ref, self._facts):
            artifact = self._index.by_ref[job]
            body = self._body(artifact)
            outcome = self._resolve(artifact, selected=ref in self._selected)
            self._record(job, outcome, body)
            if outcome.status == "rejected" and job != ref:
                # Every job on this walk is mandatory for ref. Siblings may
                # still be useful to a different candidate in a later walk.
                culprit = outcome.culprit or job
                failure = LocalObservation(
                    "rejected", "rejected_input", subject=ref, culprit=culprit
                )
                self._record(ref, failure)
                return
        if ref not in self._facts:
            raise RuntimeError("planned closure has no observation for its root")

    def _body(self, artifact: Artifact) -> tuple[Ref, ...]:
        """Carry the whole conservative footprint, including unused imports."""
        self._budget.charge(1 + len(artifact.dependencies))
        count = len(artifact.assumptions) + sum(
            len(self._facts[parent].premises) for parent in artifact.dependencies
        )
        self._budget.charge(count)
        # Direct edges may expand quadratically. Hold the deduplicated footprint
        # for the full evaluation, in addition to space for the temporary set.
        with self._budget.reserve(96 * count):
            premises = set(artifact.assumptions)
            for parent in artifact.dependencies:
                premises.update(self._facts[parent].premises)
            self._budget.charge(len(premises))
            if premises:
                self._retained.enter_context(self._budget.reserve(64 * len(premises)))
            return tuple(sorted(premises))

    def _resolve(self, artifact: Artifact, *, selected: bool) -> LocalObservation:
        required = artifact.assumptions + artifact.dependencies
        if artifact.target is not None:
            required += (artifact.target,)
        self._budget.charge(1 + len(required))
        rejected = [parent for parent in required if self._facts[parent].outcome == "rejected"]
        if rejected:
            parent = min(rejected)
            culprit = self._facts[parent].culprit or parent
            return LocalObservation(
                "rejected", "rejected_input", subject=artifact.ref, culprit=culprit
            )
        if any(self._facts[parent].outcome != "accepted" for parent in required):
            return LocalObservation("incomplete", cause="incomplete_input")
        mode = self._query.mode
        if mode == "replay":
            # The experimental store has observations only, no authenticated binaries.
            return LocalObservation("incomplete", cause="missing_bundle")
        force = (mode == "rebuild_closure" and selected) or (
            mode != "reuse" and artifact.ref in self._selected
        )
        return self._resolver.resolve(
            artifact, self._observations, budget=self._budget, force=force
        )

    def _record(
        self,
        ref: Ref,
        observation: LocalObservation,
        premises: tuple[Ref, ...] = (),
    ) -> None:
        self._observations[ref] = observation
        self._facts[ref] = Fact(
            observation.status,
            premises,
            observation.instance,
            observation.cause,
            culprit=observation.culprit,
        )

    def _finish(self, decision: Evaluation, reason: str, count: int | None = None) -> Decision:
        local = self._observations.get(self._query.root, LocalObservation("unattempted"))
        observations = islice(self._observations.items(), count)
        return Decision(decision, tuple(sorted(observations)), local, reason)
