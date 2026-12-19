"""Coordinate one bounded, ephemeral assessment over a prevalidated context.

The coordinator acquires evidence. Only evaluation decides what follows from it.
No input, decision or inverse index is shared between calls.
"""

from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, replace
from itertools import islice
from typing import Literal

from .context import ContextIndex
from .contracts import Artifact, Ref, Route
from .evaluation import Evaluation, EvaluationOptions, Fact, evaluate, interrupted
from .evidence import EvidenceResolver, LocalObservation, Mode
from .identity import _selection_digest
from .planning import Plan, PlanningFailure
from .resources import Budget, BudgetCause, BudgetExceeded, Limits
from .scheduling import Batch, Scheduler

type Purpose = Literal["assessment", "local", "route"]

_PROBE_SECONDS = 5.0
_PROBE_BYTES = 1024**3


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
        """Identify the requested artifact and every explicitly cited witness."""
        if self.route is None:
            return frozenset((self.root,))
        refs = {self.root, self.route.root_witness}
        refs.update(edge.witness for edge in self.route.discharges)
        return frozenset(refs)

    def rebuilds(
        self, selected: frozenset[Ref], index: ContextIndex, budget: Budget
    ) -> frozenset[Ref]:
        """Bind reuse policy to the selected inputs, independent of acquisition order."""
        if self.mode == "rebuild":
            return selected
        if self.mode != "rebuild_closure":
            return frozenset()

        required = set(selected)
        pending = list(selected)
        while pending:
            item = index.by_ref[pending.pop()]
            budget.charge(2 + len(item.dependencies) + len(item.assumptions))
            new = {ref for ref in item.required if ref in index.by_ref and ref not in required}
            required.update(new)
            pending.extend(new)
        return frozenset(required)


@dataclass(frozen=True, slots=True)
class Decision:
    """A complete evaluation step together with its local observations."""

    evaluation: Evaluation
    observations: tuple[tuple[Ref, LocalObservation], ...]
    local: LocalObservation
    stop_reason: str
    limited_probes: tuple[Ref, ...] = ()


class Coordinator:
    """Plan each selected closure once, acquiring jobs in dependency order."""

    def __init__(
        self, index: ContextIndex, query: Query, resolver: EvidenceResolver, budget: Budget
    ) -> None:
        self._index = index
        self._query = query
        self._resolver = resolver
        self._budget = budget
        self._retained = ExitStack()
        self._snapshot = ExitStack()
        # Fixed rows, derived rejections, conflicts, obligations and typed questions.
        # Expanded bodies and their per-occurrence blockers are added as we learn them.
        edges = len(query.route.discharges) if query.route is not None else 0
        self._output_bytes = 1024 + 768 * len(index.by_ref) + 192 * edges
        self._plan = Plan(index, budget=budget)
        self._options = EvaluationOptions(
            local=query.purpose == "local",
            meter=budget,
            witnesses_by_target=index.witnesses_by_target,
            consumers_by_input=index.consumers_by_input,
            direct_edge_count=index.direct_edge_count,
            canonical=False,
            route_digest=(
                _selection_digest(query.route, budget=budget) if query.route is not None else None
            ),
        )
        self._observations: dict[Ref, LocalObservation] = {}
        self._facts: dict[Ref, Fact] = {}
        self._limited: list[Ref] = []
        self._settled: tuple[Evaluation, int] | None = None

    @contextmanager
    def run(self) -> Iterator[Decision]:
        """Keep the result and its observations reserved through report projection."""
        # Prepay for canonical observation order and the conservative interruption
        # report. After cancellation we can no longer request space or charge work.
        count = len(self._index.by_ref)
        route = self._query.route
        edges = len(route.discharges) if route is not None else 0
        self._budget.charge(2 * count * count.bit_length() + edges * edges.bit_length())
        hints = self._query.hints
        with (
            self._budget.reserve(1024 + 512 * count + 256 * edges + 96 * len(hints)),
            self._retained,
            self._snapshot,
        ):
            self._scheduler = Scheduler(
                hints=hints, max_candidates=self._query.max_candidates, meter=self._budget
            )
            self._selected = self._query.selected()
            self._forced = self._query.rebuilds(self._selected, self._index, self._budget)
            yield self._assess()

    def _assess(self) -> Decision:
        try:
            self._acquire(self._query.root)
            self._blocked = frozenset() if self._options.local else self._plan.blocked_inputs()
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
        while True:
            step = self._evaluate()
            if isinstance(step, Decision):
                return step
            self._acquire_batch(step)

    def _acquire_batch(self, batch: Batch) -> None:
        """Reassess immediately if a required step rejects the selection."""
        for ref in batch.refs:
            # A prior closure in this batch may already have acquired the job.
            if ref not in self._facts:
                self._acquire(ref, probe=batch.kind == "probe")
            if batch.kind == "named" and self._facts[ref].outcome == "rejected":
                return

    def _evaluate(self) -> Decision | Batch:
        query = self._query
        with ExitStack() as output:
            output.enter_context(self._budget.reserve(self._output_bytes))
            decision = evaluate(
                query.root,
                self._index.by_ref,
                self._facts,
                route=query.route,
                options=self._options,
            )
            route = decision.route
            if decision.conclusion_settled or (route and route.completeness.outcome_settled):
                # Settlement survives additional evidence. Save both views at the same
                # observation prefix, even if only one question has been decided.
                self._settled = decision, len(self._observations)
                self._snapshot.close()
                self._snapshot.enter_context(output.pop_all())
            self._budget.check()
            jobs = self._next(decision)
            if isinstance(jobs, str):
                self._retained.enter_context(output.pop_all())
                return self._finish(decision, jobs)
            return jobs

    def _next(self, decision: Evaluation) -> Batch | str:
        jobs = self._scheduler.select(decision.outstanding, blocked=self._blocked)
        if jobs != "settled":
            return jobs
        route = decision.route
        complete = decision.within_context_complete and (route is None or route.complete)
        return "settled" if complete else "incomplete"

    def _acquire(self, ref: Ref, *, probe: bool = False) -> None:
        """Use one clock for planning and every new job in this closure."""
        budget = self._budget
        if probe:
            limits = Limits(
                seconds=_PROBE_SECONDS, transient_bytes=_PROBE_BYTES, work=budget.work_remaining
            )
            budget = budget.tighten(limits, stage="probe")

        job = ref
        try:
            for job in self._jobs(ref, budget):
                result = self._check_job(job, budget)
                if result.status == "rejected" and job != ref:
                    # Every job on this walk is mandatory for ref. Siblings may
                    # still be useful to a different candidate in a later walk.
                    self._reject_input(ref, result.culprit or job)
                    return
        except BudgetExceeded as exc:
            if not probe or exc.cause == BudgetCause.CANCELLED:
                raise
            self._defer(ref, job)
            return
        if ref not in self._facts:
            raise RuntimeError("planned closure has no observation for its root")

    def _defer(self, ref: Ref, job: Ref) -> None:
        """Avoid spending a new probe on the same interrupted prerequisite."""
        self._budget.check()
        self._limited.append(ref)
        # Completed jobs remain in the observation prefix. Interrupted work
        # contributes no evidence. A dependent can still get a full turn.
        for affected in self._plan.affected_by(frozenset((job,))):
            self._scheduler.defer(affected)

    def _jobs(self, ref: Ref, budget: Budget) -> tuple[Ref, ...]:
        budget.charge()
        additions = self._plan.using(budget).extend(ref, observed=self._observations)
        if not isinstance(additions, PlanningFailure):
            return additions
        status: Literal["incomplete", "rejected"] = (
            "incomplete" if additions.incomplete else "rejected"
        )
        if additions.premises:
            self._retained.enter_context(budget.reserve(64 * len(additions.premises)))
        failure = LocalObservation(
            status, cause=additions.cause, subject=ref, culprit=additions.ref
        )
        self._record(ref, failure, additions.premises)
        return ()

    def _reject_input(self, ref: Ref, culprit: Ref) -> None:
        failure = LocalObservation("rejected", "rejected_input", subject=ref, culprit=culprit)
        self._record(ref, failure)

    def _check_job(self, job: Ref, budget: Budget) -> LocalObservation:
        artifact = self._index.by_ref[job]
        with ExitStack() as pending:
            body = self._body(artifact, budget, pending)
            outcome = self._resolve(artifact, budget)
            if body:
                self._retained.enter_context(pending.pop_all())
        self._record(job, outcome, body)
        return outcome

    def _body(self, artifact: Artifact, budget: Budget, pending: ExitStack) -> tuple[Ref, ...]:
        """Carry the whole conservative footprint, including unused imports."""
        budget.charge(1 + len(artifact.dependencies))
        count = len(artifact.assumptions) + sum(
            len(self._facts[parent].premises) for parent in artifact.dependencies
        )
        budget.charge(count)
        # Direct edges may expand quadratically. Hold the deduplicated footprint
        # for the full evaluation, in addition to space for the temporary set.
        with budget.reserve(96 * count):
            premises = set(artifact.assumptions)
            for parent in artifact.dependencies:
                premises.update(self._facts[parent].premises)
            budget.charge(len(premises) * len(premises).bit_length())
            if premises:
                pending.enter_context(budget.reserve(64 * len(premises)))
            return tuple(sorted(premises))

    def _resolve(self, artifact: Artifact, budget: Budget) -> LocalObservation:
        required = artifact.required
        budget.charge(1 + len(required))
        if any(self._facts[parent].outcome != "accepted" for parent in required):
            return LocalObservation("incomplete", cause="incomplete_input")
        return self._resolver.resolve(
            artifact,
            self._observations,
            budget=budget,
            mode=self._query.mode,
            force=artifact.ref in self._forced,
        )

    def _record(
        self,
        ref: Ref,
        observation: LocalObservation,
        premises: tuple[Ref, ...] = (),
    ) -> None:
        # The two support tuples reference existing labels. A selected occurrence
        # can additionally produce its own blocker even for a shared subderivation.
        named = self._query.route is not None and ref in self._selected
        self._output_bytes += (192 if named else 32) * len(premises)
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
        ordered = tuple(sorted(decision.obligations, key=lambda row: row.ref))
        return Decision(
            replace(decision, obligations=ordered),
            tuple(sorted(observations)),
            local,
            reason,
            tuple(self._limited),
        )
