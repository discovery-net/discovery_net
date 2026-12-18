"""Schedule necessary evidence. The evaluator alone decides mathematical status."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from types import MappingProxyType

from discovery_net.knowledge_graph import ArtifactRef, LeanRole

from .evaluation import Attempt, Evidence, Question, evaluate
from .model import Certificate, FailureKind, Incomplete, Rejected, VerificationResult
from .plan import Job, Planner

type Acquire = Callable[[Job], Certificate]

# Reconsider live evidence at least this often, even for very wide dependency sets.
_BATCH_SIZE = 16


@dataclass(slots=True)
class Coordinator:
    plan: Planner
    acquire: Acquire
    certificates: dict[ArtifactRef, Certificate] = field(default_factory=dict, init=False)
    attempts: dict[ArtifactRef, Attempt] = field(default_factory=dict, init=False)

    def _options(self, question: Question) -> Iterator[ArtifactRef]:
        view = self.plan.view
        for ref in view.witnesses.get(question.goal, ()):
            if question.challenges_only and view.spec(ref).role is LeanRole.PROOF:
                continue
            if ref not in self.attempts and ref not in self.certificates:
                yield ref

    def _select(
        self, questions: tuple[Question, ...], cursors: dict[Question, Iterator[ArtifactRef]]
    ) -> list[ArtifactRef]:
        """Try one alternative per goal, preserving snapshot order across passes."""
        batch: list[ArtifactRef] = []
        for question in questions:
            if question not in cursors:
                cursors[question] = self._options(question)
            candidate = next(cursors[question], None)
            if candidate is None:
                continue
            batch.append(candidate)
            if len(batch) == _BATCH_SIZE:
                break
        return batch

    def verify(self, root: ArtifactRef) -> VerificationResult:
        self._resolve(root)
        facts = Evidence(
            self.plan.view, MappingProxyType(self.certificates), MappingProxyType(self.attempts)
        )
        cursors: dict[Question, Iterator[ArtifactRef]] = {}
        while True:
            self.plan.counts.evaluations += 1
            decision = evaluate(root, facts)
            batch = self._select(decision.questions, cursors)
            if not batch:
                return decision.result
            for candidate in batch:
                self._try_witness(candidate)

    def _try_witness(self, ref: ArtifactRef) -> None:
        try:
            self._resolve(ref)
        except Rejected as error:
            self.attempts[ref] = Attempt(str(error))
        except Incomplete as error:
            if error.kind is FailureKind.BUDGET_EXHAUSTED:
                raise
            self.attempts[ref] = Attempt(str(error), error.kind)

    def _resolve(self, ref: ArtifactRef) -> None:
        for job in self.plan.extend(ref):
            blocked = next(
                (self.attempts[p.ref] for p in job.requires if p.ref in self.attempts), None
            )
            if blocked:
                self.attempts[job.ref] = blocked
                continue
            try:
                certified = self.acquire(job)
            except (Incomplete, Rejected) as error:
                self._record_failure(job, error)
                continue
            except OSError as error:
                self._record_failure(job, Incomplete(str(error)))
                continue
            if certified.identity != job.identity:
                raise Incomplete("certificate identity mismatch")
            self.certificates[job.ref] = certified
        if problem := self.attempts.get(ref):
            if problem.kind is not None:
                raise Incomplete(problem.reason, problem.kind)
            raise Rejected(problem.reason)

    def _record_failure(self, job: Job, error: Incomplete | Rejected) -> None:
        kind = error.kind if isinstance(error, Incomplete) else None
        if kind is FailureKind.BUDGET_EXHAUSTED:
            raise error
        self.attempts[job.ref] = Attempt(str(error), kind)
