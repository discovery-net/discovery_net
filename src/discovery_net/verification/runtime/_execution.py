"""Single-target planning and checking execution unit.

Translates ``Plan.extend()`` and ``CheckSession.resolve()`` results into
recorded ``Observation`` values, isolates optional ``attempt``-scope budget
exhaustions without poisoning shared prerequisites, and fails closed on
``sandbox_unavailable``.
"""

from dataclasses import dataclass
from enum import StrEnum

from ..budget import Budget, BudgetExceeded, Limits
from ..checking import CheckPolicy, CheckSession
from ..models import (
    Blocked,
    Checked,
    Incomplete,
    LocalOutcome,
    Mode,
    Observation,
    Ref,
    Rejected,
)
from ..planning import Plan, PlannedJob, PlanningFailure
from ._validation import LimitExceeded, VerificationObserver, limit_from_budget, policy_for


class TargetStatus(StrEnum):
    """Outcome classification for one executed target artifact."""

    CHECKED = "checked"
    REJECTED = "rejected"
    UNCERTAIN = "uncertain"


@dataclass(frozen=True, slots=True)
class ExecPolicy:
    """Execution mode, forced rebuild targets, optional probe ceiling, and observer."""

    mode: Mode
    forced: frozenset[Ref]
    attempt_limits: Limits | None
    observer: VerificationObserver | None = None


@dataclass(frozen=True, slots=True)
class TargetOutcome:
    """Recorded result for one executed target artifact."""

    status: TargetStatus
    premises: tuple[Ref, ...]


@dataclass(frozen=True, slots=True)
class _BatchTarget:
    ref: Ref
    premises: tuple[Ref, ...]


def _is_checked(obs: Observation | None) -> bool:
    return obs is not None and isinstance(obs.result, Checked)


def _block_cause(outcome: LocalOutcome) -> str:
    if isinstance(outcome, Rejected):
        return "rejected_prerequisite"
    if isinstance(outcome, Blocked):
        return "blocked_prerequisite"
    return "incomplete_prerequisite"


def _target_premises(target: Ref, jobs: tuple[PlannedJob, ...]) -> tuple[Ref, ...]:
    if jobs and jobs[-1].artifact.ref == target:
        return jobs[-1].premises
    return ()


class _ExecutionUnit:
    """Executes one target's planned jobs against a call-scoped ``CheckSession``."""

    __slots__ = (
        "_call_budget",
        "_observations",
        "_plan",
        "_policy",
        "_session",
        "_session_uncertain",
    )

    def __init__(
        self,
        plan: Plan,
        session: CheckSession,
        call_budget: Budget,
        policy: ExecPolicy,
        observations: dict[Ref, Observation],
    ) -> None:
        self._plan = plan
        self._session = session
        self._call_budget = call_budget
        self._policy = policy
        self._observations = observations
        self._session_uncertain: dict[Ref, Blocked | Incomplete] = {}

    def _job_policy(self, ref: Ref) -> CheckPolicy:
        if self._policy.mode == "replay":
            return "replay"
        if ref in self._policy.forced:
            return policy_for(self._policy.mode)
        return "reuse"

    def _notify(self, observation: Observation) -> None:
        if self._policy.observer is not None:
            self._policy.observer.on_observation(observation)

    def _record_non_checked(
        self, ref: Ref, outcome: LocalOutcome, premises: tuple[Ref, ...]
    ) -> None:
        existing = self._observations.get(ref)
        if _is_checked(existing):
            return
        obs = Observation(ref, outcome, premises)
        if existing == obs:
            return
        self._observations[ref] = obs
        self._notify(obs)

    def _handle_planning_failure(self, target: Ref, failure: PlanningFailure) -> TargetOutcome:
        if failure.kind == "missing":
            self._record_non_checked(
                target, Blocked("missing_input", failure.culprit), failure.known_premises
            )
            return TargetOutcome(TargetStatus.UNCERTAIN, failure.known_premises)
        culprit = failure.culprit
        rejected = Rejected(failure.cause)
        culprit_obs = self._observations.get(culprit)
        if (
            culprit != target
            and failure.cause != "rejected_input"
            and (culprit_obs is None or not isinstance(culprit_obs.result, Rejected))
        ):
            self._record_non_checked(culprit, rejected, ())
        self._record_non_checked(target, rejected, ())
        return TargetOutcome(TargetStatus.REJECTED, ())

    def _handle_attempt_budget(self, target: _BatchTarget, exc: BudgetExceeded) -> TargetOutcome:
        self._record_non_checked(target.ref, Incomplete(exc.cause), target.premises)
        return TargetOutcome(TargetStatus.UNCERTAIN, target.premises)

    def _finish_failed_job(
        self,
        target: _BatchTarget,
        job: PlannedJob,
        outcome: Rejected | Blocked | Incomplete,
    ) -> TargetOutcome | LimitExceeded:
        if isinstance(outcome, Incomplete) and outcome.cause == "sandbox_unavailable":
            self._notify(Observation(job.artifact.ref, outcome, job.premises))
            return LimitExceeded(stage="checking", scope="operation", cause="sandbox_unavailable")
        job_ref = job.artifact.ref
        is_rej = isinstance(outcome, Rejected)
        self._record_non_checked(job_ref, outcome, () if is_rej else job.premises)
        if isinstance(outcome, Blocked | Incomplete):
            self._session_uncertain[job_ref] = outcome
        if job_ref != target.ref:
            self._record_non_checked(
                target.ref, Blocked(_block_cause(outcome), job_ref), target.premises
            )
        if is_rej:
            return TargetOutcome(TargetStatus.REJECTED, ())
        return TargetOutcome(TargetStatus.UNCERTAIN, target.premises)

    def _resolve_job(
        self,
        batch: _BatchTarget,
        job: PlannedJob,
        active_budget: Budget,
    ) -> TargetOutcome | LimitExceeded | None:
        job_ref = job.artifact.ref
        if (cached := self._session_uncertain.get(job_ref)) is not None:
            return self._finish_failed_job(batch, job, cached)
        try:
            outcome = self._session.resolve(
                job.artifact,
                job.compilation_order,
                policy=self._job_policy(job_ref),
                budget=active_budget,
            )
        except BudgetExceeded as exc:
            if exc.scope == "attempt":
                return self._handle_attempt_budget(batch, exc)
            return limit_from_budget("checking", exc)
        if isinstance(outcome, Checked):
            obs = Observation(job_ref, outcome, job.premises)
            self._observations[job_ref] = obs
            self._notify(obs)
            return None
        return self._finish_failed_job(batch, job, outcome)

    def _run_jobs(
        self,
        target: Ref,
        jobs: tuple[PlannedJob, ...],
        active_budget: Budget,
    ) -> TargetOutcome | LimitExceeded:
        batch = _BatchTarget(target, _target_premises(target, jobs))
        for job in jobs:
            stopped = self._resolve_job(batch, job, active_budget)
            if stopped is not None:
                return stopped
        return TargetOutcome(TargetStatus.CHECKED, self._observations[target].premises)

    def execute_target(self, target: Ref, *, is_optional: bool) -> TargetOutcome | LimitExceeded:
        """Plans and checks ``target`` and its unchecked prerequisites."""
        prior = self._observations.get(target)
        if prior is not None and isinstance(prior.result, Checked):
            return TargetOutcome(TargetStatus.CHECKED, prior.premises)
        active_budget = (
            self._call_budget.restrict(self._policy.attempt_limits, scope="attempt")
            if is_optional and self._policy.attempt_limits is not None
            else self._call_budget
        )
        try:
            planned = self._plan.extend(target, self._observations, budget=active_budget)
        except BudgetExceeded as exc:
            if exc.scope == "attempt":
                return self._handle_attempt_budget(_BatchTarget(target, ()), exc)
            return limit_from_budget("planning", exc)
        if isinstance(planned, PlanningFailure):
            return self._handle_planning_failure(target, planned)
        return self._run_jobs(target, planned, active_budget)
