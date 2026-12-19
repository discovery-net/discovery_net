"""Experimental operation boundary for exercising the verifier with a trusted test port.

No production factory is exposed until the native decoding and confinement
gates pass. Reports here describe the supplied execution port only. They
cannot authorize a durable observation or publication.
"""

from abc import ABC, abstractmethod
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from threading import current_thread
from typing import Literal

from .context import ContextIndex, build_index, validate_ref
from .contracts import InvalidRequest, LimitExceeded, Ref, Route, VerificationRequest
from .coordinator import Coordinator, Decision, Purpose, Query
from .evaluation import Assessment, Conflict, Obligation, RouteAssessment, Support
from .evidence import (
    Accepted,
    EvidenceResolver,
    EvidenceStore,
    Execution,
    LocalObservation,
    Mode,
    Rejected,
)
from .identity import _context_digest
from .policy import MAX_CANDIDATES, Policy
from .resources import (
    AdmissionBusy,
    AdmissionDomain,
    AdmissionUnavailable,
    Budget,
    BudgetCause,
    BudgetExceeded,
    Limits,
)
from .selection import validate_route
from .storage import MemoryStore


@dataclass(frozen=True, slots=True, kw_only=True)
class RunOptions:
    """Per-call restrictions. Limits cannot enlarge the enclosing operation."""

    limits: Limits | None = None
    cancelled: Callable[[], bool] | None = None
    mode: Mode = "reuse"
    max_candidates: int = MAX_CANDIDATES
    hints: tuple[Ref, ...] = ()

    def __post_init__(self) -> None:
        if self.mode not in ("reuse", "rebuild", "rebuild_closure", "replay"):
            raise ValueError("unknown verification mode")
        if type(self.max_candidates) is not int or not 0 <= self.max_candidates <= MAX_CANDIDATES:
            raise ValueError("candidate limit must be an integer between 0 and 256")
        if type(self.hints) is not tuple or len(self.hints) > MAX_CANDIDATES:
            raise ValueError("hints must be a bounded tuple")


@dataclass(frozen=True, slots=True)
class Diagnostics:
    """Configured call ceilings and charged work, excluding prior scope activity."""

    effective_limits: Limits
    max_candidates: int
    work_used: int
    limited_probes: tuple[Ref, ...]


@dataclass(frozen=True, slots=True)
class VerificationReport:
    """Immutable mathematical result for one context and one experimental run."""

    root: Ref
    context_digest: bytes
    purpose: Purpose
    assessment: Assessment
    route: RouteAssessment | None
    supports: tuple[Support, ...]
    obligations: tuple[Obligation, ...]
    conflicts: tuple[Conflict, ...]
    rejected_inputs: tuple[tuple[Ref, Ref], ...]
    local: LocalObservation
    observations: tuple[tuple[Ref, LocalObservation], ...]
    stop_reason: str
    policy_digest: bytes
    diagnostics: Diagnostics
    assurance: Literal["experimental"] = field(default="experimental", init=False)

    @property
    def conclusion_settled(self) -> bool:
        return self.assessment.completeness.outcome_settled

    @property
    def within_context_complete(self) -> bool:
        return self.assessment.completeness.explanation_complete


type Outcome = VerificationReport | InvalidRequest | LimitExceeded


def _report(
    query: Query, digest: bytes, decision: Decision, policy: Policy, work_used: int
) -> VerificationReport:
    result = decision.evaluation
    return VerificationReport(
        root=query.root,
        context_digest=digest,
        purpose=query.purpose,
        assessment=result.assessment,
        route=result.route,
        supports=result.supports,
        obligations=result.obligations,
        conflicts=result.conflicts,
        rejected_inputs=result.rejected_inputs,
        local=decision.local,
        observations=decision.observations,
        stop_reason=decision.stop_reason,
        policy_digest=policy.digest,
        diagnostics=Diagnostics(
            policy.limits, policy.max_candidates, work_used, decision.limited_probes
        ),
    )


class _Requests(ABC):
    """Expose the same three questions for individual and grouped calls."""

    _defaults = RunOptions()

    def verify(self, request: VerificationRequest, *, run: RunOptions | None = None) -> Outcome:
        """Assess the root using relevant alternatives within this graph."""
        return self._call(request, "assessment", None, run or self._defaults)

    def verify_local(
        self, request: VerificationRequest, *, run: RunOptions | None = None
    ) -> Outcome:
        """Check the mandatory closure only."""
        return self._call(request, "local", None, run or self._defaults)

    def verify_route(
        self, request: VerificationRequest, route: Route, *, run: RunOptions | None = None
    ) -> Outcome:
        """Check a particular derivation independently of the ordinary assessment."""
        return self._call(request, "route", route, run or self._defaults)

    @abstractmethod
    def _call(
        self, request: VerificationRequest, purpose: Purpose, route: Route | None, run: RunOptions
    ) -> Outcome: ...


class Engine(_Requests):
    """Bind an isolated test execution port and cache under an admission domain."""

    def __init__(
        self,
        execution: Execution,
        *,
        capacity: int = 256,
        limits: Limits | None = None,
        domain: AdmissionDomain | None = None,
        policy: Policy | None = None,
        _store: EvidenceStore | None = None,
    ) -> None:
        self._domain = domain or AdmissionDomain()
        self._policy = (
            Policy(limits=limits or Limits())
            if policy is None
            else policy.restrict(limits, policy.max_candidates)
        )
        store = MemoryStore[Accepted | Rejected](capacity) if _store is None else _store
        self._resolver = EvidenceResolver(execution, store, installation=self._policy.installation)
        self._closed = False

    @contextmanager
    def operation(self, *, run: RunOptions | None = None) -> Iterator["OperationScope"]:
        """Reserve exclusive admission before preparing any requests."""
        with self._domain.admit():
            if self._closed:
                raise RuntimeError("verifier has been closed")
            settings = run or RunOptions()
            owner = Budget(self._policy.limits, stage="operation", cancelled=settings.cancelled)
            if settings.limits is not None:
                owner = owner.tighten(settings.limits)
            policy = self._policy.restrict(settings.limits, settings.max_candidates)
            with owner.reserve() as child:
                yield OperationScope(self._resolver, child, settings, policy)

    def _call(
        self, request: VerificationRequest, purpose: Purpose, route: Route | None, run: RunOptions
    ) -> Outcome:
        try:
            with self.operation() as scope:
                return scope._call(request, purpose, route, run)
        except AdmissionBusy:
            return LimitExceeded("admission_busy", "work")
        except AdmissionUnavailable:
            return LimitExceeded("admission", "sandbox_unavailable")
        except BudgetExceeded as exc:
            return _admission_limit(exc)

    def close(self) -> None:
        """Drop retained observations. Closing an active verifier is refused."""
        with self._domain.admit():
            self._closed = True
            self._resolver.clear()


class OperationScope(_Requests):
    """Share one finite allowance across calls on the thread that entered the scope."""

    def __init__(
        self, resolver: EvidenceResolver, budget: Budget, defaults: RunOptions, policy: Policy
    ) -> None:
        self._defaults = defaults
        self._resolver = resolver
        self._budget = budget
        self._policy = policy
        self._calls = AdmissionDomain()
        self._owner = current_thread()

    def _require_owner(self) -> None:
        if current_thread() is not self._owner:
            raise RuntimeError("operation scope belongs to another thread")

    def charge(self, work: int = 1) -> None:
        """Charge preparation or presentation work against this operation."""
        self._require_owner()
        self._budget.charge(work)

    @contextmanager
    def reserve(self, transient_bytes: int) -> Iterator[None]:
        """Keep temporary caller allocations inside the same operation limits."""
        self._require_owner()
        with self._budget.reserve(transient_bytes):
            yield

    def _call(
        self, request: VerificationRequest, purpose: Purpose, route: Route | None, run: RunOptions
    ) -> Outcome:
        self._require_owner()
        try:
            with self._calls.admit():
                return self._process(request, purpose, route, run, self._call_budget(run))
        except AdmissionBusy:
            return LimitExceeded("admission_busy", "work")
        except BudgetExceeded as exc:
            return _admission_limit(exc)

    def _call_budget(self, run: RunOptions) -> Budget:
        if run is self._defaults or (run.limits is None and run.cancelled is None):
            return self._budget
        return self._budget.tighten(run.limits, cancelled=run.cancelled)

    def _process(
        self,
        request: VerificationRequest,
        purpose: Purpose,
        route: Route | None,
        run: RunOptions,
        budget: Budget,
    ) -> Outcome:
        work_start = budget.work_used
        policy = self._policy.restrict(run.limits, run.max_candidates)
        index = build_index(request, budget=budget)
        if not isinstance(index, ContextIndex):
            return index
        with budget.reserve(index.retained_bytes) as child:
            if error := _route_error(purpose, route, index, child):
                return error
            digest = _context_digest(request.context, budget=child)
            hints = tuple(hint for hint in run.hints if validate_ref(hint) is None)
            mode = _restrict_mode(self._defaults.mode, run.mode)
            query = Query(request.root, purpose, route, mode, policy.max_candidates, hints)
            with (
                self._resolver.pin_baseline(mode, budget=child),
                Coordinator(index, query, self._resolver, child).run() as decision,
            ):
                return _report(query, digest, decision, policy, child.work_used - work_start)


def _restrict_mode(outer: Mode, inner: Mode) -> Mode:
    # Replay forbids all compilation. Otherwise keep the strongest requested rebuild.
    modes: tuple[Mode, ...] = ("reuse", "rebuild", "rebuild_closure", "replay")
    return max((outer, inner), key=modes.index)


def _route_error(
    purpose: Purpose, route: Route | None, index: ContextIndex, budget: Budget
) -> InvalidRequest | LimitExceeded | None:
    if purpose != "route":
        return None
    if route is None:
        return InvalidRequest("malformed_envelope")
    return validate_route(route, members=index.by_ref, budget=budget)


def _admission_limit(exc: BudgetExceeded) -> LimitExceeded:
    if exc.cause == BudgetCause.TRANSIENT_BYTES:
        return LimitExceeded(exc.stage, "memory")
    if exc.cause == BudgetCause.DEADLINE:
        return LimitExceeded(exc.stage, "deadline")
    if exc.cause == BudgetCause.CANCELLED:
        return LimitExceeded(exc.stage, "cancelled")
    return LimitExceeded(exc.stage, "work")
