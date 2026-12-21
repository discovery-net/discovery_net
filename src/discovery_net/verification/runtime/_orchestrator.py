"""Call-scoped verification orchestration for claims and named derivations.

Coordinates ``Plan``, ``CheckSession``, ``evaluation``, ``_PremiseResolver``,
and ``_SequentialSelector`` without holding engine locks. Re-evaluates only
when a checked outcome or the last pending refutation can change a verdict,
while refreshing dirty state once before settling.
"""

from collections import deque
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Final

from ..budget import Budget, BudgetExceeded, Limits
from ..checking import CheckSession, open_session
from ..checking.backends import ArtifactChecker, CheckStore
from ..evaluation import (
    AssessmentResult,
    AssessmentStatus,
    DerivationResult,
    DerivationStatus,
    assess,
    check_derivation,
)
from ..models import (
    Axiom,
    Checked,
    Claim,
    Definition,
    Derivation,
    Mode,
    Observation,
    Proof,
    Ref,
    Refutation,
    VerificationRequest,
)
from ..planning import Plan
from ._execution import ExecPolicy, TargetOutcome, TargetStatus, _ExecutionUnit
from ._selector import _PremiseResolver, _SequentialSelector
from ._validation import (
    LimitExceeded,
    ValidatedDerivation,
    ValidatedRequest,
    VerificationObserver,
    limit_from_budget,
)


class _Settled:
    __slots__ = ()


class _GlobalSearch:
    __slots__ = ()


@dataclass(frozen=True, slots=True)
class _TargetedSearch:
    targets: tuple[Ref, ...]


_SETTLED: Final[_Settled] = _Settled()
_GLOBAL: Final[_GlobalSearch] = _GlobalSearch()
type _SearchDirective = _Settled | _GlobalSearch | _TargetedSearch


@dataclass(frozen=True, slots=True)
class CallEnv:
    """Validated inputs and backend capabilities for a single verifier call."""

    request: VerificationRequest
    validated: ValidatedRequest
    checker: ArtifactChecker
    store: CheckStore
    budget: Budget
    mode: Mode
    attempt_limits: Limits | None
    observer: VerificationObserver | None = None


def _init_plan_and_forced(
    env: CallEnv, requested: frozenset[Ref]
) -> tuple[Plan, frozenset[Ref]] | LimitExceeded:
    try:
        plan = Plan(env.request.context, budget=env.budget)
        if env.mode == "rebuild":
            forced = requested
        elif env.mode == "rebuild_closure":
            forced = plan.required_closure(requested, budget=env.budget)
        else:
            forced = frozenset()
    except BudgetExceeded as exc:
        return limit_from_budget("planning", exc)
    return plan, forced


def _eval_assess(
    env: CallEnv, observations: Mapping[Ref, Observation]
) -> AssessmentResult | LimitExceeded:
    try:
        return assess(env.request, observations, budget=env.budget)
    except BudgetExceeded as exc:
        return limit_from_budget("evaluation", exc)


def _eval_derivation(
    env: CallEnv,
    derivation: Derivation,
    observations: Mapping[Ref, Observation],
) -> DerivationResult | LimitExceeded:
    try:
        return check_derivation(env.request, derivation, observations, budget=env.budget)
    except BudgetExceeded as exc:
        return limit_from_budget("evaluation", exc)


class _CallCoordinator:
    """Per-call coordinator binding planning, checking, premise resolution, and search."""

    __slots__ = ("_env", "_observations", "_premises", "_refut_targets", "_selector", "_unit")

    def __init__(
        self, env: CallEnv, plan: Plan, session: CheckSession, forced: frozenset[Ref]
    ) -> None:
        self._env = env
        self._observations: dict[Ref, Observation] = {}
        self._refut_targets: set[Ref] = set()
        self._premises = _PremiseResolver(env.validated.by_ref)
        self._selector = _SequentialSelector(
            env.validated.by_ref, env.validated.witnesses_by_target
        )
        policy = ExecPolicy(env.mode, forced, env.attempt_limits, env.observer)
        self._unit = _ExecutionUnit(plan, session, env.budget, policy, self._observations)

    def _record_outcome(
        self, ref: Ref, out: TargetOutcome, *, expand_premises: bool
    ) -> tuple[Ref, ...] | LimitExceeded:
        art = self._env.validated.by_ref[ref]
        if out.status is TargetStatus.CHECKED and isinstance(art, Refutation):
            self._refut_targets.add(art.target)
        if out.status is TargetStatus.CHECKED:
            resolved = out.premises
        elif out.status is TargetStatus.REJECTED:
            resolved = ()
        else:
            try:
                resolved = self._premises.resolve(ref, known=out.premises, budget=self._env.budget)
            except BudgetExceeded as exc:
                return limit_from_budget("planning", exc)
        self._selector.record_outcome(ref, out.status, resolved, expand_premises=expand_premises)
        return resolved

    def _run_candidate(self, cand: Ref) -> bool | LimitExceeded:
        is_refut = isinstance(self._env.validated.by_ref[cand], Refutation)
        out = self._unit.execute_target(cand, is_optional=True)
        if isinstance(out, LimitExceeded):
            return out
        recorded = self._record_outcome(cand, out, expand_premises=True)
        if isinstance(recorded, LimitExceeded):
            return recorded
        # Rejected witnesses never add support; a rejected refutation only clears an
        # upper-bound obstruction once no pending refutations remain to check.
        return out.status is TargetStatus.CHECKED or (
            out.status is TargetStatus.REJECTED
            and is_refut
            and not self._selector.has_pending_refutations()
        )

    def _failed_directive(self, assessed: AssessmentResult) -> _SearchDirective:
        root = self._env.request.root
        root_art = self._env.validated.by_ref[root]
        if isinstance(root_art, Definition | Axiom):
            return _SETTLED
        root_obs = self._observations.get(root)
        if root_obs is None or not isinstance(root_obs.result, Checked):
            return _SETTLED
        if isinstance(root_art, Claim):
            return _SETTLED if root in assessed.conflicts else _TargetedSearch((root,))
        conflicts = set(assessed.conflicts)
        open_set = set(assessed.open_premises)
        defeated = tuple(
            prem
            for prem in root_obs.premises
            if prem not in conflicts and prem not in open_set and prem in self._refut_targets
        )
        return _TargetedSearch(defeated) if defeated else _SETTLED

    def _verify_directive(self, assessed: AssessmentResult) -> _SearchDirective:
        status = assessed.status
        if status in (AssessmentStatus.VERIFIED, AssessmentStatus.WELL_FORMED):
            return _SETTLED
        if status is AssessmentStatus.UNVERIFIABLE:
            return _GLOBAL
        if status is AssessmentStatus.CONDITIONAL:
            return _TargetedSearch(assessed.open_premises) if assessed.open_premises else _SETTLED
        return self._failed_directive(assessed)

    def _select_next(self, directive: _SearchDirective) -> Ref | LimitExceeded | None:
        if isinstance(directive, _GlobalSearch):
            return self._selector.next_global()
        if isinstance(directive, _TargetedSearch):
            try:
                return self._selector.next_for_targets(directive.targets, budget=self._env.budget)
            except BudgetExceeded as exc:
                return limit_from_budget("evaluation", exc)
        return None

    def _run_loop[T](
        self,
        assessed: T,
        directive_for: Callable[[T], _SearchDirective],
        reassess: Callable[[], T | LimitExceeded],
    ) -> T | LimitExceeded:
        dirty = False
        directive: _SearchDirective | None = None
        while True:
            if directive is None:
                directive = directive_for(assessed)
            if isinstance(directive, _Settled):
                return assessed
            cand = self._select_next(directive)
            if isinstance(cand, LimitExceeded):
                return cand
            if cand is None and not dirty:
                return assessed
            need_refresh = True if cand is None else self._run_candidate(cand)
            if isinstance(need_refresh, LimitExceeded):
                return need_refresh
            if not need_refresh:
                dirty = True
                continue
            refreshed = reassess()
            if isinstance(refreshed, LimitExceeded):
                return refreshed
            assessed, dirty, directive = refreshed, False, None

    def verify(self) -> AssessmentResult | LimitExceeded:
        """Executes the root, expands witnesses, and runs search until settled."""
        root = self._env.request.root
        out = self._unit.execute_target(root, is_optional=False)
        if isinstance(out, LimitExceeded):
            return out
        root_art = self._env.validated.by_ref[root]
        if out.status is TargetStatus.REJECTED or isinstance(root_art, Definition):
            return _eval_assess(self._env, self._observations)
        if isinstance(root_art, Claim | Axiom):
            recorded = self._record_outcome(root, out, expand_premises=False)
            if isinstance(recorded, LimitExceeded):
                return recorded
            self._selector.expand_statement(root, challenges_only=False)
        else:
            recorded = self._record_outcome(root, out, expand_premises=True)
            if isinstance(recorded, LimitExceeded):
                return recorded
        initial = _eval_assess(self._env, self._observations)
        if isinstance(initial, LimitExceeded):
            return initial
        return self._run_loop(
            initial, self._verify_directive, lambda: _eval_assess(self._env, self._observations)
        )

    def _run_phase_a(
        self, derivation: Derivation, validated: ValidatedDerivation
    ) -> set[Ref] | LimitExceeded:
        seeds: set[Ref] = set()
        root = self._env.request.root
        by_ref = self._env.validated.by_ref
        if isinstance(by_ref[root], Claim) and isinstance(by_ref[derivation.root_witness], Proof):
            seeds.add(root)
        visited: set[Ref] = {derivation.root_witness}
        queue: deque[Ref] = deque((derivation.root_witness,))
        while queue:
            w_ref = queue.popleft()
            out = self._unit.execute_target(w_ref, is_optional=False)
            if isinstance(out, LimitExceeded):
                return out
            body = self._record_outcome(w_ref, out, expand_premises=False)
            if isinstance(body, LimitExceeded):
                return body
            if out.status is TargetStatus.REJECTED:
                continue
            seeds.update(body)
            discharges = validated.discharge_map.get(w_ref, {})
            new_children = _matching_discharges(discharges, out.status, frozenset(body), seeds)
            queue.extend(child for child in new_children if child not in visited)
            visited.update(new_children)
        return seeds

    def verify_derivation(
        self, derivation: Derivation, validated: ValidatedDerivation
    ) -> DerivationResult | LimitExceeded:
        """Checks the named derivation closure first, then probes challenges if incomplete."""
        seeds = self._run_phase_a(derivation, validated)
        if isinstance(seeds, LimitExceeded):
            return seeds
        initial = _eval_derivation(self._env, derivation, self._observations)
        if isinstance(initial, LimitExceeded) or initial.status is not DerivationStatus.INCOMPLETE:
            return initial
        for stmt in sorted(seeds):
            self._selector.expand_statement(stmt, challenges_only=True)
        return self._run_loop(
            initial,
            lambda res: _GLOBAL if res.status is DerivationStatus.INCOMPLETE else _SETTLED,
            lambda: _eval_derivation(self._env, derivation, self._observations),
        )


def _matching_discharges(
    discharges: Mapping[Ref, Ref],
    status: TargetStatus,
    body: frozenset[Ref],
    seeds: set[Ref],
) -> list[Ref]:
    children: list[Ref] = []
    for prem, child in sorted(discharges.items()):
        if status is TargetStatus.CHECKED and prem not in body:
            continue
        seeds.add(prem)
        children.append(child)
    return children


def _run_with_coordinator[T](
    env: CallEnv,
    requested: frozenset[Ref],
    action: Callable[[_CallCoordinator], T | LimitExceeded],
) -> T | LimitExceeded:
    plan_and_forced = _init_plan_and_forced(env, requested)
    if isinstance(plan_and_forced, LimitExceeded):
        return plan_and_forced
    plan, forced = plan_and_forced
    try:
        session_cm = open_session(checker=env.checker, store=env.store, budget=env.budget)
    except BudgetExceeded as exc:
        return limit_from_budget("checking", exc)
    with session_cm as session:
        return action(_CallCoordinator(env, plan, session, forced))


def run_verify(env: CallEnv) -> AssessmentResult | LimitExceeded:
    """Plans, checks, searches, and assesses a pointed ``VerificationRequest``."""
    return _run_with_coordinator(env, frozenset({env.request.root}), lambda coord: coord.verify())


def run_verify_derivation(
    env: CallEnv,
    derivation: Derivation,
    validated: ValidatedDerivation,
) -> DerivationResult | LimitExceeded:
    """Checks a named derivation's closure first, then probes challenges if incomplete."""
    initial = _eval_derivation(env, derivation, {})
    if isinstance(initial, LimitExceeded) or initial.status is not DerivationStatus.INCOMPLETE:
        return initial
    requested = frozenset(
        (derivation.root_witness, *(item.witness for item in derivation.discharges))
    )
    return _run_with_coordinator(
        env, requested, lambda coord: coord.verify_derivation(derivation, validated)
    )
