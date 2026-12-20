"""Call-scoped verification orchestration for claims and named derivations.

Coordinates ``Plan``, ``CheckSession``, ``evaluation``, and ``_WorkSelector``
without holding engine locks. Re-evaluates only when a checked outcome or the
last pending refutation can change a verdict, while refreshing dirty state once
before settling.
"""

from collections import deque
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Final

from ..budget import Budget, BudgetExceeded, Limits
from ..checking import open_session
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
    Artifact,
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
from ._execution import ExecPolicy, _ExecutionUnit
from ._selector import _SequentialSelector, _WorkSelector
from ._validation import (
    LimitExceeded,
    ValidatedDerivation,
    limit_from_budget,
    valid_discharge_edge,
    valid_root_binding,
)


class _SettledSentinel:
    __slots__ = ()


_SETTLED: Final[_SettledSentinel] = _SettledSentinel()


@dataclass(frozen=True, slots=True)
class CallEnv:
    """Validated inputs and backend capabilities for a single verifier call."""

    request: VerificationRequest
    by_ref: Mapping[Ref, Artifact]
    witnesses_by_target: Mapping[Ref, tuple[Ref, ...]]
    checker: ArtifactChecker
    store: CheckStore
    budget: Budget
    mode: Mode
    attempt_limits: Limits | None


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


def _next_candidate(
    selector: _WorkSelector,
    budget: Budget,
    positive_targets: tuple[Ref, ...] | None,
) -> Ref | LimitExceeded | None:
    try:
        return selector.next_candidate(budget=budget, positive_targets=positive_targets)
    except BudgetExceeded as exc:
        return limit_from_budget("evaluation", exc)


def _record_checked_refut(
    ref: Ref, by_ref: Mapping[Ref, Artifact], checked: bool, refut_targets: set[Ref]
) -> None:
    if checked and isinstance(art := by_ref[ref], Refutation):
        refut_targets.add(art.target)


def _failed_targets(
    assessed: AssessmentResult,
    env: CallEnv,
    observations: Mapping[Ref, Observation],
    refut_targets: set[Ref],
) -> tuple[Ref, ...] | _SettledSentinel:
    root = env.request.root
    root_art = env.by_ref[root]
    if isinstance(root_art, Definition | Axiom):
        return _SETTLED
    root_obs = observations.get(root)
    if root_obs is None or not isinstance(root_obs.result, Checked):
        return _SETTLED
    if isinstance(root_art, Claim):
        return _SETTLED if root in assessed.conflicts else (root,)
    conflicts = set(assessed.conflicts)
    open_set = set(assessed.open_premises)
    defeated = tuple(
        prem
        for prem in root_obs.premises
        if prem not in conflicts and prem not in open_set and prem in refut_targets
    )
    return defeated if defeated else _SETTLED


def _settlement_targets(
    assessed: AssessmentResult,
    env: CallEnv,
    observations: Mapping[Ref, Observation],
    refut_targets: set[Ref],
) -> tuple[Ref, ...] | _SettledSentinel | None:
    status = assessed.status
    if status in (AssessmentStatus.VERIFIED, AssessmentStatus.WELL_FORMED):
        return _SETTLED
    if status is AssessmentStatus.UNVERIFIABLE:
        return None
    if status is AssessmentStatus.CONDITIONAL:
        return assessed.open_premises if assessed.open_premises else _SETTLED
    return _failed_targets(assessed, env, observations, refut_targets)


def _should_reassess(
    *, checked: bool, rejected: bool, is_refutation: bool, selector: _WorkSelector
) -> bool:
    return checked or (rejected and is_refutation and not selector.has_pending_refutations())


def _seed_verify_root(
    env: CallEnv, unit: _ExecutionUnit, selector: _WorkSelector, refut_targets: set[Ref]
) -> bool | LimitExceeded:
    root = env.request.root
    out = unit.execute_target(root, is_optional=False)
    if isinstance(out, LimitExceeded):
        return out
    _record_checked_refut(root, env.by_ref, out.checked, refut_targets)
    root_art = env.by_ref[root]
    if out.rejected or isinstance(root_art, Definition):
        return True
    try:
        if isinstance(root_art, Claim | Axiom):
            selector.mark_observed(
                root, rejected=False, checked=out.checked, premises=(), budget=env.budget
            )
            selector.expand_statement(root, challenges_only=False)
            return False
        selector.on_witness_outcome(
            root, rejected=False, checked=out.checked, premises=out.premises, budget=env.budget
        )
    except BudgetExceeded as exc:
        return limit_from_budget("planning", exc)
    return False


def _run_candidate(
    cand: Ref, env: CallEnv, unit: _ExecutionUnit, selector: _WorkSelector, refut_targets: set[Ref]
) -> bool | LimitExceeded:
    is_refut = isinstance(env.by_ref[cand], Refutation)
    out = unit.execute_target(cand, is_optional=True)
    if isinstance(out, LimitExceeded):
        return out
    _record_checked_refut(cand, env.by_ref, out.checked, refut_targets)
    try:
        selector.on_witness_outcome(
            cand,
            rejected=out.rejected,
            checked=out.checked,
            premises=out.premises,
            budget=env.budget,
        )
    except BudgetExceeded as exc:
        return limit_from_budget("planning", exc)
    return _should_reassess(
        checked=out.checked, rejected=out.rejected, is_refutation=is_refut, selector=selector
    )


@dataclass(frozen=True, slots=True)
class _SearchHooks[T]:
    targets_for: Callable[[T], tuple[Ref, ...] | _SettledSentinel | None]
    reassess: Callable[[], T | LimitExceeded]
    refut_targets: set[Ref]


def _run_search_loop[T](
    assessed: T,
    env: CallEnv,
    unit: _ExecutionUnit,
    selector: _WorkSelector,
    hooks: _SearchHooks[T],
) -> T | LimitExceeded:
    dirty = False
    targets: tuple[Ref, ...] | _SettledSentinel | None = None
    targets_valid = False
    while True:
        if not targets_valid:
            targets = hooks.targets_for(assessed)
            targets_valid = True
        if isinstance(targets, _SettledSentinel):
            return assessed
        cand = _next_candidate(selector, env.budget, targets)
        if isinstance(cand, LimitExceeded):
            return cand
        if cand is None and not dirty:
            return assessed
        need_refresh = (
            True if cand is None else _run_candidate(cand, env, unit, selector, hooks.refut_targets)
        )
        if isinstance(need_refresh, LimitExceeded):
            return need_refresh
        if not need_refresh:
            dirty = True
            continue
        refreshed = hooks.reassess()
        if isinstance(refreshed, LimitExceeded):
            return refreshed
        assessed, dirty, targets_valid = refreshed, False, False


def _search_verify(
    env: CallEnv,
    unit: _ExecutionUnit,
    selector: _WorkSelector,
    observations: dict[Ref, Observation],
    refut_targets: set[Ref],
) -> AssessmentResult | LimitExceeded:
    assessed = _eval_assess(env, observations)
    if isinstance(assessed, LimitExceeded):
        return assessed
    hooks = _SearchHooks(
        targets_for=lambda res: _settlement_targets(res, env, observations, refut_targets),
        reassess=lambda: _eval_assess(env, observations),
        refut_targets=refut_targets,
    )
    return _run_search_loop(assessed, env, unit, selector, hooks)


def run_verify(env: CallEnv) -> AssessmentResult | LimitExceeded:
    """Plans, checks, searches, and assesses a pointed ``VerificationRequest``."""
    plan_and_forced = _init_plan_and_forced(env, frozenset({env.request.root}))
    if isinstance(plan_and_forced, LimitExceeded):
        return plan_and_forced
    plan, forced = plan_and_forced
    observations: dict[Ref, Observation] = {}
    refut_targets: set[Ref] = set()
    selector: _WorkSelector = _SequentialSelector(env.by_ref, env.witnesses_by_target)
    try:
        session_cm = open_session(checker=env.checker, store=env.store, budget=env.budget)
    except BudgetExceeded as exc:
        return limit_from_budget("checking", exc)
    with session_cm as session:
        policy = ExecPolicy(env.mode, forced, env.attempt_limits)
        unit = _ExecutionUnit(plan, session, env.budget, policy, observations)
        done = _seed_verify_root(env, unit, selector, refut_targets)
        if isinstance(done, LimitExceeded):
            return done
        if done:
            return _eval_assess(env, observations)
        return _search_verify(env, unit, selector, observations, refut_targets)


def _derivation_targets(derivation: Derivation) -> frozenset[Ref]:
    return frozenset((derivation.root_witness, *(item.witness for item in derivation.discharges)))


def _enqueue_discharge_children(
    witness_ref: Ref,
    body: frozenset[Ref],
    checked: bool,
    env: CallEnv,
    discharge_map: Mapping[Ref, Mapping[Ref, Ref]],
) -> tuple[list[Ref], list[Ref]]:
    seed_stmts: list[Ref] = []
    children: list[Ref] = []
    for prem, child in sorted(discharge_map.get(witness_ref, {}).items()):
        if checked and prem not in body:
            continue
        if not valid_discharge_edge(prem, child, env.by_ref):
            continue
        seed_stmts.append(prem)
        children.append(child)
    return seed_stmts, children


def _push_unseen(children: list[Ref], visited: set[Ref], queue: deque[Ref]) -> None:
    for child in children:
        if child not in visited:
            visited.add(child)
            queue.append(child)


def _run_phase_a(
    env: CallEnv,
    derivation: Derivation,
    validated: ValidatedDerivation,
    unit: _ExecutionUnit,
    selector: _WorkSelector,
) -> set[Ref] | LimitExceeded:
    seeds: set[Ref] = set()
    root = env.request.root
    if isinstance(env.by_ref[root], Claim) and isinstance(
        env.by_ref[derivation.root_witness], Proof
    ):
        seeds.add(root)
    visited: set[Ref] = {derivation.root_witness}
    queue: deque[Ref] = deque((derivation.root_witness,))
    while queue:
        w_ref = queue.popleft()
        out = unit.execute_target(w_ref, is_optional=False)
        if isinstance(out, LimitExceeded):
            return out
        try:
            body = selector.mark_observed(
                w_ref,
                rejected=out.rejected,
                checked=out.checked,
                premises=out.premises,
                budget=env.budget,
            )
        except BudgetExceeded as exc:
            return limit_from_budget("planning", exc)
        if out.rejected:
            continue
        seeds.update(body)
        more_seeds, children = _enqueue_discharge_children(
            w_ref, frozenset(body), out.checked, env, validated.discharge_map
        )
        seeds.update(more_seeds)
        _push_unseen(children, visited, queue)
    return seeds


def _run_phase_b(
    env: CallEnv,
    derivation: Derivation,
    unit: _ExecutionUnit,
    selector: _WorkSelector,
    observations: dict[Ref, Observation],
) -> DerivationResult | LimitExceeded:
    assessed = _eval_derivation(env, derivation, observations)
    if isinstance(assessed, LimitExceeded):
        return assessed
    hooks = _SearchHooks(
        targets_for=lambda res: None if res.status is DerivationStatus.INCOMPLETE else _SETTLED,
        reassess=lambda: _eval_derivation(env, derivation, observations),
        refut_targets=set(),
    )
    return _run_search_loop(assessed, env, unit, selector, hooks)


def run_verify_derivation(
    env: CallEnv,
    derivation: Derivation,
    validated: ValidatedDerivation,
) -> DerivationResult | LimitExceeded:
    """Checks a named derivation's closure first, then probes challenges if incomplete."""
    if not valid_root_binding(env.request.root, derivation.root_witness, env.by_ref):
        return DerivationResult(DerivationStatus.FAILED, (), ())
    plan_and_forced = _init_plan_and_forced(env, _derivation_targets(derivation))
    if isinstance(plan_and_forced, LimitExceeded):
        return plan_and_forced
    plan, forced = plan_and_forced
    observations: dict[Ref, Observation] = {}
    selector: _WorkSelector = _SequentialSelector(env.by_ref, env.witnesses_by_target)
    try:
        session_cm = open_session(checker=env.checker, store=env.store, budget=env.budget)
    except BudgetExceeded as exc:
        return limit_from_budget("checking", exc)
    with session_cm as session:
        policy = ExecPolicy(env.mode, forced, env.attempt_limits)
        unit = _ExecutionUnit(plan, session, env.budget, policy, observations)
        seeds = _run_phase_a(env, derivation, validated, unit, selector)
        if isinstance(seeds, LimitExceeded):
            return seeds
        initial = _eval_derivation(env, derivation, observations)
        if isinstance(initial, LimitExceeded) or initial.status is not DerivationStatus.INCOMPLETE:
            return initial
        for stmt in sorted(seeds):
            selector.expand_statement(stmt, challenges_only=True)
        return _run_phase_b(env, derivation, unit, selector, observations)
