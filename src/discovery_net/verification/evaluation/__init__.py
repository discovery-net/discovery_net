"""Pure mathematical evaluation of claims and derivations over fixed observations.

Computes graph-level logical standing for a pointed ``VerificationRequest``
(``assess``) and evaluates a specific named proof structure without substituting
alternative witnesses (``check_derivation``), given an immutable snapshot of
single-artifact ``Observation`` outcomes and a shared ``Budget``.

Evaluation performs no I/O, compilation, caching, or scheduling, ignores
observations outside the supplied context, and propagates ``BudgetExceeded``
unchanged while releasing all transient memory reservations.

Typical usage example:
    result = assess(request, observations, budget=budget)
    derivation_result = check_derivation(request, derivation, observations, budget=budget)
"""

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import assert_never

from ..budget import Budget
from ..models import (
    Axiom,
    Claim,
    Definition,
    Derivation,
    Observation,
    Proof,
    Ref,
    Refutation,
    VerificationRequest,
)
from . import _compiler, _derivation, _solver

__all__ = [
    "AssessmentResult",
    "AssessmentStatus",
    "DerivationResult",
    "DerivationStatus",
    "assess",
    "check_derivation",
]


class AssessmentStatus(StrEnum):
    """Logical standing of a root artifact under the available observations."""

    VERIFIED = "verified"
    FAILED = "failed"
    CONDITIONAL = "conditional"
    WELL_FORMED = "well_formed"
    UNVERIFIABLE = "unverifiable"


@dataclass(frozen=True, slots=True)
class AssessmentResult:
    """Mathematical assessment of a root artifact within its supplied context.

    Attributes:
        status: Certified or observed logical standing of the root.
        open_premises: Sorted, deduplicated open premises required by a witness root.
        conflicts: Sorted, deduplicated relevant statements with both grounded proof
            and grounded refutation.
    """

    status: AssessmentStatus
    open_premises: tuple[Ref, ...]
    conflicts: tuple[Ref, ...]


class DerivationStatus(StrEnum):
    """Validity status of a specific named derivation."""

    CLOSED = "closed"
    CONDITIONAL = "conditional"
    FAILED = "failed"
    INCOMPLETE = "incomplete"


@dataclass(frozen=True, slots=True)
class DerivationResult:
    """Evaluation outcome for a single named derivation.

    Attributes:
        status: Whether the derivation closes, remains conditional, fails, or is incomplete.
        open_premises: Sorted, deduplicated undischarged or unresolved premises remaining.
        defeated_premises: Sorted, deduplicated premises with established refutations.
    """

    status: DerivationStatus
    open_premises: tuple[Ref, ...]
    defeated_premises: tuple[Ref, ...]


def _collect_conflicts(
    compiled: _compiler.CompiledSlice, analysis: _solver.Analysis
) -> tuple[Ref, ...]:
    lower = analysis.lower
    return tuple(
        ref
        for ref, ids in compiled.atoms.items()
        if lower[ids.positive] is _solver.Truth.TRUE and lower[ids.negative] is _solver.Truth.TRUE
    )


def _assess_definition(status: _compiler.LocalStatus) -> AssessmentResult:
    if status is _compiler.LocalStatus.REJECTED:
        return AssessmentResult(AssessmentStatus.FAILED, (), ())
    if status is _compiler.LocalStatus.CHECKED:
        return AssessmentResult(AssessmentStatus.WELL_FORMED, (), ())
    return AssessmentResult(AssessmentStatus.UNVERIFIABLE, (), ())


def _assess_axiom(
    root: Ref,
    snapshot: _compiler.ContextSnapshot,
    compiled: _compiler.CompiledSlice,
    analysis: _solver.Analysis,
) -> AssessmentResult:
    ids = compiled.atoms[root]
    conflicts = _collect_conflicts(compiled, analysis)
    if analysis.lower[ids.negative] is _solver.Truth.TRUE:
        return AssessmentResult(AssessmentStatus.FAILED, (), conflicts)
    if snapshot.status[root] is not _compiler.LocalStatus.CHECKED:
        return AssessmentResult(AssessmentStatus.UNVERIFIABLE, (), conflicts)
    if analysis.upper[ids.negative] < _solver.Truth.TRUE:
        return AssessmentResult(AssessmentStatus.WELL_FORMED, (), conflicts)
    return AssessmentResult(AssessmentStatus.UNVERIFIABLE, (), conflicts)


def _assess_claim(
    root: Ref,
    snapshot: _compiler.ContextSnapshot,
    compiled: _compiler.CompiledSlice,
    analysis: _solver.Analysis,
) -> AssessmentResult:
    ids = compiled.atoms[root]
    conflicts = _collect_conflicts(compiled, analysis)
    if analysis.lower[ids.negative] is _solver.Truth.TRUE:
        return AssessmentResult(AssessmentStatus.FAILED, (), conflicts)
    if snapshot.status[root] is not _compiler.LocalStatus.CHECKED:
        return AssessmentResult(AssessmentStatus.UNVERIFIABLE, (), conflicts)
    if analysis.lower[ids.usable] is _solver.Truth.TRUE:
        return AssessmentResult(AssessmentStatus.VERIFIED, (), conflicts)
    if (
        analysis.upper[ids.usable] < _solver.Truth.TRUE
        and analysis.upper[ids.negative] < _solver.Truth.TRUE
    ):
        return AssessmentResult(AssessmentStatus.WELL_FORMED, (), conflicts)
    return AssessmentResult(AssessmentStatus.UNVERIFIABLE, (), conflicts)


def _witness_status(
    root: Ref,
    body: tuple[Ref, ...],
    snapshot: _compiler.ContextSnapshot,
    compiled: _compiler.CompiledSlice,
    analysis: _solver.Analysis,
) -> AssessmentStatus:
    atoms = compiled.atoms
    lower = analysis.lower
    upper = analysis.upper
    if any(lower[atoms[p].negative] is _solver.Truth.TRUE for p in body):
        return AssessmentStatus.FAILED
    if snapshot.status[root] is not _compiler.LocalStatus.CHECKED:
        return AssessmentStatus.UNVERIFIABLE
    if all(lower[atoms[p].usable] is _solver.Truth.TRUE for p in body):
        return AssessmentStatus.VERIFIED
    if any(upper[atoms[p].usable] < _solver.Truth.TRUE for p in body) and all(
        upper[atoms[p].negative] < _solver.Truth.TRUE for p in body
    ):
        return AssessmentStatus.CONDITIONAL
    return AssessmentStatus.UNVERIFIABLE


def _assess_witness(
    root: Ref,
    body: tuple[Ref, ...],
    snapshot: _compiler.ContextSnapshot,
    compiled: _compiler.CompiledSlice,
    analysis: _solver.Analysis,
) -> AssessmentResult:
    status = _witness_status(root, body, snapshot, compiled, analysis)
    conflicts = _collect_conflicts(compiled, analysis)
    if status is AssessmentStatus.VERIFIED:
        return AssessmentResult(status, (), conflicts)
    atoms = compiled.atoms
    lower = analysis.lower
    open_premises = tuple(
        prem
        for prem in body
        if snapshot.status[prem] is _compiler.LocalStatus.CHECKED
        and lower[atoms[prem].usable] is not _solver.Truth.TRUE
        and lower[atoms[prem].negative] is not _solver.Truth.TRUE
    )
    return AssessmentResult(status, open_premises, conflicts)


def _assess_statement(
    root: Ref,
    root_art: Claim | Axiom,
    snapshot: _compiler.ContextSnapshot,
    work: _solver.WorkTracker,
) -> AssessmentResult:
    compiled = _compiler.compile_slice((root,), snapshot, work)
    analysis = _solver.solve(compiled.required, compiled.possible, budget=work.budget, work=work)
    match root_art:
        case Axiom():
            return _assess_axiom(root, snapshot, compiled, analysis)
        case Claim():
            return _assess_claim(root, snapshot, compiled, analysis)
        case _:
            assert_never(root_art)


def _assess_in_snapshot(
    root: Ref,
    snapshot: _compiler.ContextSnapshot,
    work: _solver.WorkTracker,
) -> AssessmentResult:
    root_art = snapshot.by_ref[root]
    root_status = snapshot.status[root]
    if root_status is _compiler.LocalStatus.REJECTED:
        work.flush()
        return AssessmentResult(AssessmentStatus.FAILED, (), ())
    match root_art:
        case Definition():
            work.flush()
            return _assess_definition(root_status)
        case Claim() | Axiom():
            return _assess_statement(root, root_art, snapshot, work)
        case Proof() | Refutation():
            body = _compiler.known_premises(root, snapshot, work)
            compiled = _compiler.compile_slice(body, snapshot, work)
            analysis = _solver.solve(
                compiled.required, compiled.possible, budget=work.budget, work=work
            )
            return _assess_witness(root, body, snapshot, compiled, analysis)
        case _:
            assert_never(root_art)


def assess(
    request: VerificationRequest,
    observations: Mapping[Ref, Observation],
    *,
    budget: Budget,
) -> AssessmentResult:
    """Evaluates the root artifact's standing across observed support and opposition.

    Raises:
        ValueError: If the context has duplicate references, an unknown root, or
            inconsistent observations.
        BudgetExceeded: If work, transient memory, or deadline limits are exceeded.
    """
    budget.charge(1)
    reserve_bytes = _compiler.snapshot_reserve_bytes(request)
    work = _solver.WorkTracker(budget)
    with budget.reserve(reserve_bytes):
        root, snapshot = _compiler.build_snapshot(request, observations, work)
        return _assess_in_snapshot(root, snapshot, work)


def check_derivation(
    request: VerificationRequest,
    derivation: Derivation,
    observations: Mapping[Ref, Observation],
    *,
    budget: Budget,
) -> DerivationResult:
    """Evaluates a named derivation using only its selected witnesses and discharges.

    Raises:
        ValueError: If the request, observations, or derivation envelope is invalid
            (including unknown references, duplicate discharges, or discharge cycles).
        BudgetExceeded: If work, transient memory, or deadline limits are exceeded.
    """
    outcome = _derivation.evaluate_derivation(request, derivation, observations, budget=budget)
    return DerivationResult(
        status=DerivationStatus(outcome.status.value),
        open_premises=outcome.open_premises,
        defeated_premises=outcome.defeated_premises,
    )
