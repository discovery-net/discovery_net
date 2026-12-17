"""Pure deterministic mathematical discharge, refutation, and conflict evaluation.

This module has zero filesystem, SQLite, subprocess, worker, network, or wall-clock
dependencies.

Complexity per phase (for `V` certificates and `E` assumption edges):
- One forward Horn-clause pass: `O(V + E)` via indexed dependents and premise counts.
- Well-founded alternating fixed point over conflicts: `O(k * (V + E))`, where `k = 1`
  on conflict-free graphs and at most the number of refutation strata otherwise.
- Deterministic witness and advisory sorting: `O(V log V)`.
"""

from __future__ import annotations

from collections import defaultdict, deque
from collections.abc import Mapping
from dataclasses import dataclass

from discovery_net.knowledge_graph import ArtifactRef, ContributionKind, LeanRole
from discovery_net.verification.certificates import (
    GraphEvaluationState,
    LocalArtifactCertificate,
    LocalStatus,
    VerificationResult,
    VerificationStatus,
)


@dataclass(frozen=True, slots=True)
class _HornPassOutcome:
    discharged: frozenset[ArtifactRef]
    refuted: frozenset[ArtifactRef]
    proofs_by_target: Mapping[ArtifactRef, tuple[ArtifactRef, ...]]
    refutations_by_target: Mapping[ArtifactRef, tuple[ArtifactRef, ...]]


def compute_lfp_state(
    certificates: Mapping[ArtifactRef, LocalArtifactCertificate],
) -> GraphEvaluationState:
    """Compute discharged, refuted, and conflicting statements via alternating Horn LFP.

    Uses the monotone 2-step alternating fixed point (well-founded semantics):
    1. Over-approximate refutations assuming only grounded refutations are blocked.
    2. Compute grounded refutations by blocking every over-approximated refutation.
    3. Repeat until `grounded_refuted` stabilizes.

    A statement whose only refutation depends on a refuted assumption loses that
    refutation; an independent surviving refutation still counts. Any statement with
    both affirmative and negative support is recorded in `conflicting_statements` and
    withheld from unconditional `discharged_statements`.

    Args:
        certificates: Local single-artifact certificates keyed by `ArtifactRef`.

    Returns:
        An immutable `GraphEvaluationState` with truth sets, witnesses, and advisory
        inconclusive candidate references.
    """
    inconclusive = _collect_inconclusive_by_target(certificates)
    grounded_refuted: frozenset[ArtifactRef] = frozenset()
    over_outcome = _run_horn_pass(certificates, blocked_assumptions=grounded_refuted)

    while True:
        under_outcome = _run_horn_pass(certificates, blocked_assumptions=over_outcome.refuted)
        if under_outcome.refuted == grounded_refuted:
            break
        grounded_refuted = under_outcome.refuted
        over_outcome = _run_horn_pass(certificates, blocked_assumptions=grounded_refuted)

    final_outcome = _run_horn_pass(certificates, blocked_assumptions=over_outcome.refuted)
    ungrounded_refutations = over_outcome.refuted - grounded_refuted
    affirmative_and_negative = (
        over_outcome.discharged | final_outcome.discharged
    ) & over_outcome.refuted
    conflicting = frozenset(affirmative_and_negative | ungrounded_refutations)
    safe_discharged = frozenset(final_outcome.discharged - over_outcome.refuted - conflicting)

    return GraphEvaluationState(
        discharged_statements=safe_discharged,
        refuted_statements=grounded_refuted,
        conflicting_statements=conflicting,
        supporting_proofs=final_outcome.proofs_by_target,
        supporting_refutations=under_outcome.refutations_by_target,
        inconclusive_by_target=inconclusive,
    )


def _collect_inconclusive_by_target(
    certificates: Mapping[ArtifactRef, LocalArtifactCertificate],
) -> dict[ArtifactRef, tuple[ArtifactRef, ...]]:
    grouped: defaultdict[ArtifactRef, list[ArtifactRef]] = defaultdict(list)
    for ref in sorted(certificates):
        cert = certificates[ref]
        if cert.local_status is not LocalStatus.UNVERIFIABLE or cert.target is None:
            continue
        if cert.role in {LeanRole.PROOF, LeanRole.REFUTATION}:
            grouped[cert.target].append(ref)
    return {target: tuple(refs) for target, refs in grouped.items()}


def _active_witness_certificates(
    certificates: Mapping[ArtifactRef, LocalArtifactCertificate],
    blocked_assumptions: frozenset[ArtifactRef],
) -> list[LocalArtifactCertificate]:
    active: list[LocalArtifactCertificate] = []
    for ref in sorted(certificates):
        cert = certificates[ref]
        if cert.local_status is not LocalStatus.LOCALLY_VALID or cert.target is None:
            continue
        if cert.role not in {LeanRole.PROOF, LeanRole.REFUTATION}:
            continue
        if any(assumption in blocked_assumptions for assumption in cert.transitive_assumptions):
            continue
        active.append(cert)
    return active


def _run_horn_pass(
    certificates: Mapping[ArtifactRef, LocalArtifactCertificate],
    *,
    blocked_assumptions: frozenset[ArtifactRef],
) -> _HornPassOutcome:
    active = _active_witness_certificates(certificates, blocked_assumptions)
    remaining: list[int] = []
    dependents: defaultdict[ArtifactRef, list[int]] = defaultdict(list)
    for idx, cert in enumerate(active):
        unique = frozenset(cert.transitive_assumptions)
        remaining.append(len(unique))
        for assumption in unique:
            dependents[assumption].append(idx)

    discharged: set[ArtifactRef] = set()
    refuted: set[ArtifactRef] = set()
    proofs_by_target: defaultdict[ArtifactRef, list[ArtifactRef]] = defaultdict(list)
    refutes_by_target: defaultdict[ArtifactRef, list[ArtifactRef]] = defaultdict(list)
    queue: deque[int] = deque(idx for idx, count in enumerate(remaining) if count == 0)

    while queue:
        cert = active[queue.popleft()]
        if cert.target is None:
            continue
        _apply_fired_witness(
            cert=cert,
            certificates=certificates,
            discharged=discharged,
            refuted=refuted,
            proofs_by_target=proofs_by_target,
            refutes_by_target=refutes_by_target,
            dependents=dependents,
            remaining=remaining,
            queue=queue,
        )

    return _HornPassOutcome(
        discharged=frozenset(discharged),
        refuted=frozenset(refuted),
        proofs_by_target={k: tuple(v) for k, v in proofs_by_target.items()},
        refutations_by_target={k: tuple(v) for k, v in refutes_by_target.items()},
    )


def _apply_fired_witness(
    *,
    cert: LocalArtifactCertificate,
    certificates: Mapping[ArtifactRef, LocalArtifactCertificate],
    discharged: set[ArtifactRef],
    refuted: set[ArtifactRef],
    proofs_by_target: defaultdict[ArtifactRef, list[ArtifactRef]],
    refutes_by_target: defaultdict[ArtifactRef, list[ArtifactRef]],
    dependents: defaultdict[ArtifactRef, list[int]],
    remaining: list[int],
    queue: deque[int],
) -> None:
    target = cert.target
    if target is None:
        return
    if cert.role is LeanRole.REFUTATION:
        refuted.add(target)
        refutes_by_target[target].append(cert.artifact_ref)
        return
    target_cert = certificates.get(target)
    if target_cert is not None and target_cert.contribution_kind is ContributionKind.AXIOM:
        return
    proofs_by_target[target].append(cert.artifact_ref)
    if target in discharged:
        return
    discharged.add(target)
    for dep_idx in dependents.get(target, ()):
        remaining[dep_idx] -= 1
        if remaining[dep_idx] == 0:
            queue.append(dep_idx)


def evaluate_certificates(
    reference: ArtifactRef,
    certificates: Mapping[ArtifactRef, LocalArtifactCertificate],
    *,
    state: GraphEvaluationState | None = None,
    search_complete: bool = True,
) -> VerificationResult:
    """Derive the deterministic `VerificationResult` for `reference` from local certificates.

    Args:
        reference: Target artifact reference to evaluate.
        certificates: Local single-artifact certificates for the evaluated snapshot.
        state: Optional precomputed `GraphEvaluationState` for batch evaluation.
        search_complete: Whether bounded candidate search finished without hitting limits.

    Returns:
        An immutable `VerificationResult` with discharging witnesses, unresolved
        assumptions, conflicts, and advisory inconclusive candidate IDs.
    """
    cert = certificates.get(reference)
    if cert is None:
        return VerificationResult(
            artifact_ref=reference,
            status=VerificationStatus.FAILED,
            search_complete=search_complete,
            reason=f"artifact '{reference}' was not found",
        )
    if cert.local_status is LocalStatus.FAILED:
        return _from_cert(cert, VerificationStatus.FAILED, search_complete=search_complete)
    if cert.local_status is LocalStatus.UNVERIFIABLE:
        return _from_cert(cert, VerificationStatus.UNVERIFIABLE, search_complete=search_complete)

    eval_state = compute_lfp_state(certificates) if state is None else state
    advisory = _collect_advisory(reference, cert, eval_state)
    if cert.role is LeanRole.STATEMENT:
        return _evaluate_statement(reference, cert, eval_state, advisory, search_complete)
    return _evaluate_non_statement(cert, eval_state, advisory, search_complete)


def _evaluate_statement(
    reference: ArtifactRef,
    cert: LocalArtifactCertificate,
    state: GraphEvaluationState,
    advisory: tuple[ArtifactRef, ...],
    search_complete: bool,
) -> VerificationResult:
    conflicts = (reference,) if reference in state.conflicting_statements else ()
    if reference in state.refuted_statements:
        return _from_cert(
            cert,
            VerificationStatus.FAILED,
            refuted=(reference,),
            advisory=advisory,
            witnesses=state.supporting_refutations.get(reference, ()),
            conflicts=conflicts,
            search_complete=search_complete,
            reason=f"statement '{reference}' was refuted",
        )
    discharged, undischarged, refuted, dep_conflicts = _partition_assumptions(
        cert.transitive_assumptions, state
    )
    all_conflicts = tuple(dict.fromkeys((*conflicts, *dep_conflicts)))
    if refuted:
        return _from_cert(
            cert,
            VerificationStatus.FAILED,
            discharged=discharged,
            undischarged=undischarged,
            refuted=refuted,
            advisory=advisory,
            conflicts=all_conflicts,
            search_complete=search_complete,
            reason=f"assumed statement refuted: {', '.join(refuted)}",
        )
    if undischarged:
        return _from_cert(
            cert,
            VerificationStatus.CONDITIONAL,
            discharged=discharged,
            undischarged=undischarged,
            advisory=advisory,
            conflicts=all_conflicts,
            search_complete=search_complete,
        )
    return _finalize_statement_status(
        reference, cert, state, discharged, advisory, all_conflicts, search_complete
    )


def _finalize_statement_status(
    reference: ArtifactRef,
    cert: LocalArtifactCertificate,
    state: GraphEvaluationState,
    discharged: tuple[ArtifactRef, ...],
    advisory: tuple[ArtifactRef, ...],
    conflicts: tuple[ArtifactRef, ...],
    search_complete: bool,
) -> VerificationResult:
    if conflicts:
        return _from_cert(
            cert,
            VerificationStatus.WELL_FORMED,
            discharged=discharged,
            advisory=advisory,
            witnesses=state.supporting_proofs.get(reference, ()),
            conflicts=conflicts,
            search_complete=search_complete,
            reason=f"conflicting affirmative and negative support for '{reference}'",
        )
    if cert.contribution_kind is ContributionKind.AXIOM:
        return _from_cert(
            cert,
            VerificationStatus.WELL_FORMED,
            discharged=discharged,
            advisory=advisory,
            search_complete=search_complete,
        )
    if reference in state.discharged_statements:
        return _from_cert(
            cert,
            VerificationStatus.VERIFIED,
            discharged=discharged,
            advisory=advisory,
            witnesses=state.supporting_proofs.get(reference, ()),
            search_complete=search_complete,
        )
    return _from_cert(
        cert,
        VerificationStatus.WELL_FORMED,
        discharged=discharged,
        advisory=advisory,
        search_complete=search_complete,
    )


def _evaluate_non_statement(
    cert: LocalArtifactCertificate,
    state: GraphEvaluationState,
    advisory: tuple[ArtifactRef, ...],
    search_complete: bool,
) -> VerificationResult:
    discharged, undischarged, refuted, conflicts = _partition_assumptions(
        cert.transitive_assumptions, state
    )
    if refuted:
        return _from_cert(
            cert,
            VerificationStatus.FAILED,
            discharged=discharged,
            undischarged=undischarged,
            refuted=refuted,
            advisory=advisory,
            conflicts=conflicts,
            search_complete=search_complete,
            reason=f"assumed statement refuted: {', '.join(refuted)}",
        )
    if undischarged:
        return _from_cert(
            cert,
            VerificationStatus.CONDITIONAL,
            discharged=discharged,
            undischarged=undischarged,
            advisory=advisory,
            conflicts=conflicts,
            search_complete=search_complete,
        )
    base_status = (
        VerificationStatus.WELL_FORMED
        if cert.role is LeanRole.CONTEXT
        else VerificationStatus.VERIFIED
    )
    return _from_cert(
        cert,
        base_status,
        discharged=discharged,
        advisory=advisory,
        conflicts=conflicts,
        search_complete=search_complete,
    )


def _partition_assumptions(
    assumptions: tuple[ArtifactRef, ...],
    state: GraphEvaluationState,
) -> tuple[
    tuple[ArtifactRef, ...],
    tuple[ArtifactRef, ...],
    tuple[ArtifactRef, ...],
    tuple[ArtifactRef, ...],
]:
    discharged: list[ArtifactRef] = []
    undischarged: list[ArtifactRef] = []
    refuted: list[ArtifactRef] = []
    conflicts: list[ArtifactRef] = []
    for ref in assumptions:
        if ref in state.conflicting_statements:
            conflicts.append(ref)
        if ref in state.refuted_statements:
            refuted.append(ref)
            continue
        if ref in state.discharged_statements:
            discharged.append(ref)
            continue
        undischarged.append(ref)
    return tuple(discharged), tuple(undischarged), tuple(refuted), tuple(conflicts)


def _collect_advisory(
    reference: ArtifactRef,
    cert: LocalArtifactCertificate,
    state: GraphEvaluationState,
) -> tuple[ArtifactRef, ...]:
    targets = (
        (reference, *cert.transitive_assumptions)
        if cert.role is LeanRole.STATEMENT
        else cert.transitive_assumptions
    )
    return tuple(
        dict.fromkeys(
            cand for target in targets for cand in state.inconclusive_by_target.get(target, ())
        )
    )


def _from_cert(
    cert: LocalArtifactCertificate,
    status: VerificationStatus,
    *,
    discharged: tuple[ArtifactRef, ...] = (),
    undischarged: tuple[ArtifactRef, ...] = (),
    refuted: tuple[ArtifactRef, ...] = (),
    advisory: tuple[ArtifactRef, ...] = (),
    witnesses: tuple[ArtifactRef, ...] = (),
    conflicts: tuple[ArtifactRef, ...] = (),
    search_complete: bool = True,
    reason: str | None = None,
) -> VerificationResult:
    resolved_reason = reason if reason is not None else cert.reason
    return VerificationResult(
        artifact_ref=cert.artifact_ref,
        status=status,
        role=cert.role,
        declaration=cert.declaration,
        target=cert.target,
        axioms=cert.axioms,
        undischarged_assumptions=undischarged,
        discharged_assumptions=discharged,
        refuted_assumptions=refuted,
        inconclusive_candidates=advisory,
        supporting_witnesses=witnesses,
        conflicting_statements=conflicts,
        search_complete=search_complete,
        reason=resolved_reason,
        failure_kind=cert.failure_kind if status is VerificationStatus.UNVERIFIABLE else None,
    )
