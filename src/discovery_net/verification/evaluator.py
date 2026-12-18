"""Pure deterministic fixed-point mathematical evaluation over snapshots and evidence."""

from __future__ import annotations

from collections import deque
from collections.abc import Iterable, Mapping
from dataclasses import dataclass

from discovery_net.knowledge_graph import ArtifactRef, Contribution, ContributionKind, LeanRole
from discovery_net.verification.certificates import (
    AttemptRecord,
    AttemptStatus,
    FailureKind,
    LocalCertificate,
    PipelineCounters,
    VerificationResult,
    VerificationStatus,
)
from discovery_net.verification.planner import VerificationSnapshot


@dataclass(frozen=True, slots=True, kw_only=True)
class EvidenceDemand:
    """One unevaluated witness that could settle or refute an open statement."""

    statement_ref: ArtifactRef
    witness_ref: ArtifactRef


@dataclass(frozen=True, slots=True, kw_only=True)
class EvaluationOutcome:
    """Pure evaluation result together with any missing candidate evidence demands."""

    result: VerificationResult
    demands: tuple[EvidenceDemand, ...] = ()


@dataclass(frozen=True, slots=True, kw_only=True)
class _EvalInputs:
    snapshot: VerificationSnapshot
    certificates: Mapping[ArtifactRef, LocalCertificate]
    attempts: Mapping[ArtifactRef, AttemptRecord]


@dataclass(frozen=True, slots=True, kw_only=True)
class _InconclusiveInfo:
    candidates: tuple[ArtifactRef, ...]
    failure_kind: FailureKind | None
    reason: str


@dataclass(frozen=True, slots=True, kw_only=True)
class _GraphState:
    grounded_claims: frozenset[ArtifactRef]
    refuted_statements: frozenset[ArtifactRef]
    inconclusive_statements: Mapping[ArtifactRef, _InconclusiveInfo]


@dataclass(frozen=True, slots=True, kw_only=True)
class _AssumptionPartition:
    discharged: tuple[ArtifactRef, ...] = ()
    undischarged: tuple[ArtifactRef, ...] = ()
    refuted: tuple[ArtifactRef, ...] = ()


def evaluate(
    snapshot: VerificationSnapshot,
    certificates: Mapping[ArtifactRef, LocalCertificate],
    attempts: Mapping[ArtifactRef, AttemptRecord],
    target_ref: ArtifactRef,
    *,
    counters: PipelineCounters | None = None,
) -> EvaluationOutcome:
    """Deterministically evaluate `target_ref` from immutable snapshot, certificates, and attempts.

    Performs zero filesystem access, zero subprocesses, zero Lean execution, zero cache
    mutation, and zero clock reads.
    """
    if counters is not None:
        counters.pure_evaluations += 1
    contrib = snapshot.get(target_ref)
    if contrib is None:
        return _missing_or_non_lean(target_ref, f"contribution not found: '{target_ref}'")
    if contrib.lean is None:
        return _missing_or_non_lean(target_ref, "contribution does not carry a LeanSpec")
    cert = certificates.get(target_ref)
    if cert is None:
        return _uncertified_outcome(target_ref, contrib, attempts.get(target_ref))
    inputs = _EvalInputs(snapshot=snapshot, certificates=certificates, attempts=attempts)
    state = _compute_graph_state(inputs)
    result = _synthesize_result(cert, state)
    demands = _collect_demands(inputs, cert, result, state)
    return EvaluationOutcome(result=result, demands=demands)


def _missing_or_non_lean(target_ref: ArtifactRef, reason: str) -> EvaluationOutcome:
    return EvaluationOutcome(
        result=VerificationResult(
            artifact_ref=target_ref,
            status=VerificationStatus.FAILED,
            reason=reason,
        )
    )


def _uncertified_outcome(
    target_ref: ArtifactRef,
    contrib: Contribution,
    attempt: AttemptRecord | None,
) -> EvaluationOutcome:
    assert contrib.lean is not None
    spec = contrib.lean
    if attempt is None:
        return EvaluationOutcome(
            result=VerificationResult(
                artifact_ref=target_ref,
                status=VerificationStatus.UNVERIFIABLE,
                role=spec.role,
                declaration=spec.declaration,
                target=spec.target,
                reason="verification evidence not yet acquired",
            )
        )
    status = (
        VerificationStatus.FAILED
        if attempt.status is AttemptStatus.FAILED
        else VerificationStatus.UNVERIFIABLE
    )
    return EvaluationOutcome(
        result=VerificationResult(
            artifact_ref=target_ref,
            status=status,
            role=spec.role,
            declaration=spec.declaration,
            target=spec.target,
            reason=attempt.reason,
            failure_kind=attempt.failure_kind,
        )
    )


def _eligible_witnesses(
    snapshot: VerificationSnapshot,
    statement_ref: ArtifactRef,
) -> tuple[tuple[ArtifactRef, LeanRole], ...]:
    stmt = snapshot.get(statement_ref)
    if stmt is None or stmt.lean is None or stmt.lean.role is not LeanRole.STATEMENT:
        return ()
    eligible: list[tuple[ArtifactRef, LeanRole]] = []
    for witness_ref in snapshot.witnesses_for(statement_ref):
        if witness_ref == statement_ref:
            continue
        witness = snapshot.get(witness_ref)
        if witness is None or witness.lean is None:
            continue
        role = witness.lean.role
        if role is LeanRole.REFUTATION or (
            role is LeanRole.PROOF and stmt.kind is ContributionKind.CLAIM
        ):
            eligible.append((witness_ref, role))
    return tuple(eligible)


def _compute_graph_state(inputs: _EvalInputs) -> _GraphState:
    grounded_raw = _compute_grounded_claims(inputs, blocked=frozenset())
    refuted = _compute_refuted_statements(inputs, grounded_raw)
    grounded = (
        _compute_grounded_claims(inputs, blocked=refuted)
        if grounded_raw & refuted
        else grounded_raw
    )
    inconclusive = _compute_inconclusive_statements(inputs, grounded, refuted)
    return _GraphState(
        grounded_claims=grounded,
        refuted_statements=refuted,
        inconclusive_statements=inconclusive,
    )


def _compute_grounded_claims(
    inputs: _EvalInputs,
    *,
    blocked: frozenset[ArtifactRef],
) -> frozenset[ArtifactRef]:
    remaining: dict[ArtifactRef, int] = {}
    dependents: dict[ArtifactRef, list[ArtifactRef]] = {}
    queue: deque[ArtifactRef] = deque()
    for ref in sorted(inputs.certificates):
        cert = inputs.certificates[ref]
        if not _is_groundable_proof(inputs.snapshot, cert, blocked):
            continue
        assumptions = cert.transitive_assumptions
        remaining[ref] = len(assumptions)
        for assumption in assumptions:
            dependents.setdefault(assumption, []).append(ref)
        if not assumptions:
            queue.append(ref)
    return _drain_grounding_queue(inputs.certificates, queue, remaining, dependents)


def _is_groundable_proof(
    snapshot: VerificationSnapshot,
    cert: LocalCertificate,
    blocked: frozenset[ArtifactRef],
) -> bool:
    if cert.role is not LeanRole.PROOF or cert.target is None:
        return False
    if cert.target in blocked or cert.artifact_ref == cert.target:
        return False
    target = snapshot.get(cert.target)
    if target is None or target.kind is not ContributionKind.CLAIM:
        return False
    return not any(assumption in blocked for assumption in cert.transitive_assumptions)


def _drain_grounding_queue(
    certificates: Mapping[ArtifactRef, LocalCertificate],
    queue: deque[ArtifactRef],
    remaining: dict[ArtifactRef, int],
    dependents: Mapping[ArtifactRef, list[ArtifactRef]],
) -> frozenset[ArtifactRef]:
    grounded: set[ArtifactRef] = set()
    while queue:
        proof_ref = queue.popleft()
        target_ref = certificates[proof_ref].target
        if target_ref is None or target_ref in grounded:
            continue
        grounded.add(target_ref)
        _decrement_dependents(dependents.get(target_ref, ()), remaining, queue)
    return frozenset(grounded)


def _decrement_dependents(
    dependent_refs: Iterable[ArtifactRef],
    remaining: dict[ArtifactRef, int],
    queue: deque[ArtifactRef],
) -> None:
    for dependent_ref in dependent_refs:
        remaining[dependent_ref] -= 1
        if remaining[dependent_ref] == 0:
            queue.append(dependent_ref)


def _compute_refuted_statements(
    inputs: _EvalInputs,
    grounded: frozenset[ArtifactRef],
) -> frozenset[ArtifactRef]:
    refuted: set[ArtifactRef] = set()
    for cert in inputs.certificates.values():
        if cert.role is not LeanRole.REFUTATION or cert.target is None:
            continue
        if cert.artifact_ref == cert.target:
            continue
        target = inputs.snapshot.get(cert.target)
        if target is None or target.lean is None or target.lean.role is not LeanRole.STATEMENT:
            continue
        if all(assumption in grounded for assumption in cert.transitive_assumptions):
            refuted.add(cert.target)
    return frozenset(refuted)


def _compute_inconclusive_statements(
    inputs: _EvalInputs,
    grounded: frozenset[ArtifactRef],
    refuted: frozenset[ArtifactRef],
) -> Mapping[ArtifactRef, _InconclusiveInfo]:
    wit_info: dict[ArtifactRef, _InconclusiveInfo] = {
        ref: _InconclusiveInfo(
            candidates=(ref,),
            failure_kind=attempt.failure_kind,
            reason=attempt.reason,
        )
        for ref, attempt in sorted(inputs.attempts.items())
        if ref not in inputs.certificates and attempt.status is AttemptStatus.UNVERIFIABLE
    }
    stmt_info: dict[ArtifactRef, _InconclusiveInfo] = {}
    settled = grounded | refuted
    changed = True
    while changed:
        changed = _propagate_inconclusive_statements(inputs.snapshot, settled, wit_info, stmt_info)
        if _propagate_inconclusive_witnesses(inputs, refuted, stmt_info, wit_info):
            changed = True
    return stmt_info


def _propagate_inconclusive_statements(
    snapshot: VerificationSnapshot,
    settled: frozenset[ArtifactRef],
    wit_info: Mapping[ArtifactRef, _InconclusiveInfo],
    stmt_info: dict[ArtifactRef, _InconclusiveInfo],
) -> bool:
    changed = False
    for stmt_ref in snapshot.ordered_refs:
        if stmt_ref in settled or stmt_ref in stmt_info:
            continue
        collected = _collect_statement_inconclusive_info(snapshot, stmt_ref, wit_info)
        if collected is not None:
            stmt_info[stmt_ref] = collected
            changed = True
    return changed


def _collect_statement_inconclusive_info(
    snapshot: VerificationSnapshot,
    stmt_ref: ArtifactRef,
    wit_info: Mapping[ArtifactRef, _InconclusiveInfo],
) -> _InconclusiveInfo | None:
    matched: list[tuple[ArtifactRef, LeanRole, _InconclusiveInfo]] = [
        (witness_ref, role, info)
        for witness_ref, role in _eligible_witnesses(snapshot, stmt_ref)
        if (info := wit_info.get(witness_ref)) is not None
    ]
    if not matched:
        return None
    candidates = _unique_ordered_refs(leaf for _, _, info in matched for leaf in info.candidates)
    first_kind = next((info.failure_kind for _, _, info in matched if info.failure_kind), None)
    first_wit, first_role, first_info = matched[0]
    label = "refutation" if first_role is LeanRole.REFUTATION else "proof"
    return _InconclusiveInfo(
        candidates=candidates,
        failure_kind=first_kind,
        reason=f"inconclusive {label} '{first_wit}' for '{stmt_ref}': {first_info.reason}",
    )


def _propagate_inconclusive_witnesses(
    inputs: _EvalInputs,
    refuted: frozenset[ArtifactRef],
    stmt_info: Mapping[ArtifactRef, _InconclusiveInfo],
    wit_info: dict[ArtifactRef, _InconclusiveInfo],
) -> bool:
    changed = False
    for ref in sorted(inputs.certificates):
        if ref in wit_info:
            continue
        cert = inputs.certificates[ref]
        if _witness_cannot_ground(inputs.snapshot, cert, refuted):
            continue
        info = _merge_inconclusive_assumptions(cert.transitive_assumptions, stmt_info)
        if info is not None:
            wit_info[ref] = info
            changed = True
    return changed


def _witness_cannot_ground(
    snapshot: VerificationSnapshot,
    cert: LocalCertificate,
    refuted: frozenset[ArtifactRef],
) -> bool:
    for assumption in cert.transitive_assumptions:
        if assumption in refuted:
            return True
        contrib = snapshot.get(assumption)
        if contrib is not None and contrib.kind is ContributionKind.AXIOM:
            return True
    return False


def _merge_inconclusive_assumptions(
    assumptions: tuple[ArtifactRef, ...],
    stmt_info: Mapping[ArtifactRef, _InconclusiveInfo],
) -> _InconclusiveInfo | None:
    matched = [info for ref in assumptions if (info := stmt_info.get(ref)) is not None]
    if not matched:
        return None
    candidates = _unique_ordered_refs(leaf for info in matched for leaf in info.candidates)
    first_kind = next((info.failure_kind for info in matched if info.failure_kind), None)
    return _InconclusiveInfo(
        candidates=candidates,
        failure_kind=first_kind,
        reason=matched[0].reason,
    )


def _unique_ordered_refs(refs: Iterable[ArtifactRef]) -> tuple[ArtifactRef, ...]:
    seen: set[ArtifactRef] = set()
    ordered: list[ArtifactRef] = []
    for ref in refs:
        if ref not in seen:
            seen.add(ref)
            ordered.append(ref)
    return tuple(ordered)


def _synthesize_result(cert: LocalCertificate, state: _GraphState) -> VerificationResult:
    partition = _partition_assumptions(cert.transitive_assumptions, state)
    if partition.refuted:
        return _build_result(
            cert,
            status=VerificationStatus.FAILED,
            partition=partition,
            reason=f"assumed statement refuted: {partition.refuted[0]}",
        )
    inconclusive = _merge_inconclusive_assumptions(
        partition.undischarged, state.inconclusive_statements
    )
    if inconclusive is not None:
        return _build_result(
            cert,
            status=VerificationStatus.UNVERIFIABLE,
            partition=partition,
            inconclusive=inconclusive,
        )
    if partition.undischarged:
        return _build_result(cert, status=VerificationStatus.CONDITIONAL, partition=partition)
    return _synthesize_discharged_result(cert, partition, state)


def _partition_assumptions(
    assumptions: tuple[ArtifactRef, ...],
    state: _GraphState,
) -> _AssumptionPartition:
    discharged: list[ArtifactRef] = []
    undischarged: list[ArtifactRef] = []
    refuted: list[ArtifactRef] = []
    for assumption in assumptions:
        if assumption in state.refuted_statements:
            refuted.append(assumption)
        elif assumption in state.grounded_claims:
            discharged.append(assumption)
        else:
            undischarged.append(assumption)
    return _AssumptionPartition(
        discharged=tuple(discharged),
        undischarged=tuple(undischarged),
        refuted=tuple(refuted),
    )


def _synthesize_discharged_result(
    cert: LocalCertificate,
    partition: _AssumptionPartition,
    state: _GraphState,
) -> VerificationResult:
    if cert.role is LeanRole.CONTEXT:
        return _build_result(cert, status=VerificationStatus.WELL_FORMED, partition=partition)
    if cert.role in {LeanRole.PROOF, LeanRole.REFUTATION}:
        return _build_result(cert, status=VerificationStatus.VERIFIED, partition=partition)
    if cert.artifact_ref in state.refuted_statements:
        refuted_part = _AssumptionPartition(
            discharged=partition.discharged, refuted=(cert.artifact_ref,)
        )
        return _build_result(
            cert,
            status=VerificationStatus.FAILED,
            partition=refuted_part,
            reason=f"statement '{cert.artifact_ref}' was refuted",
        )
    if cert.artifact_ref in state.grounded_claims:
        return _build_result(cert, status=VerificationStatus.VERIFIED, partition=partition)
    inconclusive = state.inconclusive_statements.get(cert.artifact_ref)
    if inconclusive is not None:
        return _build_result(
            cert,
            status=VerificationStatus.UNVERIFIABLE,
            partition=partition,
            inconclusive=inconclusive,
        )
    return _build_result(cert, status=VerificationStatus.WELL_FORMED, partition=partition)


def _build_result(
    cert: LocalCertificate,
    *,
    status: VerificationStatus,
    partition: _AssumptionPartition,
    inconclusive: _InconclusiveInfo | None = None,
    reason: str | None = None,
) -> VerificationResult:
    return VerificationResult(
        artifact_ref=cert.artifact_ref,
        status=status,
        role=cert.role,
        declaration=cert.declaration,
        target=cert.target,
        axioms=cert.axioms,
        discharged_assumptions=partition.discharged,
        undischarged_assumptions=partition.undischarged,
        refuted_assumptions=partition.refuted,
        inconclusive_candidates=inconclusive.candidates if inconclusive is not None else (),
        reason=inconclusive.reason if inconclusive is not None else reason,
        failure_kind=inconclusive.failure_kind if inconclusive is not None else None,
    )


def _collect_demands(
    inputs: _EvalInputs,
    cert: LocalCertificate,
    result: VerificationResult,
    state: _GraphState,
) -> tuple[EvidenceDemand, ...]:
    if result.status in {VerificationStatus.VERIFIED, VerificationStatus.FAILED}:
        return ()
    settled = state.grounded_claims | state.refuted_statements
    initial_open = _initial_open_statements(cert, result, settled)
    if not initial_open:
        return ()
    return _bfs_open_demands(inputs, initial_open, settled, state.refuted_statements)


def _initial_open_statements(
    cert: LocalCertificate,
    result: VerificationResult,
    settled: frozenset[ArtifactRef],
) -> tuple[ArtifactRef, ...]:
    if result.undischarged_assumptions:
        return tuple(ref for ref in result.undischarged_assumptions if ref not in settled)
    if cert.role is LeanRole.STATEMENT and cert.artifact_ref not in settled:
        return (cert.artifact_ref,)
    return ()


def _bfs_open_demands(
    inputs: _EvalInputs,
    initial_open: tuple[ArtifactRef, ...],
    settled: frozenset[ArtifactRef],
    refuted: frozenset[ArtifactRef],
) -> tuple[EvidenceDemand, ...]:
    queue: deque[ArtifactRef] = deque(initial_open)
    visited: set[ArtifactRef] = set(initial_open)
    demands: list[EvidenceDemand] = []
    seen_witnesses: set[ArtifactRef] = set()
    while queue:
        stmt_ref = queue.popleft()
        _expand_statement_demands(
            stmt_ref, inputs, settled, refuted, (queue, visited, demands, seen_witnesses)
        )
    return tuple(demands)


def _expand_statement_demands(
    stmt_ref: ArtifactRef,
    inputs: _EvalInputs,
    settled: frozenset[ArtifactRef],
    refuted: frozenset[ArtifactRef],
    bfs_state: tuple[
        deque[ArtifactRef],
        set[ArtifactRef],
        list[EvidenceDemand],
        set[ArtifactRef],
    ],
) -> None:
    queue, visited, demands, seen_witnesses = bfs_state
    for witness_ref, _role in _eligible_witnesses(inputs.snapshot, stmt_ref):
        if witness_ref not in inputs.certificates and witness_ref not in inputs.attempts:
            _record_demand(stmt_ref, witness_ref, seen_witnesses, demands)
            continue
        wit_cert = inputs.certificates.get(witness_ref)
        if wit_cert is None or _witness_cannot_ground(inputs.snapshot, wit_cert, refuted):
            continue
        _enqueue_unsettled_assumptions(wit_cert.transitive_assumptions, settled, visited, queue)


def _record_demand(
    stmt_ref: ArtifactRef,
    witness_ref: ArtifactRef,
    seen_witnesses: set[ArtifactRef],
    demands: list[EvidenceDemand],
) -> None:
    if witness_ref in seen_witnesses:
        return
    seen_witnesses.add(witness_ref)
    demands.append(EvidenceDemand(statement_ref=stmt_ref, witness_ref=witness_ref))


def _enqueue_unsettled_assumptions(
    assumptions: tuple[ArtifactRef, ...],
    settled: frozenset[ArtifactRef],
    visited: set[ArtifactRef],
    queue: deque[ArtifactRef],
) -> None:
    for assumption in assumptions:
        if assumption not in settled and assumption not in visited:
            visited.add(assumption)
            queue.append(assumption)
