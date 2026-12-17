"""Pure witness candidate discovery, hint validation, and fair bounded search policy."""

from __future__ import annotations

import time
from collections import defaultdict, deque
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass

from discovery_net.knowledge_graph import ArtifactRef, ContributionKind, LeanRole
from discovery_net.verification.certificates import (
    CandidateSearchPolicy,
    ContributionLookup,
    FailureKind,
    LocalArtifactCertificate,
    LocalStatus,
)
from discovery_net.verification.evaluation import compute_lfp_state

type CertifyFn = Callable[[ArtifactRef, float | None], LocalArtifactCertificate]
type ProofHintInput = Mapping[ArtifactRef, ArtifactRef | Sequence[ArtifactRef]]


@dataclass(frozen=True, slots=True)
class CandidateIndex:
    """Deterministic mapping from statement refs to candidate proofs and refutations."""

    proofs_by_target: Mapping[ArtifactRef, tuple[ArtifactRef, ...]]
    refutations_by_target: Mapping[ArtifactRef, tuple[ArtifactRef, ...]]
    signer_by_ref: Mapping[ArtifactRef, str]


@dataclass(frozen=True, slots=True)
class CandidateSearchSummary:
    """Outcome of bounded witness candidate exploration."""

    search_complete: bool
    attempted_candidates: int
    escalated_candidates: int


def build_candidate_index(
    lookup: ContributionLookup,
    *,
    signer_by_ref: Mapping[ArtifactRef, str] | None = None,
) -> CandidateIndex:
    """Index candidate `PROOF` and `REFUTATION` artifacts by target in one linear scan."""
    proofs: defaultdict[ArtifactRef, list[ArtifactRef]] = defaultdict(list)
    refutations: defaultdict[ArtifactRef, list[ArtifactRef]] = defaultdict(list)
    for ref, contrib in lookup.all_contributions():
        if contrib.lean is None or contrib.lean.target is None:
            continue
        if contrib.lean.role is LeanRole.PROOF:
            proofs[contrib.lean.target].append(ref)
        elif contrib.lean.role is LeanRole.REFUTATION:
            refutations[contrib.lean.target].append(ref)
    return CandidateIndex(
        proofs_by_target={k: tuple(v) for k, v in proofs.items()},
        refutations_by_target={k: tuple(v) for k, v in refutations.items()},
        signer_by_ref=signer_by_ref if signer_by_ref is not None else {},
    )


def validate_proof_hints(
    proof_hints: ProofHintInput | None,
    lookup: ContributionLookup,
) -> dict[ArtifactRef, tuple[ArtifactRef, ...]]:
    """Validate explicit `STATEMENT -> PROOF` hints, rejecting unrelated or invalid targets.

    Raises:
        ValueError: If any hint references a missing artifact, an axiom, a non-statement
            target, a non-proof candidate, or a proof targeting a different statement.
    """
    if not proof_hints:
        return {}
    validated: dict[ArtifactRef, tuple[ArtifactRef, ...]] = {}
    for stmt_ref, raw_hints in proof_hints.items():
        _validate_hint_statement(stmt_ref, lookup)
        refs = (raw_hints,) if isinstance(raw_hints, str) else tuple(raw_hints)
        if not refs:
            raise ValueError(f"proof hint for '{stmt_ref}' must name at least one proof")
        deduped: list[ArtifactRef] = []
        for proof_ref in refs:
            _validate_hint_proof(stmt_ref, proof_ref, lookup)
            if proof_ref not in deduped:
                deduped.append(proof_ref)
        validated[stmt_ref] = tuple(deduped)
    return validated


def _validate_hint_statement(stmt_ref: ArtifactRef, lookup: ContributionLookup) -> None:
    stmt = lookup.get(stmt_ref)
    if stmt is None:
        raise ValueError(f"proof hint statement '{stmt_ref}' was not found")
    if stmt.lean is None or stmt.lean.role is not LeanRole.STATEMENT:
        raise ValueError(f"proof hint target '{stmt_ref}' must be a Lean statement artifact")
    if stmt.kind is ContributionKind.AXIOM:
        raise ValueError(f"proof hint target '{stmt_ref}' is an axiom and cannot be discharged")


def _validate_hint_proof(
    stmt_ref: ArtifactRef,
    proof_ref: ArtifactRef,
    lookup: ContributionLookup,
) -> None:
    proof = lookup.get(proof_ref)
    if proof is None:
        raise ValueError(f"proof hint candidate '{proof_ref}' was not found")
    if proof.lean is None or proof.lean.role is not LeanRole.PROOF:
        raise ValueError(f"proof hint candidate '{proof_ref}' must be a Lean proof artifact")
    if proof.lean.target != stmt_ref:
        raise ValueError(
            f"proof hint candidate '{proof_ref}' targets '{proof.lean.target}', not '{stmt_ref}'"
        )


def discover_reachable_candidates(
    *,
    seed_targets: Sequence[ArtifactRef],
    lookup: ContributionLookup,
    index: CandidateIndex,
    validated_hints: Mapping[ArtifactRef, tuple[ArtifactRef, ...]],
    max_per_target: int,
) -> tuple[tuple[ArtifactRef, ...], tuple[ArtifactRef, ...], bool]:
    """Collect hinted and fair-ordered reachable candidates in `O(V + E)` without duplicates."""
    discovered_targets: set[ArtifactRef] = set()
    target_queue: deque[ArtifactRef] = deque()
    visited_closure: set[ArtifactRef] = set()
    for target in seed_targets:
        _enqueue_statement_target(target, lookup, discovered_targets, target_queue)

    seen_candidates: set[ArtifactRef] = set()
    hinted: list[ArtifactRef] = []
    per_target_refutes: list[list[ArtifactRef]] = []
    per_target_proofs: list[list[ArtifactRef]] = []
    truncated = False

    while target_queue:
        target = target_queue.popleft()
        _collect_hints_for_target(
            target,
            validated_hints,
            lookup,
            seen_candidates,
            hinted,
            discovered_targets,
            target_queue,
            visited_closure,
        )
        ref_bucket, ref_cut = _collect_bucket(
            index.refutations_by_target.get(target, ()),
            max_per_target,
            lookup,
            seen_candidates,
            discovered_targets,
            target_queue,
            visited_closure,
        )
        truncated = truncated or ref_cut
        if ref_bucket:
            per_target_refutes.append(_fair_interleave_by_signer(ref_bucket, index.signer_by_ref))

        target_contrib = lookup.get(target)
        if target_contrib is not None and target_contrib.kind is ContributionKind.AXIOM:
            continue
        prf_bucket, prf_cut = _collect_bucket(
            index.proofs_by_target.get(target, ()),
            max_per_target,
            lookup,
            seen_candidates,
            discovered_targets,
            target_queue,
            visited_closure,
        )
        truncated = truncated or prf_cut
        if prf_bucket:
            per_target_proofs.append(_fair_interleave_by_signer(prf_bucket, index.signer_by_ref))

    interleaved = (
        *_round_robin_buckets(per_target_refutes),
        *_round_robin_buckets(per_target_proofs),
    )
    return tuple(hinted), interleaved, truncated


def _enqueue_statement_target(
    ref: ArtifactRef,
    lookup: ContributionLookup,
    discovered_targets: set[ArtifactRef],
    target_queue: deque[ArtifactRef],
) -> None:
    if ref in discovered_targets:
        return
    contrib = lookup.get(ref)
    if contrib is None or contrib.lean is None or contrib.lean.role is not LeanRole.STATEMENT:
        return
    discovered_targets.add(ref)
    target_queue.append(ref)


def _collect_hints_for_target(
    target: ArtifactRef,
    validated_hints: Mapping[ArtifactRef, tuple[ArtifactRef, ...]],
    lookup: ContributionLookup,
    seen_candidates: set[ArtifactRef],
    hinted: list[ArtifactRef],
    discovered_targets: set[ArtifactRef],
    target_queue: deque[ArtifactRef],
    visited_closure: set[ArtifactRef],
) -> None:
    for hint_ref in validated_hints.get(target, ()):
        if hint_ref in seen_candidates:
            continue
        seen_candidates.add(hint_ref)
        hinted.append(hint_ref)
        _enqueue_candidate_assumptions(
            hint_ref, lookup, discovered_targets, target_queue, visited_closure
        )


def _collect_bucket(
    candidates: tuple[ArtifactRef, ...],
    max_per_target: int,
    lookup: ContributionLookup,
    seen_candidates: set[ArtifactRef],
    discovered_targets: set[ArtifactRef],
    target_queue: deque[ArtifactRef],
    visited_closure: set[ArtifactRef],
) -> tuple[list[ArtifactRef], bool]:
    selected: list[ArtifactRef] = []
    truncated = False
    for cand_ref in candidates:
        if cand_ref in seen_candidates:
            continue
        if len(selected) >= max_per_target:
            truncated = True
            break
        seen_candidates.add(cand_ref)
        selected.append(cand_ref)
        _enqueue_candidate_assumptions(
            cand_ref, lookup, discovered_targets, target_queue, visited_closure
        )
    return selected, truncated


def _enqueue_candidate_assumptions(
    root_ref: ArtifactRef,
    lookup: ContributionLookup,
    discovered_targets: set[ArtifactRef],
    target_queue: deque[ArtifactRef],
    visited_closure: set[ArtifactRef],
) -> None:
    stack: list[ArtifactRef] = [root_ref]
    while stack:
        cur = stack.pop()
        if cur in visited_closure:
            continue
        visited_closure.add(cur)
        contrib = lookup.get(cur)
        if contrib is None or contrib.lean is None:
            continue
        for assumption in contrib.lean.assumptions:
            _enqueue_statement_target(assumption, lookup, discovered_targets, target_queue)
            if assumption not in visited_closure:
                stack.append(assumption)
        for dep in contrib.lean.dependencies:
            if dep not in visited_closure:
                stack.append(dep)


def _fair_interleave_by_signer(
    candidates: list[ArtifactRef],
    signer_by_ref: Mapping[ArtifactRef, str],
) -> list[ArtifactRef]:
    if not signer_by_ref or len(candidates) <= 1:
        return candidates
    buckets: dict[str, deque[ArtifactRef]] = {}
    for ref in candidates:
        signer = signer_by_ref.get(ref, str(ref))
        buckets.setdefault(signer, deque()).append(ref)
    return list(_round_robin_buckets(list(buckets.values())))


def _round_robin_buckets(buckets: Sequence[Sequence[ArtifactRef]]) -> tuple[ArtifactRef, ...]:
    queues = deque(deque(bucket) for bucket in buckets if bucket)
    ordered: list[ArtifactRef] = []
    while queues:
        current = queues.popleft()
        ordered.append(current.popleft())
        if current:
            queues.append(current)
    return tuple(ordered)


def run_bounded_candidate_search(
    *,
    seed_targets: Sequence[ArtifactRef],
    lookup: ContributionLookup,
    index: CandidateIndex,
    certificates: dict[ArtifactRef, LocalArtifactCertificate],
    certify: CertifyFn,
    validated_hints: Mapping[ArtifactRef, tuple[ArtifactRef, ...]],
    policy: CandidateSearchPolicy,
    full_timeout_seconds: float,
    deadline: float,
    clock: Callable[[], float] = time.monotonic,
) -> CandidateSearchSummary:
    """Execute Tier 0 (hints), Tier 1 (fast probes), and Tier 2 (bounded slow retries)."""
    hinted, tier1_order, truncated = discover_reachable_candidates(
        seed_targets=seed_targets,
        lookup=lookup,
        index=index,
        validated_hints=validated_hints,
        max_per_target=policy.max_candidates_per_target,
    )
    complete = not truncated
    attempted = 0
    escalated = 0

    attempted, budget_ok = _run_hint_tier(hinted, certificates, certify, deadline, clock)
    complete = complete and budget_ok
    if not budget_ok:
        return CandidateSearchSummary(False, attempted, escalated)

    use_probe = (
        policy.fast_probe_timeout_seconds is not None
        and policy.fast_probe_timeout_seconds < full_timeout_seconds
    )
    probe_timeout = policy.fast_probe_timeout_seconds if use_probe else None
    slow_queue, t1_count, t1_ok = _run_probe_tier(
        tier1_order, lookup, certificates, certify, probe_timeout, deadline, clock
    )
    attempted += t1_count
    complete = complete and t1_ok
    if not t1_ok or not slow_queue:
        _record_unsettled_probes(slow_queue, lookup, certificates)
        return CandidateSearchSummary(complete, attempted, escalated)

    t2_count, t2_ok = _run_slow_tier(
        slow_queue,
        lookup,
        certificates,
        certify,
        policy.max_slow_retries,
        deadline,
        clock,
    )
    attempted += t2_count
    escalated += t2_count
    return CandidateSearchSummary(complete and t2_ok, attempted, escalated)


def _run_hint_tier(
    hinted: tuple[ArtifactRef, ...],
    certificates: dict[ArtifactRef, LocalArtifactCertificate],
    certify: CertifyFn,
    deadline: float,
    clock: Callable[[], float],
) -> tuple[int, bool]:
    count = 0
    for cand_ref in hinted:
        if clock() >= deadline:
            return count, False
        cert = certify(cand_ref, None)
        certificates[cand_ref] = cert
        count += 1
        if cert.failure_kind is FailureKind.BUDGET_EXHAUSTED:
            return count, False
    return count, True


def _run_probe_tier(
    candidates: tuple[ArtifactRef, ...],
    lookup: ContributionLookup,
    certificates: dict[ArtifactRef, LocalArtifactCertificate],
    certify: CertifyFn,
    probe_timeout: float | None,
    deadline: float,
    clock: Callable[[], float],
) -> tuple[list[tuple[ArtifactRef, LocalArtifactCertificate]], int, bool]:
    slow: list[tuple[ArtifactRef, LocalArtifactCertificate]] = []
    count = 0
    for cand_ref in candidates:
        if clock() >= deadline:
            return slow, count, False
        if _proof_target_already_settled(cand_ref, lookup, certificates):
            continue
        cert = certify(cand_ref, probe_timeout)
        count += 1
        if cert.failure_kind is FailureKind.BUDGET_EXHAUSTED:
            return slow, count, False
        if (
            probe_timeout is not None
            and cert.local_status is LocalStatus.UNVERIFIABLE
            and cert.failure_kind is FailureKind.TIMEOUT
        ):
            slow.append((cand_ref, cert))
            continue
        certificates[cand_ref] = cert
    return slow, count, True


def _run_slow_tier(
    slow_candidates: list[tuple[ArtifactRef, LocalArtifactCertificate]],
    lookup: ContributionLookup,
    certificates: dict[ArtifactRef, LocalArtifactCertificate],
    certify: CertifyFn,
    max_slow_retries: int,
    deadline: float,
    clock: Callable[[], float],
) -> tuple[int, bool]:
    count = 0
    completed = True
    for idx, (cand_ref, probe_cert) in enumerate(slow_candidates):
        if _proof_target_already_settled(cand_ref, lookup, certificates):
            continue
        if count >= max_slow_retries or clock() >= deadline:
            _record_unsettled_probes(slow_candidates[idx:], lookup, certificates)
            return count, False
        cert = certify(cand_ref, None)
        count += 1
        if cert.failure_kind is FailureKind.BUDGET_EXHAUSTED:
            certificates[cand_ref] = probe_cert
            _record_unsettled_probes(slow_candidates[idx + 1 :], lookup, certificates)
            return count, False
        certificates[cand_ref] = cert
    return count, completed


def _record_unsettled_probes(
    remaining: Sequence[tuple[ArtifactRef, LocalArtifactCertificate]],
    lookup: ContributionLookup,
    certificates: dict[ArtifactRef, LocalArtifactCertificate],
) -> None:
    for cand_ref, probe_cert in remaining:
        if not _proof_target_already_settled(cand_ref, lookup, certificates):
            certificates[cand_ref] = probe_cert


def _proof_target_already_settled(
    cand_ref: ArtifactRef,
    lookup: ContributionLookup,
    certificates: Mapping[ArtifactRef, LocalArtifactCertificate],
) -> bool:
    if cand_ref in certificates:
        return True
    contrib = lookup.get(cand_ref)
    if contrib is None or contrib.lean is None:
        return False
    if contrib.lean.role is not LeanRole.PROOF or contrib.lean.target is None:
        return False
    state = compute_lfp_state(certificates)
    return (
        contrib.lean.target in state.discharged_statements
        and contrib.lean.target not in state.conflicting_statements
    )
