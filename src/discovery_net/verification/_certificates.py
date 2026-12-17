# Single-artifact local certificates and O(V + E) least-fixed-point graph evaluation.

from __future__ import annotations

from collections import defaultdict, deque
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum

from discovery_net.knowledge_graph import ArtifactRef, ContributionKind, LeanRole
from discovery_net.verification._process_limits import FailureKind


class LocalStatus(StrEnum):
    """Deterministic single-artifact Lean check status (pinned closure only)."""

    LOCALLY_VALID = "locally_valid"
    FAILED = "failed"
    UNVERIFIABLE = "unverifiable"


@dataclass(frozen=True, slots=True, kw_only=True)
class LocalArtifactCertificate:
    """Immutable per-artifact certificate computed without candidate search."""

    artifact_ref: ArtifactRef
    local_status: LocalStatus
    contribution_kind: ContributionKind | None = None
    role: LeanRole | None = None
    declaration: str | None = None
    target: ArtifactRef | None = None
    axioms: tuple[str, ...] = ()
    transitive_assumptions: tuple[ArtifactRef, ...] = ()
    reason: str | None = None
    failure_kind: FailureKind | None = None
    env_key: str | None = None


@dataclass(frozen=True, slots=True)
class GraphEvaluationState:
    """Global O(V + E) fixed-point truth sets derived from local certificates."""

    discharged_statements: frozenset[ArtifactRef]
    refuted_statements: frozenset[ArtifactRef]
    inconclusive_by_target: Mapping[ArtifactRef, tuple[ArtifactRef, ...]]


def compute_lfp_state(
    certificates: Mapping[ArtifactRef, LocalArtifactCertificate],
) -> GraphEvaluationState:
    """Compute discharged and refuted statements via polynomial forward LFP.

    Runs in O(V + E) time without recursive DFS, immune to proof-discharge cycle
    blowups and third-party UNVERIFIABLE candidate poisoning.
    """
    inconclusive: defaultdict[ArtifactRef, list[ArtifactRef]] = defaultdict(list)
    valid_witnesses: list[LocalArtifactCertificate] = []

    for ref, cert in certificates.items():
        if cert.target is None or cert.role not in {LeanRole.PROOF, LeanRole.REFUTATION}:
            continue
        if cert.local_status is LocalStatus.UNVERIFIABLE:
            inconclusive[cert.target].append(ref)
        elif cert.local_status is LocalStatus.LOCALLY_VALID:
            valid_witnesses.append(cert)

    # Stratified monotone fixed point:
    # 1. Propagate discharged statements & refuted statements from valid witnesses
    #    whose transitive assumptions are not refuted.
    # 2. If new statements become refuted, re-run excluding witnesses assuming any
    #    refuted statement until the refuted set stabilizes.
    refuted: set[ArtifactRef] = set()
    discharged: set[ArtifactRef] = set()

    while True:
        next_discharged, next_refuted = _run_horn_lfp(
            certificates=certificates,
            witnesses=valid_witnesses,
            blocked_assumptions=refuted,
        )
        combined_refuted = refuted | next_refuted
        if combined_refuted == refuted:
            discharged = next_discharged - combined_refuted
            break
        refuted = combined_refuted

    return GraphEvaluationState(
        discharged_statements=frozenset(discharged),
        refuted_statements=frozenset(refuted),
        inconclusive_by_target={
            target: tuple(sorted(set(refs))) for target, refs in inconclusive.items()
        },
    )


def _run_horn_lfp(
    *,
    certificates: Mapping[ArtifactRef, LocalArtifactCertificate],
    witnesses: list[LocalArtifactCertificate],
    blocked_assumptions: set[ArtifactRef],
) -> tuple[set[ArtifactRef], set[ArtifactRef]]:
    active: list[LocalArtifactCertificate] = []
    dependents_by_assumption: defaultdict[ArtifactRef, list[int]] = defaultdict(list)
    remaining_assumptions: list[int] = []

    for cert in witnesses:
        assumptions = set(cert.transitive_assumptions)
        if assumptions & blocked_assumptions:
            continue
        idx = len(active)
        active.append(cert)
        remaining_assumptions.append(len(assumptions))
        for assumption in assumptions:
            dependents_by_assumption[assumption].append(idx)

    discharged: set[ArtifactRef] = set()
    refuted: set[ArtifactRef] = set()
    queue: deque[int] = deque(idx for idx, count in enumerate(remaining_assumptions) if count == 0)

    while queue:
        idx = queue.popleft()
        cert = active[idx]
        target = cert.target
        assert target is not None
        if cert.role is LeanRole.REFUTATION:
            refuted.add(target)
            continue

        # A ContributionKind.AXIOM can be refuted, never discharged by proofs.
        target_cert = certificates.get(target)
        if target_cert is not None and target_cert.contribution_kind is ContributionKind.AXIOM:
            continue

        if target in discharged:
            continue
        discharged.add(target)
        for dep_idx in dependents_by_assumption.get(target, ()):
            remaining_assumptions[dep_idx] -= 1
            if remaining_assumptions[dep_idx] == 0:
                queue.append(dep_idx)

    return discharged, refuted


def collect_advisory_inconclusive(
    *,
    reference: ArtifactRef,
    cert: LocalArtifactCertificate,
    state: GraphEvaluationState,
) -> tuple[ArtifactRef, ...]:
    """Collect advisory UNVERIFIABLE candidate refs touching `reference` or its assumptions."""
    refs: list[ArtifactRef] = []
    seen: set[ArtifactRef] = set()
    targets: tuple[ArtifactRef, ...] = (
        (reference, *cert.transitive_assumptions)
        if cert.role is LeanRole.STATEMENT
        else cert.transitive_assumptions
    )
    for target in targets:
        for candidate in state.inconclusive_by_target.get(target, ()):
            if candidate not in seen:
                seen.add(candidate)
                refs.append(candidate)
    return tuple(refs)
