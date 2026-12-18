"""Derive status from evidence by forward chaining. No execution or graph I/O."""

from __future__ import annotations

from collections import defaultdict, deque
from collections.abc import Mapping
from dataclasses import dataclass
from itertools import chain

from discovery_net.knowledge_graph import ArtifactRef, ContributionKind, LeanRole

from .model import Certificate, FailureKind, VerificationResult, VerificationStatus
from .plan import Snapshot


@dataclass(frozen=True, slots=True)
class Attempt:
    reason: str
    kind: FailureKind | None = None


@dataclass(frozen=True, slots=True)
class Question:
    """Which evidence could still matter, independent of available candidates."""

    goal: ArtifactRef
    challenges_only: bool


@dataclass(frozen=True, slots=True)
class Decision:
    result: VerificationResult
    questions: tuple[Question, ...] = ()


@dataclass(frozen=True, slots=True)
class Evidence:
    view: Snapshot
    certificates: Mapping[ArtifactRef, Certificate]
    attempts: Mapping[ArtifactRef, Attempt]

    def by_target(self) -> dict[ArtifactRef, list[ArtifactRef]]:
        """Group the actual outcomes without consulting the candidate index."""
        known: dict[ArtifactRef, list[ArtifactRef]] = defaultdict(list)
        for ref in chain(self.certificates, self.attempts):
            if target := self.view.spec(ref).target:
                known[target].append(ref)
        return known

    def rule(self, witness: ArtifactRef) -> tuple[ArtifactRef, ...]:
        """A proof of a statement must also discharge the statement's own dependencies."""
        target = self.view.spec(witness).target
        assert target is not None
        return tuple(
            dict.fromkeys(
                (*self.certificates[witness].premises, *self.certificates[target].premises)
            )
        )


def _ground(
    evidence: Evidence, blocked: set[ArtifactRef]
) -> tuple[dict[ArtifactRef, ArtifactRef], set[ArtifactRef]]:
    """A witness fires once its last premise becomes true. Cycles need an external seed."""
    waiting: dict[ArtifactRef, list[ArtifactRef]] = defaultdict(list)
    remaining: dict[ArtifactRef, int] = {}
    ready: deque[ArtifactRef] = deque()
    for ref in evidence.certificates:
        if evidence.view.spec(ref).target not in evidence.certificates:
            continue
        needs = evidence.rule(ref)
        remaining[ref] = len(needs)
        if not needs:
            ready.append(ref)
        for assumption in needs:
            waiting[assumption].append(ref)
    proved: dict[ArtifactRef, ArtifactRef] = {}
    disproved: set[ArtifactRef] = set()
    while ready:
        witness = ready.popleft()
        spec = evidence.view.spec(witness)
        target = spec.target
        assert target is not None
        if spec.role is LeanRole.REFUTATION:
            disproved.add(target)
            continue
        if (
            target in blocked
            or target in proved
            or evidence.view.items[target].kind is ContributionKind.AXIOM
        ):
            continue
        proved[target] = witness
        for waiting_ref in waiting[target]:
            remaining[waiting_ref] -= 1
            if remaining[waiting_ref] == 0:
                ready.append(waiting_ref)
    return proved, disproved


@dataclass(frozen=True, slots=True)
class Search:
    questions: tuple[Question, ...]
    unknown: Attempt | None


def _search(
    evidence: Evidence,
    goals: tuple[ArtifactRef, ...],
    proved: Mapping[ArtifactRef, ArtifactRef],
    disproved: set[ArtifactRef],
) -> Search:
    """Trace live goals using only known evidence. Scheduling belongs to the coordinator."""
    known = evidence.by_target()
    pending = deque(goals)
    seen: set[ArtifactRef] = set()
    questions: list[Question] = []
    unknown = None
    while pending:
        goal = pending.popleft()
        if goal in seen or goal in disproved:
            continue
        seen.add(goal)
        # Follow the actual grounding witness to retain challenges to its premises.
        # Alternative positive routes are only needed if this route stops working.
        if basis := proved.get(goal):
            pending.extend(evidence.rule(basis))
        grounded = goal in proved or evidence.view.items[goal].kind is ContributionKind.AXIOM
        questions.append(Question(goal, challenges_only=grounded))
        for ref in known.get(goal, ()):
            if grounded and evidence.view.spec(ref).role is LeanRole.PROOF:
                continue
            if ref in evidence.certificates:
                premises = evidence.rule(ref)
                if not disproved.intersection(premises):
                    pending.extend(premises)
                continue
            attempt = evidence.attempts[ref]
            if attempt.kind is not None and unknown is None:
                unknown = attempt
    return Search(tuple(questions), unknown)


def evaluate(root: ArtifactRef, evidence: Evidence) -> Decision:
    """Recompute conclusions against only the certificates eligible for this snapshot."""
    spec = evidence.view.spec(root)
    cert = evidence.certificates[root]
    proved, disproved = _ground(evidence, set())
    if proved.keys() & disproved:
        # Never use a disputed premise as the sole foundation of another conclusion.
        proved, _ = _ground(evidence, disproved)
    goals = cert.premises + ((root,) if spec.role is LeanRole.STATEMENT else ())
    failed = tuple(x for x in goals if x in disproved)
    open_refs = tuple(x for x in cert.premises if x not in proved and x not in disproved)
    closed = tuple(x for x in cert.premises if x in proved)
    search = _search(evidence, goals, proved, disproved)
    status = VerificationStatus.VERIFIED
    reason = None
    kind = None
    if failed:
        status = VerificationStatus.FAILED
        reason = (
            f"statement '{root}' was refuted"
            if root in failed
            else "assumed statement refuted: " + ", ".join(failed)
        )
    elif search.unknown:
        status = VerificationStatus.UNVERIFIABLE
        reason, kind = search.unknown.reason, search.unknown.kind
    elif open_refs:
        status = VerificationStatus.CONDITIONAL
    elif spec.role is LeanRole.CONTEXT or (spec.role is LeanRole.STATEMENT and root not in proved):
        status = VerificationStatus.WELL_FORMED
    result = VerificationResult(
        artifact_ref=root,
        status=status,
        role=spec.role,
        declaration=spec.declaration,
        target=spec.target,
        axioms=cert.axioms,
        discharged_assumptions=closed,
        undischarged_assumptions=open_refs,
        refuted_assumptions=failed,
        reason=reason,
        failure_kind=kind,
    )
    return Decision(result, search.questions)
