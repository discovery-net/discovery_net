"""Pure positive closure, conservative conflict quarantine and explanation."""

from collections import defaultdict, deque
from collections.abc import Iterable
from dataclasses import dataclass, field

from discovery_net.knowledge_graph import ArtifactRef as Ref
from discovery_net.knowledge_graph import LeanRole

from .certificates import Certificate, VerificationResult
from .certificates import VerificationStatus as Status


@dataclass
class _Support:
    yes: dict[Ref, Ref] = field(default_factory=dict)
    no: dict[Ref, Ref] = field(default_factory=dict)


def _derive(rows: dict[Ref, Certificate], blocked: set[Ref]) -> _Support:
    """Activate each implication once, when every distinct premise is grounded."""
    live = _Support()
    dependents: dict[Ref, list[Ref]] = defaultdict(list)
    count: dict[Ref, int] = {}
    ready: deque[Ref] = deque()
    for ref, c in rows.items():
        if c.target not in rows or c.role not in (LeanRole.PROOF, LeanRole.REFUTATION):
            continue
        premises = set(c.premises) | set(rows[c.target].premises)
        count[ref] = len(premises)
        if not premises:
            ready.append(ref)
        for a in premises:
            dependents[a].append(ref)
    while ready:
        c = rows[ready.popleft()]
        target = c.target
        assert target is not None
        if c.role is LeanRole.REFUTATION:
            live.no.setdefault(target, c.ref)
            continue
        if target in live.yes or rows[target].explicit_axiom:
            continue
        live.yes[target] = c.ref
        if target in blocked:
            continue
        for child in dependents[target]:
            count[child] -= 1
            if not count[child]:
                ready.append(child)
    return live


def _verdict(
    c: Certificate, live: _Support, bad: set[Ref], missing: set[Ref], conflicts: set[Ref]
) -> Status:
    if {c.ref, c.target, *c.premises} & conflicts:
        return Status.UNVERIFIABLE
    if bad:
        return Status.FAILED
    if missing:
        return Status.CONDITIONAL
    if c.role is LeanRole.CONTEXT or (c.role is LeanRole.STATEMENT and c.ref not in live.yes):
        return Status.WELL_FORMED
    return Status.VERIFIED


def evaluate(ref: Ref, certificates: Iterable[Certificate]) -> VerificationResult:
    """Recompute a snapshot from scratch, with no support through disputed premises."""
    rows = {c.ref: c for c in sorted(certificates, key=lambda c: c.ref)}
    c = rows[ref]
    if any(row.environment != c.environment for row in rows.values()):
        raise ValueError("mixed certificate environments")
    live, blocked = _stable(rows)
    needed = set(c.premises)
    bad = needed & live.no.keys()
    if ref in live.no:
        bad.add(ref)
    good = (needed & live.yes.keys()) - blocked
    missing = needed - good - bad
    relevant = blocked & {ref, c.target, *needed}
    status = _verdict(c, live, bad, missing, relevant)
    support = {live.yes[a] for a in good} | {live.no[a] for a in bad}
    if ref in live.yes:
        support.add(live.yes[ref])
    reason = (
        "conflicting evidence" if relevant else ("refuted premise or statement" if bad else None)
    )
    return VerificationResult(
        artifact_ref=ref,
        status=status,
        role=c.role,
        declaration=c.declaration,
        target=c.target,
        axioms=c.axioms,
        environment=c.environment,
        reason=reason,
        supporting_refs=tuple(sorted(support)),
        conflicts=tuple(sorted(relevant)),
        discharged_assumptions=tuple(sorted(good)),
        undischarged_assumptions=tuple(sorted(missing)),
        refuted_assumptions=tuple(sorted(bad)),
    )


def _stable(rows: dict[Ref, Certificate]) -> tuple[_Support, set[Ref]]:
    """Eliminate downstream apparent conflicts. Quarantine mutually ambiguous cycles."""
    fixed: set[Ref] = set()
    while True:
        possible = _derive(rows, fixed)
        blocked = possible.yes.keys() & possible.no.keys()
        if blocked == fixed:
            return possible, fixed
        live = _derive(rows, blocked)
        confirmed = live.yes.keys() & live.no.keys()
        if confirmed <= fixed or confirmed == blocked:
            return live, blocked
        fixed.update(confirmed)
