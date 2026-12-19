"""Ordinary assessment and signed endpoint checks on one logical snapshot."""

from dataclasses import dataclass, field

from ..contracts import Kind, Ref
from ..inference.model import Truth, Work
from .model import Assessment, Completeness, Fact, Sign, State, Status, Value


def opposition(state: State, statement: Ref, sign: Sign) -> Value:
    """Use raw support for the other sign, even in a conflict."""
    if sign == "positive":
        return state.negative(statement)
    return state.positive(statement)


def _certificate(state: State, fact: Fact) -> Sign | None:
    root = state.snapshot.root
    if state.snapshot.local or fact.outcome != "accepted":
        return None
    if root.kind not in (Kind.CLAIM, Kind.AXIOM):
        return None
    positive = state.positive(root.ref)
    negative = state.negative(root.ref)
    if positive.lower is Truth.TRUE and negative.upper is Truth.FALSE:
        return "positive"
    if negative.lower is Truth.TRUE and positive.upper is Truth.FALSE:
        return "negative"
    return None


def _exact(value: Truth) -> Value:
    return Value(value, value, value)


@dataclass(slots=True)
class _Requirements:
    """Conjoin eligibility and disjoin defeat, classifying only established inputs."""

    usable: Value
    defeated: Value
    grounded: list[Ref] = field(default_factory=list)
    refuted: list[Ref] = field(default_factory=list)
    remaining: list[Ref] = field(default_factory=list)

    def require(self, ref: Ref, usable: Value, defeated: Value) -> None:
        if defeated.lower is Truth.TRUE:
            self.refuted.append(ref)
        elif usable.lower is Truth.TRUE:
            self.grounded.append(ref)
        else:
            self.remaining.append(ref)

        self.usable = Value(
            min(self.usable.observed, usable.observed),
            min(self.usable.lower, usable.lower),
            min(self.usable.upper, usable.upper),
        )
        self.defeated = Value(
            max(self.defeated.observed, defeated.observed),
            max(self.defeated.lower, defeated.lower),
            max(self.defeated.upper, defeated.upper),
        )


def _requirements(state: State) -> _Requirements:
    snapshot = state.snapshot
    root = snapshot.root
    if root.kind in (Kind.CLAIM, Kind.AXIOM):
        return _Requirements(state.usable(root.ref), opposition(state, root.ref, "positive"))

    requirements = _Requirements(_exact(Truth.TRUE), _exact(Truth.FALSE))
    work = Work(snapshot.meter)
    for premise in snapshot.body(root.ref):
        work.spend()
        requirements.require(premise, state.usable(premise), opposition(state, premise, "positive"))
    return requirements


def _decide(kind: Kind, fact: Fact, usable: Value, defeated: Value) -> Status:
    if fact.outcome == "rejected" or defeated.lower is Truth.TRUE:
        return "failed"
    if fact.outcome != "accepted":
        return "unverifiable"
    if kind is Kind.DEFINITION:
        return "well_formed"
    if usable.lower is Truth.TRUE:
        return "verified"
    if usable.upper < Truth.TRUE and defeated.upper < Truth.TRUE:
        return "conditional" if kind in (Kind.PROOF, Kind.REFUTATION) else "well_formed"
    return "unverifiable"


def assess(state: State) -> Assessment:
    """Read observed and certified outcomes from the same decision table."""
    snapshot = state.snapshot
    root = snapshot.root
    fact = snapshot.fact(root.ref)
    inputs = _requirements(state)
    observed = _decide(
        root.kind, fact, _exact(inputs.usable.observed), _exact(inputs.defeated.observed)
    )
    certified = _decide(root.kind, fact, inputs.usable, inputs.defeated)
    return Assessment(
        kind=root.kind,
        status=observed if snapshot.local else certified,
        declaration=root.declaration,
        target=root.target,
        grounded=tuple(inputs.grounded),
        refuted=tuple(inputs.refuted),
        remaining=tuple(inputs.remaining),
        observed_status=observed,
        certified_sign=_certificate(state, fact),
        completeness=Completeness(certified != "unverifiable"),
    )
