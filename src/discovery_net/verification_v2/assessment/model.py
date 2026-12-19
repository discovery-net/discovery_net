"""Immutable boundary between graph observations, logical values and report rows."""

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Literal

from ..contracts import Artifact, Kind, Ref, Route, _Status
from ..inference.model import Analysis, Meter, Truth

type Status = _Status
type Sign = Literal["positive", "negative"]
type RouteOutcome = Literal["closed", "conditional", "failed", "incomplete"]
type BlockerKind = Literal[
    "open_assumption",
    "unresolved_challenge",
    "opposite_grounded",
    "pending_check",
    "rejected_check",
]


@dataclass(frozen=True, slots=True)
class Fact:
    """An observation with the effective premises inherited through imports."""

    outcome: Literal["accepted", "rejected", "incomplete", "unattempted"]
    premises: tuple[Ref, ...] = ()
    instance: bytes | None = None
    cause: str | None = None
    culprit: Ref | None = None


_UNATTEMPTED = Fact("unattempted")


@dataclass(frozen=True, slots=True)
class Snapshot:
    """A borrowed view of one coordinator step, valid for a single assessment."""

    root: Artifact
    artifacts: Mapping[Ref, Artifact]
    facts: Mapping[Ref, Fact]
    by_target: Mapping[Ref, tuple[Ref, ...]]
    bodies: Mapping[Ref, tuple[Ref, ...]]
    local: bool
    route: Route | None
    route_digest: bytes | None
    meter: Meter

    def fact(self, ref: Ref) -> Fact:
        return self.facts.get(ref, _UNATTEMPTED)

    def body(self, ref: Ref) -> tuple[Ref, ...]:
        return self.bodies.get(ref, ())


@dataclass(frozen=True, slots=True)
class Atoms:
    """The only three logical IDs assigned to a statement in this compilation."""

    positive: int
    negative: int
    usable: int


@dataclass(frozen=True, slots=True)
class Value:
    """Observed with accepted evidence, plus bounds covering every completion."""

    observed: Truth
    lower: Truth
    upper: Truth


@dataclass(frozen=True, slots=True)
class State:
    """One solution of the snapshot. Both kinds of assessment share this object."""

    snapshot: Snapshot
    atoms: Mapping[Ref, Atoms]
    analysis: Analysis

    def _value(self, index: int) -> Value:
        return Value(
            self.analysis.observed[index],
            self.analysis.lower[index],
            self.analysis.upper[index],
        )

    def positive(self, ref: Ref) -> Value:
        return self._value(self.atoms[ref].positive)

    def negative(self, ref: Ref) -> Value:
        return self._value(self.atoms[ref].negative)

    def usable(self, ref: Ref) -> Value:
        return self._value(self.atoms[ref].usable)


@dataclass(frozen=True, slots=True)
class Assessment:
    """Ordinary outcome with a separate reading of the checked evidence alone."""

    kind: Kind
    status: Status
    declaration: str | None
    target: Ref | None
    grounded: tuple[Ref, ...]
    refuted: tuple[Ref, ...]
    remaining: tuple[Ref, ...]
    observed_status: Status
    certified_sign: Sign | None


@dataclass(frozen=True, slots=True)
class Support:
    """A signed witness. A round measures observed derivation height."""

    witness: Ref
    instance: bytes
    sign: Sign
    target: Ref
    premises: tuple[Ref, ...]
    grounding_round: int | None = None
    direct_premises: tuple[Ref, ...] = ()


@dataclass(frozen=True, slots=True)
class Conflict:
    """Both sides grounded before applying the endpoint veto."""

    target: Ref
    positive: tuple[Ref, ...]
    negative: tuple[Ref, ...]


@dataclass(frozen=True, slots=True)
class Obligation:
    """An open mathematical input or an outstanding check."""

    ref: Ref
    kind: Literal[
        "open_claim",
        "custom_axiom",
        "unresolved_negative",
        "circular_dependence",
        "missing_input",
        "incomplete",
        "unattempted",
    ]
    cause: str | None = None


@dataclass(frozen=True, slots=True)
class RouteBlocker:
    """Why a specific selected occurrence cannot currently be cited."""

    kind: BlockerKind
    consumer: Ref
    statement: Ref | None
    witness: Ref | None = None


@dataclass(frozen=True, slots=True)
class RouteAssessment:
    """A signed derivation, independently of alternative support for its target."""

    selection: Route
    selection_digest: bytes
    sign: Sign | None
    outcome: RouteOutcome
    complete: bool
    open_leaves: tuple[Ref, ...]
    defeated: tuple[Ref, ...]
    unexamined: tuple[Ref, ...]
    instances: tuple[tuple[Ref, bytes], ...]
    grounded: bool | None
    blockers: tuple[RouteBlocker, ...]


@dataclass(frozen=True, slots=True)
class Evaluation:
    """One atomic decision and the next candidate checks, if any."""

    assessment: Assessment
    supports: tuple[Support, ...]
    obligations: tuple[Obligation, ...]
    conflicts: tuple[Conflict, ...]
    conclusion_settled: bool
    within_context_complete: bool
    route: RouteAssessment | None
    questions: tuple[Ref, ...]
