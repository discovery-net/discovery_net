"""Values for asking a mathematical question about a finite Lean graph.

Construction records caller input only. Admission, including runtime type,
resource and graph checks, belongs to the verifier.
"""

from dataclasses import dataclass
from enum import StrEnum
from typing import Literal, NewType, Protocol

Ref = NewType("Ref", str)
"""An opaque label local to one context. Equal labels need not imply equal sources."""


class Kind(StrEnum):
    """Formal role of an artifact, independent of its current support."""

    DEFINITION = "definition"
    CLAIM = "claim"
    AXIOM = "axiom"
    PROOF = "proof"
    REFUTATION = "refutation"


@dataclass(frozen=True, slots=True)
class Source:
    """A relative POSIX path and the exact UTF-8 bytes of a Lean source file."""

    path: str
    content: bytes


@dataclass(frozen=True, slots=True, kw_only=True)
class Artifact:
    """A Lean unit with imported dependencies, assumed statements and a comparison target."""

    ref: Ref
    kind: Kind
    toolchain: str
    entrypoint: str
    sources: tuple[Source, ...]
    declaration: str | None = None
    dependencies: tuple[Ref, ...] = ()
    assumptions: tuple[Ref, ...] = ()
    target: Ref | None = None

    @property
    def required(self) -> tuple[Ref, ...]:
        """Direct prerequisites of a local check, including its comparison target."""
        target = (self.target,) if self.target is not None else ()
        return self.dependencies + self.assumptions + target


@dataclass(frozen=True, slots=True)
class VerificationContext:
    """All available artifacts. References on the artifacts define the edges."""

    artifacts: tuple[Artifact, ...]


@dataclass(frozen=True, slots=True, kw_only=True)
class VerificationRequest:
    """Ask about one artifact using only the evidence in this context."""

    context: VerificationContext
    root: Ref


@dataclass(frozen=True, slots=True)
class InvalidRequest:
    """The input does not identify an unambiguous question."""

    cause: Literal["malformed_envelope", "unknown_root", "duplicate_ref"]


@dataclass(frozen=True, slots=True)
class LimitExceeded:
    """An operational restriction prevented an assessment."""

    stage: str
    cause: Literal["size", "memory", "deadline", "work", "cancelled", "sandbox_unavailable"]


type _Status = Literal["failed", "unverifiable", "verified", "conditional", "well_formed"]


class AssessmentView(Protocol):
    """The assessment concerns the selected artifact, including its premises."""

    @property
    def kind(self) -> Kind: ...

    @property
    def status(self) -> _Status:
        """The root's status under the evaluated evidence and policy."""
        ...


class ReportView(Protocol):
    """Minimum read-only surface of a report for this initial entrypoint.

    The full report will also carry the explanation and supporting evidence.
    """

    @property
    def root(self) -> Ref: ...

    @property
    def context_digest(self) -> bytes: ...

    @property
    def policy_digest(self) -> bytes: ...

    @property
    def assessment(self) -> AssessmentView: ...

    @property
    def within_context_complete(self) -> bool:
        """Tracks relevant work in this context only. Outside evidence is out of scope."""
        ...


@dataclass(frozen=True, slots=True)
class Discharge:
    """Require one particular witness for a premise of a named consumer."""

    consumer: Ref
    premise: Ref
    witness: Ref


@dataclass(frozen=True, slots=True)
class Route:
    """The selected derivation, independent of alternative support for the root."""

    root_witness: Ref
    discharges: tuple[Discharge, ...] = ()
