"""Immutable graph inputs and local check outcomes for verification.

Defines the pure value types crossing module boundaries: source files,
role-specific artifacts (``Definition``, ``Claim``, ``Axiom``, ``Proof``,
``Refutation``), pointed verification requests, named derivations, check modes,
and single-node ``Observation`` outcomes (``Checked``, ``Rejected``,
``Blocked``, ``Incomplete``).

All records here are frozen, slotted, data-only value objects carrying only
inputs that affect Lean checking or mathematical inference. Ledger metadata
(authors, signatures, timestamps), operational counters, and graph-wide verdicts
belong outside this module.
"""

from dataclasses import dataclass
from typing import Literal, NewType, Self

Ref = NewType("Ref", str)
"""Opaque artifact identifier scoped to a single verification context."""


@dataclass(frozen=True, slots=True)
class Source:
    """A single UTF-8 Lean source file belonging to an artifact.

    Attributes:
        path: Canonical relative POSIX path of the file within the artifact.
        content: Exact raw UTF-8 file bytes.
    """

    path: str
    content: bytes

    @classmethod
    def from_text(cls, path: str, text: str) -> Self:
        """Constructs a ``Source`` by encoding ``text`` verbatim as UTF-8 bytes."""
        return cls(path=path, content=text.encode("utf-8"))


@dataclass(frozen=True, slots=True, kw_only=True)
class Definition:
    """An immutable Lean definition artifact defining shared types or terms.

    Attributes:
        ref: Unique identifier for this artifact within its context.
        toolchain: Pinned Lean toolchain identifier required to check this artifact.
        entrypoint: Relative POSIX path of the primary source file in ``sources``.
        sources: Source files defining this definition.
        dependencies: Artifacts imported directly by this definition.
    """

    ref: Ref
    toolchain: str
    entrypoint: str
    sources: tuple[Source, ...]
    dependencies: tuple[Ref, ...] = ()


@dataclass(frozen=True, slots=True, kw_only=True)
class Claim:
    """An immutable mathematical proposition submitted for proof or refutation.

    Attributes:
        ref: Unique identifier for this artifact within its context.
        toolchain: Pinned Lean toolchain identifier required to check this artifact.
        entrypoint: Relative POSIX path of the primary source file in ``sources``.
        sources: Source files defining this claim.
        declaration: Target Lean declaration name for the stated proposition.
        dependencies: Artifacts imported directly by this claim.
    """

    ref: Ref
    toolchain: str
    entrypoint: str
    sources: tuple[Source, ...]
    declaration: str
    dependencies: tuple[Ref, ...] = ()


@dataclass(frozen=True, slots=True, kw_only=True)
class Axiom:
    """An immutable mathematical statement accepted as an unproved postulate.

    Attributes:
        ref: Unique identifier for this artifact within its context.
        toolchain: Pinned Lean toolchain identifier required to check this artifact.
        entrypoint: Relative POSIX path of the primary source file in ``sources``.
        sources: Source files defining this axiom.
        declaration: Target Lean declaration name for the axiom statement.
        dependencies: Artifacts imported directly by this axiom.
    """

    ref: Ref
    toolchain: str
    entrypoint: str
    sources: tuple[Source, ...]
    declaration: str
    dependencies: tuple[Ref, ...] = ()


@dataclass(frozen=True, slots=True, kw_only=True)
class Proof:
    """An immutable witness proving a claim or standing alone for reuse.

    Attributes:
        ref: Unique identifier for this artifact within its context.
        toolchain: Pinned Lean toolchain identifier required to check this artifact.
        entrypoint: Relative POSIX path of the primary source file in ``sources``.
        sources: Source files defining this proof.
        declaration: Target Lean declaration name for the proof term.
        dependencies: Artifacts imported directly by this proof.
        assumptions: Statements assumed as hypotheses by this proof.
        target: Claim proved by this witness, or ``None`` for a standalone proof.
    """

    ref: Ref
    toolchain: str
    entrypoint: str
    sources: tuple[Source, ...]
    declaration: str
    dependencies: tuple[Ref, ...] = ()
    assumptions: tuple[Ref, ...] = ()
    target: Ref | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class Refutation:
    """An immutable witness disproving a specific target statement.

    Attributes:
        ref: Unique identifier for this artifact within its context.
        toolchain: Pinned Lean toolchain identifier required to check this artifact.
        entrypoint: Relative POSIX path of the primary source file in ``sources``.
        sources: Source files defining this refutation.
        declaration: Target Lean declaration name for the refutation term.
        target: Statement refuted by this witness.
        dependencies: Artifacts imported directly by this refutation.
        assumptions: Statements assumed as hypotheses by this refutation.
    """

    ref: Ref
    toolchain: str
    entrypoint: str
    sources: tuple[Source, ...]
    declaration: str
    target: Ref
    dependencies: tuple[Ref, ...] = ()
    assumptions: tuple[Ref, ...] = ()


type Artifact = Definition | Claim | Axiom | Proof | Refutation


@dataclass(frozen=True, slots=True)
class VerificationContext:
    """Finite collection of artifacts forming a verification call's graph."""

    artifacts: tuple[Artifact, ...]


@dataclass(frozen=True, slots=True, kw_only=True)
class VerificationRequest:
    """A pointed verification query naming a root artifact within a context."""

    context: VerificationContext
    root: Ref


@dataclass(frozen=True, slots=True)
class Discharge:
    """Selection of a specific witness to satisfy one premise of a consumer.

    Attributes:
        consumer: Witness whose premise is being discharged.
        premise: Statement required by ``consumer``.
        witness: Proof chosen to discharge ``premise``.
    """

    consumer: Ref
    premise: Ref
    witness: Ref


@dataclass(frozen=True, slots=True)
class Derivation:
    """A named proof structure specifying a root witness and discharges.

    Attributes:
        root_witness: Starting proof or refutation evaluated for the target.
        discharges: Explicit witness assignments for premises in the derivation.
    """

    root_witness: Ref
    discharges: tuple[Discharge, ...] = ()


@dataclass(frozen=True, slots=True)
class Checked:
    """Successful local check binding an artifact to its verified identity.

    A locally checked artifact may still rely on open or refuted premises.

    Attributes:
        instance: Canonical digest identifying this exact verified artifact build.
        checked_type: Canonical digest of the artifact's kernel-checked type.
    """

    instance: bytes
    checked_type: bytes


@dataclass(frozen=True, slots=True)
class Rejected:
    """Definitive local rejection of an artifact or its structural bindings.

    Attributes:
        cause: Machine-readable reason the artifact failed validation or checking.
    """

    cause: str


@dataclass(frozen=True, slots=True)
class Blocked:
    """Local check stopped by a specific missing or blocking artifact.

    Attributes:
        cause: Machine-readable reason the prerequisite blocked checking.
        blocker: Reference to the missing or blocking artifact.
    """

    cause: str
    blocker: Ref


@dataclass(frozen=True, slots=True)
class Incomplete:
    """Inconclusive local check caused by an operational error.

    Attributes:
        cause: Machine-readable reason the check could not complete.
    """

    cause: str


type LocalOutcome = Checked | Rejected | Blocked | Incomplete
type Mode = Literal["reuse", "replay", "rebuild", "rebuild_closure"]


@dataclass(frozen=True, slots=True)
class Observation:
    """Recorded outcome of locally checking a single artifact.

    Attributes:
        ref: Identifier of the observed artifact.
        result: Local check outcome (checked, rejected, blocked, or incomplete).
        premises: Effective assumptions required by this artifact, including inherited ones.
    """

    ref: Ref
    result: LocalOutcome
    premises: tuple[Ref, ...]


__all__ = [
    "Artifact",
    "Axiom",
    "Blocked",
    "Checked",
    "Claim",
    "Definition",
    "Derivation",
    "Discharge",
    "Incomplete",
    "LocalOutcome",
    "Mode",
    "Observation",
    "Proof",
    "Ref",
    "Refutation",
    "Rejected",
    "Source",
    "VerificationContext",
    "VerificationRequest",
]
