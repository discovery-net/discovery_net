"""Immutable graph inputs and local check outcomes shared across verification_v2.

Defines the pure value types crossing module boundaries: source artifacts,
pointed verification requests, named derivations, check modes, and single-node
``Observation`` outcomes (``Checked``, ``Rejected``, ``Incomplete``).

All records here are frozen, slotted, data-only value objects. Ledger metadata
(authors, signatures, timestamps), operational counters, and graph-wide verdicts
belong outside this module.
"""

from dataclasses import dataclass
from enum import StrEnum
from typing import Literal, NewType

Ref = NewType("Ref", str)
"""Opaque artifact identifier scoped to a single verification context."""

class Kind(StrEnum):
    """Mathematical role of an artifact in a verification graph."""

    DEFINITION = "definition"
    CLAIM = "claim"
    AXIOM = "axiom"
    PROOF = "proof"
    REFUTATION = "refutation"

@dataclass(frozen=True, slots=True)
class Source:
    """A single UTF-8 Lean source file belonging to an artifact.

    Attributes:
        path: Canonical relative POSIX path of the file within the artifact.
        content: Exact raw UTF-8 file bytes.
    """

    path: str
    content: bytes

@dataclass(frozen=True, slots=True, kw_only=True)
class Artifact:
    """An immutable mathematical artifact submitted for verification.

    Carries only inputs that affect Lean checking or mathematical inference.
    Ledger metadata (authors, timestamps, signatures) and derived verification
    results belong outside this record.

    Attributes:
        ref: Unique identifier for this artifact within its context.
        kind: Mathematical role (definition, claim, axiom, proof, or refutation).
        toolchain: Pinned Lean toolchain identifier required to check this artifact.
        entrypoint: Relative POSIX path of the primary source file in ``sources``.
        sources: Source files defining this artifact.
        declaration: Target Lean declaration name, or ``None`` for definitions.
        dependencies: Artifacts imported directly by this artifact.
        assumptions: Statements assumed as hypotheses by this artifact.
        target: Statement proved or refuted by this witness, if applicable.
    """

    ref: Ref
    kind: Kind
    toolchain: str
    entrypoint: str
    sources: tuple[Source, ...]
    declaration: str | None = ...
    dependencies: tuple[Ref, ...] = ...
    assumptions: tuple[Ref, ...] = ...
    target: Ref | None = ...

@dataclass(frozen=True, slots=True)
class VerificationContext:
    """Finite collection of artifacts forming the graph for a verification call."""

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
    """A named proof structure specifying the root witness and premise discharges.

    Attributes:
        root_witness: Starting proof or refutation evaluated for the target.
        discharges: Explicit witness assignments for premises in the derivation.
    """

    root_witness: Ref
    discharges: tuple[Discharge, ...] = ...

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
class Incomplete:
    """Inconclusive local check caused by an operational error or missing input.

    Attributes:
        cause: Machine-readable reason the check could not complete.
        blocker: Reference to the missing or blocking artifact, if known.
    """

    cause: str
    blocker: Ref | None = ...

type LocalOutcome = Checked | Rejected | Incomplete
type Mode = Literal["reuse", "replay", "rebuild", "rebuild_closure"]

@dataclass(frozen=True, slots=True)
class Observation:
    """Recorded outcome of locally checking a single artifact.

    Attributes:
        ref: Identifier of the observed artifact.
        result: Local check outcome (checked, rejected, or incomplete).
        premises: Effective assumptions required by this artifact, including inherited ones.
    """

    ref: Ref
    result: LocalOutcome
    premises: tuple[Ref, ...]
