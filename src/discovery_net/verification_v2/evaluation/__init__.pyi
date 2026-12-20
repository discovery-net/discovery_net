"""Pure mathematical evaluation of claims and derivations over fixed observations.

Abstracts graph-level logical inference: given a ``VerificationContext`` and a
snapshot of local ``Observation``s, ``Evaluator`` computes either the standing
of a root artifact (``AssessmentResult``) or the validity of one named proof
structure (``DerivationResult``).

Callers can rely on strict determinism and purity: evaluation performs no I/O,
subprocess execution, cache mutation, or scheduling, and never substitutes
alternative proofs when checking a named derivation.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum

from ..models import Derivation, Observation, Ref, VerificationRequest

class Evaluator:
    """Pure mathematical evaluator over a fixed snapshot of local observations.

    Computes logical standing and derivation validity without invoking compilers,
    caches, or I/O.
    """

    def __init__(self, observations: Mapping[Ref, Observation]) -> None: ...
    def assess(self, request: VerificationRequest) -> AssessmentResult:
        """Evaluates the root artifact's standing across all observed support and opposition."""
        ...
    def check_derivation(
        self, request: VerificationRequest, derivation: Derivation
    ) -> DerivationResult:
        """Evaluates a named derivation using only its selected witnesses and endpoint checks."""
        ...

class AssessmentStatus(StrEnum):
    """Logical standing of a root artifact under the available observations."""

    VERIFIED = "verified"
    FAILED = "failed"
    CONDITIONAL = "conditional"
    WELL_FORMED = "well_formed"
    UNVERIFIABLE = "unverifiable"

@dataclass(frozen=True, slots=True)
class AssessmentResult:
    """Mathematical assessment of a root artifact within its supplied context.

    Attributes:
        status: Certified or observed logical standing of the root.
        open_premises: Unproven or axiom premises still required by the root.
        conflicts: Statements that have both grounded proof and grounded refutation.
    """

    status: AssessmentStatus
    open_premises: tuple[Ref, ...]
    conflicts: tuple[Ref, ...]

class DerivationStatus(StrEnum):
    """Validity status of a specific named derivation."""

    CLOSED = "closed"
    CONDITIONAL = "conditional"
    FAILED = "failed"
    INCOMPLETE = "incomplete"

@dataclass(frozen=True, slots=True)
class DerivationResult:
    """Evaluation outcome for a single named derivation.

    Attributes:
        status: Whether the derivation closes, remains conditional, fails, or is incomplete.
        open_premises: Undischarged or unresolved premises remaining in the derivation.
        defeated_premises: Premises in the derivation with established refutations.
    """

    status: DerivationStatus
    open_premises: tuple[Ref, ...]
    defeated_premises: tuple[Ref, ...]
