"""Evaluate mathematical support and named derivations using the same evidence."""

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum

from ..contracts import Derivation, Observation, Ref, VerificationRequest

class Evaluator:
    """Reason over one fixed snapshot without acquiring evidence or scheduling work."""

    def __init__(self, observations: Mapping[Ref, Observation]) -> None: ...
    def assess(self, request: VerificationRequest) -> AssessmentResult:
        """Determine the root's standing across all relevant support and challenges."""
        ...
    def check_derivation(
        self, request: VerificationRequest, derivation: Derivation
    ) -> DerivationResult:
        """Check the selected steps without substituting alternative proofs."""
        ...

class AssessmentStatus(StrEnum):
    VERIFIED = "verified"
    FAILED = "failed"
    CONDITIONAL = "conditional"
    WELL_FORMED = "well_formed"
    UNVERIFIABLE = "unverifiable"

@dataclass(frozen=True, slots=True)
class AssessmentResult:
    """The root's standing under the available evidence."""

    status: AssessmentStatus
    open_premises: tuple[Ref, ...]
    conflicts: tuple[Ref, ...]

class DerivationStatus(StrEnum):
    CLOSED = "closed"
    CONDITIONAL = "conditional"
    FAILED = "failed"
    INCOMPLETE = "incomplete"

@dataclass(frozen=True, slots=True)
class DerivationResult:
    """The validity of one specific derivation."""

    status: DerivationStatus
    open_premises: tuple[Ref, ...]
    defeated_premises: tuple[Ref, ...]
