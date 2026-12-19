"""Evaluate mathematical support and named derivations using the same evidence."""

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum

from ..contracts import Derivation, Observation, Ref, VerificationRequest
from ..resources import Budget

class Evaluator:
    """Reason over one immutable snapshot of observations within a single context.

    Both operations may share inference. Neither acquires evidence or schedules work.
    """

    def __init__(self, observations: Mapping[Ref, Observation]) -> None: ...
    def assess(self, request: VerificationRequest, *, budget: Budget) -> AssessmentResult:
        """Determine the root's standing across all relevant support and challenges."""
        ...
    def check_derivation(
        self, request: VerificationRequest, derivation: Derivation, *, budget: Budget
    ) -> DerivationResult:
        """Check the selected steps without substituting alternative proofs."""
        ...

class CheckReason(StrEnum):
    SUPPORT = "support"
    CHALLENGE = "challenge"
    SELECTED = "selected"
    PREREQUISITE = "prerequisite"

@dataclass(frozen=True, slots=True)
class CandidateCheck:
    """An artifact whose verification could change the conclusion for a goal."""

    goal_ref: Ref
    artifact_ref: Ref
    reason: CheckReason

class AssessmentStatus(StrEnum):
    VERIFIED = "verified"
    FAILED = "failed"
    CONDITIONAL = "conditional"
    WELL_FORMED = "well_formed"
    UNVERIFIABLE = "unverifiable"

@dataclass(frozen=True, slots=True)
class AssessmentResult:
    """The root's standing and any checks relevant to its assessment."""

    status: AssessmentStatus
    outcome_settled: bool
    explanation_complete: bool
    open_premises: tuple[Ref, ...]
    conflicts: tuple[Ref, ...]
    candidate_checks: tuple[CandidateCheck, ...]

class DerivationStatus(StrEnum):
    CLOSED = "closed"
    CONDITIONAL = "conditional"
    FAILED = "failed"
    INCOMPLETE = "incomplete"

@dataclass(frozen=True, slots=True)
class DerivationResult:
    """The outcome and remaining checks for one specific derivation."""

    outcome: DerivationStatus
    open_premises: tuple[Ref, ...]
    defeated_premises: tuple[Ref, ...]
    candidate_checks: tuple[CandidateCheck, ...]
