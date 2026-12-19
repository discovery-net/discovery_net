"""Evaluate mathematical support and named derivations using the same evidence."""

from collections.abc import Mapping
from contextlib import AbstractContextManager
from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol

from ..contracts import Derivation, Observation, Ref, VerificationRequest
from .investigation import Investigation

class WorkMeter(Protocol):
    """The accounting operations inference needs from the engine's budget."""

    def check(self) -> None: ...
    def charge(self, work: int) -> None: ...
    def reserve(self, transient_bytes: int) -> AbstractContextManager[None]: ...

class Evaluator:
    """Reason over one fixed snapshot without acquiring evidence or scheduling work."""

    def __init__(self, observations: Mapping[Ref, Observation]) -> None: ...
    def assess(self, request: VerificationRequest, *, meter: WorkMeter) -> AssessmentResult:
        """Determine the root's standing across all relevant support and challenges."""
        ...
    def check_derivation(
        self, request: VerificationRequest, derivation: Derivation, *, meter: WorkMeter
    ) -> DerivationResult:
        """Check the selected steps without substituting alternative proofs."""
        ...
    def identify_candidates(
        self, request: VerificationRequest, *, derivation: Derivation | None = ..., meter: WorkMeter
    ) -> Investigation:
        """Identify relevant checks and determine coverage for the requested scope."""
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
