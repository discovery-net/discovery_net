"""Public questions and operation ownership. Admission and search stay private here."""

from contextlib import AbstractContextManager
from dataclasses import dataclass
from typing import Literal, Protocol

from ..contracts import Derivation, Mode, VerificationRequest
from ..evaluation import AssessmentResult, DerivationResult
from ..resources import Limits

@dataclass(frozen=True, slots=True, kw_only=True)
class RunOptions:
    """Per-call restrictions can only narrow the enclosing operation."""

    mode: Mode = ...
    limits: Limits | None = ...
    max_candidates: int | None = ...

@dataclass(frozen=True, slots=True)
class InvalidRequest:
    cause: Literal["malformed_envelope", "unknown_root", "duplicate_ref"]

@dataclass(frozen=True, slots=True)
class LimitExceeded:
    stage: str
    cause: Literal["size", "memory", "deadline", "work", "cancelled", "sandbox_unavailable"]

type VerificationOutcome = AssessmentResult | InvalidRequest | LimitExceeded
type DerivationOutcome = DerivationResult | InvalidRequest | LimitExceeded

class Verifier(Protocol):
    """The caller supplies all graph data. Only the engine schedules investigation."""

    def verify(
        self, request: VerificationRequest, *, run: RunOptions | None = ...
    ) -> VerificationOutcome:
        """Assess the root using relevant alternatives and challenges in this context."""
        ...
    def verify_derivation(
        self, request: VerificationRequest, derivation: Derivation, *, run: RunOptions | None = ...
    ) -> DerivationOutcome:
        """Check the selected derivation independently of ordinary support."""
        ...

class Engine(Verifier, Protocol):
    """Own admission once across calls, including caller preparation and cleanup."""

    def operation(
        self, *, run: RunOptions | None = ...
    ) -> AbstractContextManager[OperationScope]: ...
    def close(self) -> None: ...

class OperationScope(Verifier, Protocol):
    def charge(self, work: int) -> None: ...
    def reserve(self, transient_bytes: int) -> AbstractContextManager[None]: ...
