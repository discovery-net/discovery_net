"""Public questions and operation ownership. Admission and search stay private here."""

from contextlib import AbstractContextManager
from dataclasses import dataclass
from typing import Literal, Protocol

from ..contracts import Derivation, Mode, Observation, Ref, VerificationRequest
from ..evaluation import AssessmentResult, DerivationResult
from ..evaluation.investigation import Completeness
from ..resources import Limits

@dataclass(frozen=True, slots=True, kw_only=True)
class RunOptions:
    """Per-call restrictions can only narrow the enclosing operation."""

    mode: Mode = ...
    limits: Limits | None = ...
    max_candidates: int | None = ...

@dataclass(frozen=True, slots=True)
class VerificationReport:
    root: Ref
    context_digest: bytes
    policy_digest: bytes
    purpose: Literal["assessment", "local", "derivation"]
    local: Observation | None
    assessment: AssessmentResult
    derivation_result: DerivationResult | None
    completeness: Completeness
    stop_reason: str
    assurance: Literal["experimental"]

@dataclass(frozen=True, slots=True)
class InvalidRequest:
    cause: Literal["malformed_envelope", "unknown_root", "duplicate_ref"]

@dataclass(frozen=True, slots=True)
class LimitExceeded:
    stage: str
    cause: Literal["size", "memory", "deadline", "work", "cancelled", "sandbox_unavailable"]

type Outcome = VerificationReport | InvalidRequest | LimitExceeded

class Verifier(Protocol):
    """The caller supplies all graph data. Only the engine schedules investigation."""

    def verify(self, request: VerificationRequest, *, run: RunOptions | None = ...) -> Outcome:
        """Assess the root using relevant alternatives and challenges in this context."""
        ...
    def verify_local(
        self, request: VerificationRequest, *, run: RunOptions | None = ...
    ) -> Outcome:
        """Check only the mandatory closure."""
        ...
    def verify_derivation(
        self, request: VerificationRequest, derivation: Derivation, *, run: RunOptions | None = ...
    ) -> Outcome:
        """Report the selected derivation separately from ordinary support."""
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
