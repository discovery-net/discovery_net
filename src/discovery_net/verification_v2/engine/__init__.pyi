"""Public verification interfaces, outcomes, and operation lifecycle types."""

from contextlib import AbstractContextManager
from dataclasses import dataclass
from typing import Literal, Protocol

from ..contracts import Derivation, Mode, VerificationRequest
from ..evaluation import AssessmentResult, DerivationResult
from ..resources import Limits

@dataclass(frozen=True, slots=True)
class InvalidRequest:
    """Rejection returned when a verification request fails upfront validation.

    Attributes:
        cause: Reason the request envelope could not be accepted.
    """

    cause: Literal["malformed_envelope", "unknown_root", "duplicate_ref"]

@dataclass(frozen=True, slots=True)
class LimitExceeded:
    """Operational stop returned when concurrency or resource limits prevent a result.

    Attributes:
        stage: Pipeline stage where execution stopped.
        cause: Resource ceiling, cancellation, or sandbox error that fired.
    """

    stage: str
    cause: Literal["size", "memory", "deadline", "work", "cancelled", "sandbox_unavailable"]

type VerificationOutcome = AssessmentResult | InvalidRequest | LimitExceeded
type DerivationOutcome = DerivationResult | InvalidRequest | LimitExceeded

class Verifier(Protocol):
    """Interface for verifying mathematical claims and derivations over a finite graph.

    Callers supply all relevant artifacts in each request; the verifier performs
    no external discovery.
    """

    def verify(
        self,
        request: VerificationRequest,
        *,
        mode: Mode = ...,
        limits: Limits | None = ...,
    ) -> VerificationOutcome:
        """Assesses the root artifact using relevant proofs and refutations in context.

        Args:
            request: Pointed verification graph naming the root artifact.
            mode: Cache and reproduction policy for this call.
            limits: Optional tighter ceilings than the enclosing operation.
        """
        ...
    def verify_derivation(
        self,
        request: VerificationRequest,
        derivation: Derivation,
        *,
        mode: Mode = ...,
        limits: Limits | None = ...,
    ) -> DerivationOutcome:
        """Checks whether a specific named derivation holds without substituting other proofs.

        Args:
            request: Pointed verification graph containing the derivation's artifacts.
            derivation: Root witness and premise discharges to check.
            mode: Cache and reproduction policy for this call.
            limits: Optional tighter ceilings than the enclosing operation.
        """
        ...

class Engine(Verifier, Protocol):
    """Long-lived verifier managing exclusive execution and shared budgets.

    Direct calls to ``verify()`` or ``verify_derivation()`` run in an implicit
    operation. Use ``operation()`` when multiple calls—or caller-side graph
    preparation—must share one exclusive execution slot and one resource budget.
    Call ``close()`` when finished to release held resources.
    """

    def operation(self, *, limits: Limits | None = ...) -> AbstractContextManager[OperationScope]:
        """Opens an exclusive verification workflow with a shared resource budget.

        Args:
            limits: Optional tighter ceilings than the engine's defaults.
        """
        ...
    def close(self) -> None:
        """Releases resources held by the engine and rejects subsequent calls."""
        ...

class OperationScope(Verifier, Protocol):
    """Active verification workflow sharing one exclusive slot and resource budget.

    Obtained from ``Engine.operation()``. Calls made on this scope draw from the
    same cumulative budget and may include caller-side preparation costs.
    """

    def charge(self, work: int) -> None:
        """Charges caller-side preparation or post-processing work to this operation."""
        ...
    def reserve(self, transient_bytes: int) -> AbstractContextManager[None]:
        """Reserves temporary caller-side memory within this operation's live byte limit."""
        ...
