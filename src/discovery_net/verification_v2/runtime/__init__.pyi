"""Public verification interfaces, outcomes, and operation lifecycle types.

Defines the top-level runtime protocols ``Engine`` and ``Verifier``, their
concrete sequential implementation ``LocalEngine``, and the typed operational
outcomes ``InvalidRequest`` and ``LimitExceeded``.

This package orchestrates ``planning``, ``checking``, and ``evaluation`` over
a shared ``CheckStore``. It returns typed ``InvalidRequest`` and
``LimitExceeded`` values instead of leaking internal planning, budget, or
validation exceptions, while keeping candidate selection and locking private.
"""

from contextlib import AbstractContextManager
from dataclasses import dataclass
from typing import Literal, Protocol

from ..budget import Limits
from ..checking.backends import ArtifactChecker, CheckStore
from ..evaluation import AssessmentResult, DerivationResult
from ..models import Derivation, Mode, VerificationRequest

type InvalidRequestCause = Literal[
    "invalid_ref",
    "duplicate_ref",
    "unknown_root",
    "unknown_derivation_ref",
    "duplicate_discharge",
    "derivation_cycle",
]
type LimitStage = Literal["admission", "validation", "planning", "checking", "evaluation"]
type LimitScope = Literal["operation", "call"]
type LimitCause = Literal["work", "transient_bytes", "deadline", "sandbox_unavailable"]

@dataclass(frozen=True, slots=True)
class InvalidRequest:
    """Rejection returned when a verification request or derivation fails upfront validation.

    Attributes:
        cause: Specific graph or derivation envelope invariant that failed.
    """

    cause: InvalidRequestCause

@dataclass(frozen=True, slots=True)
class LimitExceeded:
    """Operational stop returned when concurrency or resource limits prevent a result.

    Attributes:
        stage: Pipeline stage where execution stopped.
        scope: Governing resource scope that fired (``operation`` or ``call``).
        cause: Resource ceiling or sandbox availability condition that stopped execution.
    """

    stage: LimitStage
    scope: LimitScope
    cause: LimitCause

type VerificationOutcome = AssessmentResult | InvalidRequest | LimitExceeded
type DerivationOutcome = DerivationResult | InvalidRequest | LimitExceeded

class Verifier(Protocol):
    """Scoped interface for verifying mathematical claims and derivations.

    Obtained from ``Engine.operation()``. All calls on a ``Verifier`` share one
    exclusive execution slot and one cumulative resource budget for the lifetime
    of the enclosing ``with`` block. Callers supply all relevant artifacts in
    each request; the verifier performs no external discovery.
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

class Engine(Protocol):
    """Long-lived verification runtime managing exclusive execution and cleanup.

    Enter ``operation()`` to obtain a scoped ``Verifier`` backed by an exclusive
    execution slot and a shared resource budget. Call ``close()`` when finished
    to release held resources.
    """

    def operation(self, *, limits: Limits | None = ...) -> AbstractContextManager[Verifier]:
        """Opens an exclusive verification scope yielding a ``Verifier``.

        Args:
            limits: Optional tighter ceilings than the engine's defaults.
        """
        ...
    def close(self) -> None:
        """Releases resources held by the engine and rejects subsequent operations."""
        ...

class LocalEngine:
    """In-process sequential ``Engine`` wiring planning, checking, evaluation, and storage.

    Manages an exclusive execution slot with deadline-bounded admission wait,
    cumulative per-operation budgets, optional per-attempt probe ceilings, and
    a shared ``CheckStore``.
    """

    def __init__(
        self,
        *,
        checker: ArtifactChecker,
        limits: Limits,
        store: CheckStore | None = None,
        attempt_limits: Limits | None = None,
    ) -> None:
        """Initializes an engine bound to ``checker`` and default operation ``limits``.

        Args:
            checker: Backend verifying individual bound artifacts.
            limits: Default resource ceilings for each operation.
            store: Optional shared check store (defaults to a fresh ``MemoryCheckStore``).
            attempt_limits: Optional tighter ceilings applied to each optional candidate probe.
        """
        ...
    def operation(self, *, limits: Limits | None = None) -> AbstractContextManager[Verifier]:
        """Opens an exclusive verification scope yielding a scoped ``Verifier``."""
        ...
    def close(self) -> None:
        """Prevents new operations from starting without cancelling an active call."""
        ...
