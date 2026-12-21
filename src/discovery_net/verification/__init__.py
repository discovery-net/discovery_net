"""Public contract types and runtime entry points for standalone verification.

Exposes the caller-facing graph models, resource limits, runtime protocols
(``Engine``, ``Verifier``, and ``VerificationObserver``), sequential
``LocalEngine`` implementation, and mathematical result types. Callers supply
the full finite graph in each request; internal planning, per-artifact checking,
evaluation, Lean execution, and storage subsystems stay behind this boundary.

Typical usage example:
    limits = Limits.default(seconds=30.0)
    with LocalEngine(checker=checker, limits=limits) as engine:
        with engine.operation() as verifier:
            outcome = verifier.verify(VerificationRequest(context=ctx, root=claim_ref))
"""

from .budget import Budget, BudgetExceeded, Limits
from .evaluation import AssessmentResult, AssessmentStatus, DerivationResult, DerivationStatus
from .models import (
    Artifact,
    Axiom,
    Blocked,
    Checked,
    Claim,
    Definition,
    Derivation,
    Discharge,
    Incomplete,
    LocalOutcome,
    Mode,
    Observation,
    Proof,
    Ref,
    Refutation,
    Rejected,
    Source,
    VerificationContext,
    VerificationRequest,
)
from .runtime import (
    DerivationOutcome,
    Engine,
    InvalidRequest,
    InvalidRequestCause,
    LimitCause,
    LimitExceeded,
    LimitScope,
    LimitStage,
    LocalEngine,
    VerificationObserver,
    VerificationOutcome,
    Verifier,
)

__all__ = [
    "Artifact",
    "AssessmentResult",
    "AssessmentStatus",
    "Axiom",
    "Blocked",
    "Budget",
    "BudgetExceeded",
    "Checked",
    "Claim",
    "Definition",
    "Derivation",
    "DerivationOutcome",
    "DerivationResult",
    "DerivationStatus",
    "Discharge",
    "Engine",
    "Incomplete",
    "InvalidRequest",
    "InvalidRequestCause",
    "LimitCause",
    "LimitExceeded",
    "LimitScope",
    "LimitStage",
    "Limits",
    "LocalEngine",
    "LocalOutcome",
    "Mode",
    "Observation",
    "Proof",
    "Ref",
    "Refutation",
    "Rejected",
    "Source",
    "VerificationContext",
    "VerificationObserver",
    "VerificationOutcome",
    "VerificationRequest",
    "Verifier",
]
