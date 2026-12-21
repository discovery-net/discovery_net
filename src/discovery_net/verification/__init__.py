"""Public contract types and runtime entry points for standalone verification.

Exposes the caller-facing graph models, resource limits, runtime protocols
(``Engine`` and ``Verifier``), sequential ``LocalEngine`` implementation, and
mathematical result types. Callers supply the full finite graph in each request;
internal planning, per-artifact checking, evaluation, Lean execution, and
storage subsystems stay behind this boundary.

Typical usage example:
    limits = Limits(work=100_000, transient_bytes=64_000_000, seconds=30.0)
    engine = LocalEngine(checker=checker, limits=limits)
    with engine.operation() as verifier:
        outcome = verifier.verify(VerificationRequest(context=ctx, root=claim_ref))
"""

from .budget import Limits
from .evaluation import AssessmentResult, AssessmentStatus, DerivationResult, DerivationStatus
from .models import (
    Artifact,
    Axiom,
    Claim,
    Definition,
    Derivation,
    Discharge,
    Mode,
    Proof,
    Ref,
    Refutation,
    Source,
    VerificationContext,
    VerificationRequest,
)
from .runtime import (
    DerivationOutcome,
    Engine,
    InvalidRequest,
    LimitExceeded,
    LocalEngine,
    VerificationOutcome,
    Verifier,
)

__all__ = [
    "Artifact",
    "AssessmentResult",
    "AssessmentStatus",
    "Axiom",
    "Claim",
    "Definition",
    "Derivation",
    "DerivationOutcome",
    "DerivationResult",
    "DerivationStatus",
    "Discharge",
    "Engine",
    "InvalidRequest",
    "LimitExceeded",
    "Limits",
    "LocalEngine",
    "Mode",
    "Proof",
    "Ref",
    "Refutation",
    "Source",
    "VerificationContext",
    "VerificationOutcome",
    "VerificationRequest",
    "Verifier",
]
