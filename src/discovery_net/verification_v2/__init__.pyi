"""Public contract types for the standalone verification engine.

Exposes the caller-facing graph models, resource limits, runtime protocols
(``Engine`` and ``Verifier``), and mathematical result types. Callers supply
the full finite graph in each request; internal planning, per-artifact checking,
evaluation, Lean execution, and storage subsystems stay behind this boundary.

This package currently contains type declarations only; no runtime
implementation is exposed yet.

Typical usage example:
    limits = Limits(work=100_000, transient_bytes=64_000_000, seconds=30.0)
    with engine.operation(limits=limits) as verifier:
        outcome = verifier.verify(VerificationRequest(context=ctx, root=claim_ref))
"""

from .budget import Limits as Limits
from .evaluation import AssessmentResult as AssessmentResult
from .evaluation import AssessmentStatus as AssessmentStatus
from .evaluation import DerivationResult as DerivationResult
from .evaluation import DerivationStatus as DerivationStatus
from .models import Artifact as Artifact
from .models import Axiom as Axiom
from .models import Claim as Claim
from .models import Definition as Definition
from .models import Derivation as Derivation
from .models import Discharge as Discharge
from .models import Proof as Proof
from .models import Ref as Ref
from .models import Refutation as Refutation
from .models import Source as Source
from .models import VerificationContext as VerificationContext
from .models import VerificationRequest as VerificationRequest
from .runtime import DerivationOutcome as DerivationOutcome
from .runtime import Engine as Engine
from .runtime import InvalidRequest as InvalidRequest
from .runtime import LimitExceeded as LimitExceeded
from .runtime import VerificationOutcome as VerificationOutcome
from .runtime import Verifier as Verifier
