"""Public verification interfaces, outcomes, and operation lifecycle types.

Defines the top-level runtime protocols ``Engine`` and ``Verifier``, their
concrete sequential implementation ``LocalEngine``, and the typed operational
outcomes ``InvalidRequest`` and ``LimitExceeded``.

This package orchestrates ``planning``, ``checking``, and ``evaluation`` over
a shared ``CheckStore``. It returns typed ``InvalidRequest`` and
``LimitExceeded`` values instead of leaking internal planning, budget, or
validation exceptions, while keeping candidate selection and locking private.
"""

from ._engine import Engine, LocalEngine, Verifier
from ._validation import (
    DerivationOutcome,
    InvalidRequest,
    InvalidRequestCause,
    LimitCause,
    LimitExceeded,
    LimitScope,
    LimitStage,
    VerificationObserver,
    VerificationOutcome,
)

__all__ = [
    "DerivationOutcome",
    "Engine",
    "InvalidRequest",
    "InvalidRequestCause",
    "LimitCause",
    "LimitExceeded",
    "LimitScope",
    "LimitStage",
    "LocalEngine",
    "VerificationObserver",
    "VerificationOutcome",
    "Verifier",
]
