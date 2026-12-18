"""Local, off-consensus Lean verification with independent planning and inference."""

from .api import LeanVerifier
from .model import (
    ContributionLookup,
    ContributionSource,
    FailureKind,
    VerificationResult,
    VerificationStatus,
)

__all__ = [
    "ContributionLookup",
    "ContributionSource",
    "FailureKind",
    "LeanVerifier",
    "VerificationResult",
    "VerificationStatus",
]
