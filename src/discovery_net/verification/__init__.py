"""Historical SDK import path. All public verification now uses verification_v2."""

from discovery_net.verification_v2 import (
    ContributionLookup,
    ContributionSource,
    FailureKind,
    LeanVerifier,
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
