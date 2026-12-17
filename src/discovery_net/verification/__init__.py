"""Stable public exports for formal Lean 4 artifact verification."""

from __future__ import annotations

from typing import TYPE_CHECKING

from discovery_net.verification.certificates import (
    CandidateSearchPolicy,
    ContributionLookup,
    FailureKind,
    GraphEvaluationState,
    LocalArtifactCertificate,
    LocalStatus,
    ResourcePolicy,
    VerificationResult,
    VerificationStatus,
)
from discovery_net.verification.evaluation import compute_lfp_state, evaluate_certificates

if TYPE_CHECKING:
    from discovery_net.verification.lean4 import ContributionSource, LeanVerifier

__all__ = [
    "CandidateSearchPolicy",
    "ContributionLookup",
    "ContributionSource",
    "FailureKind",
    "GraphEvaluationState",
    "LeanVerifier",
    "LocalArtifactCertificate",
    "LocalStatus",
    "ResourcePolicy",
    "VerificationResult",
    "VerificationStatus",
    "compute_lfp_state",
    "evaluate_certificates",
]


def __getattr__(name: str) -> object:
    if name in {"ContributionSource", "LeanVerifier"}:
        from discovery_net.verification import lean4

        return getattr(lean4, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
