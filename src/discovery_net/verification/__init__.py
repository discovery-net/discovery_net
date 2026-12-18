"""Stable public exports for formal Lean 4 artifact verification."""

from __future__ import annotations

from typing import TYPE_CHECKING

from discovery_net.verification.certificates import (
    ContributionLookup,
    ContributionSource,
    FailureKind,
    ResourcePolicy,
    VerificationResult,
    VerificationStatus,
)

if TYPE_CHECKING:
    from discovery_net.verification.lean4 import LeanVerifier

__all__ = [
    "ContributionLookup",
    "ContributionSource",
    "FailureKind",
    "LeanVerifier",
    "ResourcePolicy",
    "VerificationResult",
    "VerificationStatus",
]


def __getattr__(name: str) -> object:
    if name == "LeanVerifier":
        from discovery_net.verification import lean4

        return lean4.LeanVerifier
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
