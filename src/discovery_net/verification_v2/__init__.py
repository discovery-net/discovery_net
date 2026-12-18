"""Local, off-consensus Lean verification with independent planning and inference."""

from typing import TYPE_CHECKING

if TYPE_CHECKING:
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


def __getattr__(name: str) -> object:
    # Importing planning, evaluation or independent replay must not load a compiler.
    if name == "LeanVerifier":
        from .api import LeanVerifier

        return LeanVerifier
    raise AttributeError(name)
