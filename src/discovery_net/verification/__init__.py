"""Public verification API. Load the compiler and ledger adapters only on demand."""

from typing import TYPE_CHECKING

from .certificates import FailureKind, VerificationResult, VerificationStatus

if TYPE_CHECKING:
    from .lean4 import LeanVerifier
    from .lookup import ContributionLookup, ContributionSource

__all__ = [
    "ContributionLookup",
    "ContributionSource",
    "FailureKind",
    "LeanVerifier",
    "VerificationResult",
    "VerificationStatus",
]


def __getattr__(name: str) -> object:
    if name == "LeanVerifier":
        from .lean4 import LeanVerifier

        return LeanVerifier
    if name in {"ContributionLookup", "ContributionSource"}:
        from . import lookup

        return getattr(lookup, name)
    raise AttributeError(name)
