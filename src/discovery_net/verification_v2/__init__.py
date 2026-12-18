"""Standalone Lean verification entrypoint under RFC 0004.

A caller supplies a finite collection of inputs and chooses a root. A report
applies only to that question. This package defines the interface only.
"""

from typing import Protocol

from .contracts import (
    Artifact,
    AssessmentView,
    InvalidRequest,
    Kind,
    LimitExceeded,
    Ref,
    ReportView,
    Source,
    VerificationContext,
    VerificationRequest,
)


class Verifier(Protocol):
    """Check the root and its available support within the supplied context."""

    def verify(self, request: VerificationRequest) -> ReportView | InvalidRequest | LimitExceeded:
        """Return a scoped report or an admission failure."""
        ...


__all__ = [
    "Artifact",
    "AssessmentView",
    "InvalidRequest",
    "Kind",
    "LimitExceeded",
    "Ref",
    "ReportView",
    "Source",
    "VerificationContext",
    "VerificationRequest",
    "Verifier",
]
