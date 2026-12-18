"""Standalone Lean verification entrypoint under RFC 0004.

A caller supplies a finite collection of inputs and chooses a root. A report
applies only to that question.
"""

from typing import Protocol

from .contracts import (
    Artifact,
    AssessmentView,
    Discharge,
    InvalidRequest,
    Kind,
    LimitExceeded,
    Ref,
    ReportView,
    Route,
    Source,
    VerificationContext,
    VerificationRequest,
)
from .identity import context_digest, selection_digest


class Verifier(Protocol):
    """Check the root and its available support within the supplied context."""

    def verify(self, request: VerificationRequest) -> ReportView | InvalidRequest | LimitExceeded:
        """Return a scoped report or an admission failure."""
        ...


__all__ = [
    "Artifact",
    "AssessmentView",
    "Discharge",
    "InvalidRequest",
    "Kind",
    "LimitExceeded",
    "Ref",
    "ReportView",
    "Route",
    "Source",
    "VerificationContext",
    "VerificationRequest",
    "Verifier",
    "context_digest",
    "selection_digest",
]
