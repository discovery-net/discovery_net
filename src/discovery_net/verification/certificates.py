"""Immutable verifier results and typed internal errors."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from discovery_net.knowledge_graph import (
    ArtifactRef,
    LeanRole,
)


class VerificationStatus(StrEnum):
    """The deterministic verification outcome for one Lean contribution."""

    VERIFIED = "verified"
    WELL_FORMED = "well_formed"
    CONDITIONAL = "conditional"
    FAILED = "failed"
    UNVERIFIABLE = "unverifiable"


@dataclass(frozen=True, slots=True, kw_only=True)
class VerificationResult:
    """Structured result of verifying a Lean contribution against a ledger."""

    artifact_ref: ArtifactRef
    status: VerificationStatus
    role: LeanRole | None = None
    declaration: str | None = None
    target: ArtifactRef | None = None
    axioms: tuple[str, ...] = ()
    undischarged_assumptions: tuple[ArtifactRef, ...] = ()
    discharged_assumptions: tuple[ArtifactRef, ...] = ()
    refuted_assumptions: tuple[ArtifactRef, ...] = ()
    reason: str | None = None


class _VerificationFailure(RuntimeError):
    """Fail-closed semantic/soundness error mapped to VerificationStatus.FAILED."""


class _UnverifiableError(RuntimeError):
    """Operational/environment error mapped to VerificationStatus.UNVERIFIABLE."""
