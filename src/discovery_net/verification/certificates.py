"""Immutable verifier results and typed internal errors."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from discovery_net.knowledge_graph import (
    ArtifactRef,
    LeanRole,
)


class FailureKind(StrEnum):
    """Machine-readable reasons why a check is inconclusive."""

    TIMEOUT = "timeout"
    OOM_KILL = "oom_kill"
    OUTPUT_LIMIT = "output_limit"
    FILE_SIZE_LIMIT = "file_size_limit"
    OLEAN_SIZE_LIMIT = "olean_size_limit"
    CLOSURE_LIMIT = "closure_limit"
    BUDGET_EXHAUSTED = "budget_exhausted"
    TOOLCHAIN_MISMATCH = "toolchain_mismatch"
    MATHLIB_UNAVAILABLE = "mathlib_unavailable"
    SANDBOX_UNAVAILABLE = "sandbox_unavailable"
    OPERATIONAL_ERROR = "operational_error"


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
    supporting_refs: tuple[ArtifactRef, ...] = ()
    conflicts: tuple[ArtifactRef, ...] = ()
    search_complete: bool = True
    advisories: tuple[tuple[ArtifactRef, str], ...] = ()
    environment: str | None = None
    failure_kind: FailureKind | None = None


class _VerificationFailure(RuntimeError):
    """Fail-closed semantic/soundness error mapped to VerificationStatus.FAILED."""


class _UnverifiableError(RuntimeError):
    """Operational/environment error mapped to VerificationStatus.UNVERIFIABLE."""

    def __init__(self, reason: str, failure_kind: FailureKind = FailureKind.OPERATIONAL_ERROR):
        super().__init__(reason)
        self.failure_kind = failure_kind


@dataclass(frozen=True, slots=True)
class Certificate:
    """A successful replay with its outstanding premises. No discharge is implied."""

    ref: ArtifactRef
    role: LeanRole
    declaration: str | None
    target: ArtifactRef | None
    axioms: tuple[str, ...]
    premises: tuple[ArtifactRef, ...]
    explicit_axiom: bool
    environment: str
