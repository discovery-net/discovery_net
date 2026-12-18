"""Immutable verification inputs, local evidence, and SDK outcomes."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol

from discovery_net.knowledge_graph import ArtifactRef, Contribution, LeanRole


class FailureKind(StrEnum):
    """Structured classification for non-semantic/resource verification outcomes."""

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
    VERIFIED = "verified"
    WELL_FORMED = "well_formed"
    CONDITIONAL = "conditional"
    FAILED = "failed"
    UNVERIFIABLE = "unverifiable"


@dataclass(frozen=True, slots=True, kw_only=True)
class VerificationResult:
    """A conclusion at one snapshot. Never use this as a certificate."""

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
    failure_kind: FailureKind | None = None


class ContributionView(Protocol):
    def all_contributions(self) -> tuple[tuple[ArtifactRef, Contribution], ...]: ...


class ContributionLookup(ContributionView, Protocol):
    def get(self, reference: ArtifactRef) -> Contribution | None: ...


type ContributionSource = Mapping[ArtifactRef, Contribution] | ContributionView


class Rejected(Exception):
    """The input violates the graph rules or was rejected by Lean."""


class Incomplete(Exception):
    """Execution stopped without establishing a mathematical result."""

    def __init__(self, reason: str, kind: FailureKind = FailureKind.OPERATIONAL_ERROR):
        super().__init__(reason)
        self.kind = kind


@dataclass(frozen=True, slots=True)
class Certificate:
    """Successful local kernel evidence. No files, verdicts, or mutable snapshot state."""

    identity: str
    axioms: tuple[str, ...]
    premises: tuple[ArtifactRef, ...]


@dataclass(slots=True)
class Counts:
    """Per-verifier observations. No wall-clock assertions in graph tests."""

    vertices: int = 0
    edges: int = 0
    certificate_hits: int = 0
    workspaces: int = 0
    compilations: int = 0
    integrity_checks: int = 0
    replays: int = 0
    evaluations: int = 0
