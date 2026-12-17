"""Immutable verification types, policies, certificates, and error categories."""

from __future__ import annotations

import math
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Final, Protocol

from discovery_net.knowledge_graph import ArtifactRef, Contribution, ContributionKind, LeanRole

DEFAULT_MEMORY_MAX_BYTES: Final = 2 * 1024 * 1024 * 1024
DEFAULT_MAX_OUTPUT_BYTES: Final = 1 * 1024 * 1024
DEFAULT_MAX_OLEAN_BYTES: Final = 16 * 1024 * 1024
DEFAULT_MAX_ARTIFACT_OLEAN_BYTES: Final = 32 * 1024 * 1024
DEFAULT_MAX_TMPFS_BYTES: Final = 64 * 1024 * 1024
DEFAULT_MAX_PIDS: Final = 64
DEFAULT_MAX_CHECKER_RESPONSE_BYTES: Final = 1 * 1024 * 1024
DEFAULT_CHECKER_MAX_HEARTBEATS: Final = 200_000_000
DEFAULT_CHECKER_MAX_REC_DEPTH: Final = 1024
DEFAULT_MAX_CLOSURE_NODES: Final = 256
DEFAULT_MAX_CLOSURE_OLEAN_BYTES: Final = 128 * 1024 * 1024
DEFAULT_FAST_PROBE_TIMEOUT_SECONDS: Final = 5.0
DEFAULT_MAX_CANDIDATES_PER_TARGET: Final = 64
DEFAULT_MAX_SLOW_RETRIES: Final = 8


class VerificationStatus(StrEnum):
    """The deterministic verification outcome for one Lean contribution."""

    VERIFIED = "verified"
    WELL_FORMED = "well_formed"
    CONDITIONAL = "conditional"
    FAILED = "failed"
    UNVERIFIABLE = "unverifiable"


class LocalStatus(StrEnum):
    """Deterministic single-artifact Lean check status (pinned closure only)."""

    LOCALLY_VALID = "locally_valid"
    FAILED = "failed"
    UNVERIFIABLE = "unverifiable"


class FailureKind(StrEnum):
    """Structured category for operational, resource, or sandbox verification failures."""

    TIMEOUT = "timeout"
    OOM_KILL = "oom_kill"
    OUTPUT_LIMIT = "output_limit"
    FILE_SIZE_LIMIT = "file_size_limit"
    OLEAN_SIZE_LIMIT = "olean_size_limit"
    CLOSURE_LIMIT = "closure_limit"
    BUDGET_EXHAUSTED = "budget_exhausted"
    HEARTBEAT_LIMIT = "heartbeat_limit"
    RECURSION_LIMIT = "recursion_limit"
    SANDBOX_UNAVAILABLE = "sandbox_unavailable"
    MATHLIB_UNAVAILABLE = "mathlib_unavailable"
    TOOLCHAIN_UNAVAILABLE = "toolchain_unavailable"
    CHECKER_MALFORMED = "checker_malformed"
    OPERATIONAL_ERROR = "operational_error"


@dataclass(frozen=True, slots=True, kw_only=True)
class LocalArtifactCertificate:
    """Immutable single-artifact evidence computed without candidate search."""

    artifact_ref: ArtifactRef
    local_status: LocalStatus
    contribution_kind: ContributionKind | None = None
    role: LeanRole | None = None
    declaration: str | None = None
    target: ArtifactRef | None = None
    axioms: tuple[str, ...] = ()
    transitive_assumptions: tuple[ArtifactRef, ...] = ()
    reason: str | None = None
    failure_kind: FailureKind | None = None
    env_key: str | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class GraphEvaluationState:
    """Deterministic fixed-point truth sets and witnesses derived from local certificates."""

    discharged_statements: frozenset[ArtifactRef]
    refuted_statements: frozenset[ArtifactRef]
    conflicting_statements: frozenset[ArtifactRef]
    supporting_proofs: Mapping[ArtifactRef, tuple[ArtifactRef, ...]]
    supporting_refutations: Mapping[ArtifactRef, tuple[ArtifactRef, ...]]
    inconclusive_by_target: Mapping[ArtifactRef, tuple[ArtifactRef, ...]]


@dataclass(frozen=True, slots=True, kw_only=True)
class VerificationResult:
    """Structured result of verifying a Lean contribution against committed artifacts."""

    artifact_ref: ArtifactRef
    status: VerificationStatus
    role: LeanRole | None = None
    declaration: str | None = None
    target: ArtifactRef | None = None
    axioms: tuple[str, ...] = ()
    undischarged_assumptions: tuple[ArtifactRef, ...] = ()
    discharged_assumptions: tuple[ArtifactRef, ...] = ()
    refuted_assumptions: tuple[ArtifactRef, ...] = ()
    inconclusive_candidates: tuple[ArtifactRef, ...] = ()
    supporting_witnesses: tuple[ArtifactRef, ...] = ()
    conflicting_statements: tuple[ArtifactRef, ...] = ()
    search_complete: bool = True
    reason: str | None = None
    failure_kind: FailureKind | None = None


class ContributionLookup(Protocol):
    """Read-only view over committed contributions for verification."""

    def get(self, reference: ArtifactRef) -> Contribution | None:
        """Return the contribution identified by `reference`, if present."""
        ...

    def all_contributions(self) -> tuple[tuple[ArtifactRef, Contribution], ...]:
        """Return all known contributions in deterministic order."""
        ...


class VerificationFailure(RuntimeError):
    """Fail-closed semantic or soundness error mapped to `VerificationStatus.FAILED`."""


class UnverifiableError(RuntimeError):
    """Operational, resource, or environment error mapped to `UNVERIFIABLE`."""

    def __init__(
        self,
        message: str,
        *,
        failure_kind: FailureKind = FailureKind.OPERATIONAL_ERROR,
    ) -> None:
        """Create a typed operational failure.

        Args:
            message: Bounded human-readable diagnostic explaining why checking stopped.
            failure_kind: Structured failure category for policy and retry decisions.
        """
        super().__init__(message)
        self.failure_kind = failure_kind


@dataclass(frozen=True, slots=True)
class OleanSidecar:
    """One companion file (`.server` or `.private`) paired with a compiled `.olean`."""

    suffix: str
    path: Path
    sha256: str
    size_bytes: int = 0


@dataclass(frozen=True, slots=True)
class OleanEntry:
    """A verified compiled Lean module file together with its optional sidecars."""

    module: str
    path: Path
    sha256: str
    sidecars: tuple[OleanSidecar, ...] = ()
    size_bytes: int = 0

    def to_json(self) -> dict[str, str]:
        """Return the JSON descriptor consumed by the trusted Lean kernel checker."""
        return {"module": self.module, "path": str(self.path)}

    def total_bytes(self) -> int:
        """Return total byte size of the `.olean` file plus its companion sidecars."""
        return self.size_bytes + sum(sidecar.size_bytes for sidecar in self.sidecars)


@dataclass(frozen=True, slots=True)
class VerifiedNode:
    """In-session compilation and kernel-replay record for one Lean artifact."""

    role: LeanRole
    declaration: str | None
    self_oleans: tuple[OleanEntry, ...]
    dep_oleans: tuple[OleanEntry, ...]
    sealed_entrypoint_olean: OleanEntry | None
    axioms: tuple[str, ...]
    transitive_assumptions: tuple[ArtifactRef, ...]
    assumption_decl_names: frozenset[str]
    env_key: str | None = None


def require_positive_float(value: object, name: str) -> float:
    """Validate and return a finite positive float configuration value."""
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        raise ValueError(f"{name} must be a finite positive number")
    if not math.isfinite(value) or value <= 0:
        raise ValueError(f"{name} must be a finite positive number")
    return float(value)


def require_positive_int(value: object, name: str) -> int:
    """Validate and return a positive integer configuration value."""
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError(f"{name} must be a positive integer")
    return value


@dataclass(frozen=True, slots=True, kw_only=True)
class ResourcePolicy:
    """Explicit time, memory, I/O, closure, kernel, and sandbox budgets for Lean execution."""

    timeout_seconds: float = 60.0
    total_timeout_seconds: float = 300.0
    memory_max_bytes: int = DEFAULT_MEMORY_MAX_BYTES
    max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES
    max_olean_bytes: int = DEFAULT_MAX_OLEAN_BYTES
    max_artifact_olean_bytes: int = DEFAULT_MAX_ARTIFACT_OLEAN_BYTES
    max_tmpfs_bytes: int = DEFAULT_MAX_TMPFS_BYTES
    max_pids: int = DEFAULT_MAX_PIDS
    max_checker_response_bytes: int = DEFAULT_MAX_CHECKER_RESPONSE_BYTES
    checker_max_heartbeats: int = DEFAULT_CHECKER_MAX_HEARTBEATS
    checker_max_rec_depth: int = DEFAULT_CHECKER_MAX_REC_DEPTH
    max_closure_nodes: int = DEFAULT_MAX_CLOSURE_NODES
    max_closure_olean_bytes: int = DEFAULT_MAX_CLOSURE_OLEAN_BYTES
    cgroup_root: Path | None = None
    allow_unsandboxed: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "timeout_seconds",
            require_positive_float(self.timeout_seconds, "timeout_seconds"),
        )
        object.__setattr__(
            self,
            "total_timeout_seconds",
            require_positive_float(self.total_timeout_seconds, "total_timeout_seconds"),
        )
        for field_name in (
            "memory_max_bytes",
            "max_output_bytes",
            "max_olean_bytes",
            "max_artifact_olean_bytes",
            "max_tmpfs_bytes",
            "max_pids",
            "max_checker_response_bytes",
            "checker_max_heartbeats",
            "checker_max_rec_depth",
            "max_closure_nodes",
            "max_closure_olean_bytes",
        ):
            require_positive_int(getattr(self, field_name), field_name)
        if self.cgroup_root is not None and not isinstance(self.cgroup_root, Path):
            raise TypeError("cgroup_root must be a Path or None")
        if not isinstance(self.allow_unsandboxed, bool):
            raise TypeError("allow_unsandboxed must be a bool")


@dataclass(frozen=True, slots=True, kw_only=True)
class CandidateSearchPolicy:
    """Explicit fairness and bounded-escalation budgets for witness candidate search."""

    fast_probe_timeout_seconds: float | None = DEFAULT_FAST_PROBE_TIMEOUT_SECONDS
    max_candidates_per_target: int = DEFAULT_MAX_CANDIDATES_PER_TARGET
    max_slow_retries: int = DEFAULT_MAX_SLOW_RETRIES

    def __post_init__(self) -> None:
        if self.fast_probe_timeout_seconds is not None:
            object.__setattr__(
                self,
                "fast_probe_timeout_seconds",
                require_positive_float(
                    self.fast_probe_timeout_seconds, "fast_probe_timeout_seconds"
                ),
            )
        require_positive_int(self.max_candidates_per_target, "max_candidates_per_target")
        if isinstance(self.max_slow_retries, bool) or not isinstance(self.max_slow_retries, int):
            raise ValueError("max_slow_retries must be a nonnegative integer")
        if self.max_slow_retries < 0:
            raise ValueError("max_slow_retries must be a nonnegative integer")
