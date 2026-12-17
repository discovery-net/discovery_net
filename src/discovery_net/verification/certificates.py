"""Immutable verification types, policies, error categories, and module descriptors."""

from __future__ import annotations

import hashlib
import json
import math
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Final, Protocol

from discovery_net.knowledge_graph import ArtifactRef, Contribution, LeanRole

EVIDENCE_SCHEMA_VERSION: Final[int] = 1
DEFAULT_COMPILER_FLAGS: Final[tuple[str, ...]] = (
    "-D",
    "autoImplicit=false",
    "-D",
    "relaxedAutoImplicit=false",
)


class VerificationStatus(StrEnum):
    """The deterministic verification outcome for one Lean contribution."""

    VERIFIED = "verified"
    WELL_FORMED = "well_formed"
    CONDITIONAL = "conditional"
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


@dataclass(frozen=True, slots=True, kw_only=True)
class EvidenceIdentity:
    """Semantic identity of what was verified, independent of execution layout or budgets.

    Two verification attempts that run in different temporary directories or under
    different timeout/retry budgets share the same `EvidenceIdentity` as long as their
    signed mathematical inputs, pinned dependencies, Lean toolchain, Mathlib build,
    checker implementation, and semantic compiler flags match.
    """

    schema_version: int = EVIDENCE_SCHEMA_VERSION
    artifact_digest: str
    toolchain_digest: str
    mathlib_digest: str | None
    checker_digest: str
    compiler_flags: tuple[str, ...]
    dependency_digests: tuple[str, ...]

    def digest(self) -> str:
        """Return a deterministic SHA-256 fingerprint of this evidence identity."""
        canonical = json.dumps(
            {
                "schema_version": self.schema_version,
                "artifact_digest": self.artifact_digest,
                "toolchain_digest": self.toolchain_digest,
                "mathlib_digest": self.mathlib_digest,
                "checker_digest": self.checker_digest,
                "compiler_flags": list(self.compiler_flags),
                "dependency_digests": list(self.dependency_digests),
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def contribution_evidence_digest(contribution: Contribution) -> str:
    """Compute a deterministic digest of the signed inputs relevant to Lean verification."""
    spec = contribution.lean
    lean_payload: dict[str, object] | None = None
    if spec is not None:
        lean_payload = {
            "role": spec.role.value,
            "toolchain": spec.toolchain,
            "entrypoint": spec.entrypoint,
            "declaration": spec.declaration,
            "target": spec.target,
            "dependencies": list(spec.dependencies),
            "assumptions": list(spec.assumptions),
        }
    files_payload = [
        {
            "path": source_file.path,
            "sha256": hashlib.sha256(source_file.content.encode("utf-8")).hexdigest(),
        }
        for source_file in sorted(contribution.files, key=lambda item: item.path)
    ]
    canonical = json.dumps(
        {
            "kind": contribution.kind.value,
            "lean": lean_payload,
            "files": files_payload,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


@dataclass(slots=True)
class PipelineCounters:
    """Lightweight operation counters for testing and performance diagnostics."""

    closure_visits: int = 0
    session_cache_hits: int = 0
    workspace_allocations: int = 0
    compiler_invocations: int = 0
    integrity_checks: int = 0
    kernel_replays: int = 0

    def as_dict(self) -> dict[str, int]:
        """Return a snapshot mapping of every stage counter for assertions or logging."""
        return {
            "closure_visits": self.closure_visits,
            "session_cache_hits": self.session_cache_hits,
            "workspace_allocations": self.workspace_allocations,
            "compiler_invocations": self.compiler_invocations,
            "integrity_checks": self.integrity_checks,
            "kernel_replays": self.kernel_replays,
        }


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
    evidence_identity: EvidenceIdentity | None = None


def require_positive_float(value: object, name: str) -> float:
    """Validate and return a finite positive float configuration value."""
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        raise ValueError(f"{name} must be a finite positive number")
    if not math.isfinite(value) or value <= 0:
        raise ValueError(f"{name} must be a finite positive number")
    return float(value)


@dataclass(frozen=True, slots=True, kw_only=True)
class ResourcePolicy:
    """Explicit time and sandbox policy shared across verification entry points."""

    timeout_seconds: float = 60.0
    total_timeout_seconds: float = 300.0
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
        if not isinstance(self.allow_unsandboxed, bool):
            raise TypeError("allow_unsandboxed must be a bool")
