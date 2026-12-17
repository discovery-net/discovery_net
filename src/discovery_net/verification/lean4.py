# Deterministic, anti-spoofing Lean 4 verifier ("Lean in, Lean out").

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import weakref
from collections import defaultdict, deque
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Final, Protocol, final

from discovery_net.indexing import KnowledgeGraphIndex
from discovery_net.knowledge_graph import (
    ArtifactRef,
    Contribution,
    ContributionKind,
    LeanRole,
    SourceFile,
    validate_lean_module_path,
)
from discovery_net.node.store.artifact_ledger_store import ArtifactLedgerSnapshot
from discovery_net.verification._cache import (
    DEFAULT_MAX_BLOB_STORE_BYTES,
    CachedOleanFile,
    PersistentVerificationCache,
    compute_checker_cache_key,
    compute_env_key,
    compute_resource_policy_hash,
    mathlib_env_fingerprint,
)
from discovery_net.verification._certificates import (
    GraphEvaluationState,
    LocalArtifactCertificate,
    LocalStatus,
    collect_advisory_inconclusive,
    compute_lfp_state,
)
from discovery_net.verification._checker_source import (
    CHECKER_MODULE_PATH,
    CHECKER_RUNNER_SOURCE,
    load_checker_lean_source,
)
from discovery_net.verification._mathlib import MathlibInstallation, load_mathlib
from discovery_net.verification._process_limits import (
    DEFAULT_CHECKER_MAX_HEARTBEATS,
    DEFAULT_MAX_ARTIFACT_OLEAN_BYTES,
    DEFAULT_MAX_OLEAN_BYTES,
    DEFAULT_MAX_OUTPUT_BYTES,
    DEFAULT_MAX_PIDS,
    DEFAULT_MAX_TMPFS_BYTES,
    DEFAULT_MEMORY_MAX_BYTES,
    MAX_CHECKER_RESPONSE_BYTES,
    OleanIntegrityError,
    OleanSizeLimitError,
    read_bounded_text,
    resolve_default_cgroup_root,
    run_bounded_process,
    stream_copy_regular_file_nofollow,
    stream_file_sha256,
)
from discovery_net.verification._process_limits import FailureKind as FailureKind

_LEAN_VERSION_RE: Final = re.compile(r"version\s+(\d+\.\d+\.\d+(?:-[A-Za-z0-9.]+)?)")
_IMPORT_LINE_RE: Final = re.compile(
    r"^\s*(?:(?:public|private)\s+)?(?:meta\s+)?import\s+(?:all\s+)?([A-Za-z0-9_.]+)"
)
_ALLOWED_DEPENDENCY_ROLES: Final = frozenset({LeanRole.CONTEXT, LeanRole.PROOF})
_OLEAN_MODULE_SIDECAR_SUFFIXES: Final[tuple[str, ...]] = (".server", ".private")
_BUDGET_EXHAUSTED_MARKER: Final = "overall verification time budget exhausted"
_DEFAULT_MAX_CLOSURE_NODES: Final = 512
_DEFAULT_MAX_CLOSURE_OLEAN_BYTES: Final = 512 * 1024 * 1024
_DEFAULT_FAST_PROBE_TIMEOUT_SECONDS: Final = 5.0
_LEAN_COMPILE_CLI_FLAGS: Final[tuple[str, ...]] = (
    "--threads=1",
    "-DautoImplicit=false",
    "-DrelaxedAutoImplicit=false",
)
_LINUX_BWRAP_SYSTEM_RO_PATHS: Final[tuple[str, ...]] = (
    "/usr",
    "/lib",
    "/lib64",
    "/lib32",
    "/bin",
    "/sbin",
    "/etc/ld.so.cache",
    "/etc/ld.so.conf",
    "/etc/ld.so.conf.d",
    "/etc/alternatives",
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
    inconclusive_candidates: tuple[ArtifactRef, ...] = ()
    reason: str | None = None
    failure_kind: FailureKind | None = None


def evaluate_certificates(
    reference: ArtifactRef,
    certificates: Mapping[ArtifactRef, LocalArtifactCertificate],
    *,
    state: GraphEvaluationState | None = None,
) -> VerificationResult:
    """Resolve global status for `reference` from per-artifact certificates in O(V + E)."""
    cert = certificates.get(reference)
    if cert is None:
        return VerificationResult(
            artifact_ref=reference,
            status=VerificationStatus.FAILED,
            reason=f"artifact '{reference}' was not found",
        )
    if cert.local_status is LocalStatus.FAILED:
        return VerificationResult(
            artifact_ref=reference,
            status=VerificationStatus.FAILED,
            role=cert.role,
            declaration=cert.declaration,
            target=cert.target,
            axioms=cert.axioms,
            reason=cert.reason,
        )
    if cert.local_status is LocalStatus.UNVERIFIABLE:
        return VerificationResult(
            artifact_ref=reference,
            status=VerificationStatus.UNVERIFIABLE,
            role=cert.role,
            declaration=cert.declaration,
            target=cert.target,
            axioms=cert.axioms,
            reason=cert.reason,
            failure_kind=cert.failure_kind,
        )

    lfp = state if state is not None else compute_lfp_state(certificates)
    advisory = collect_advisory_inconclusive(reference=reference, cert=cert, state=lfp)

    discharged = tuple(a for a in cert.transitive_assumptions if a in lfp.discharged_statements)
    refuted = tuple(a for a in cert.transitive_assumptions if a in lfp.refuted_statements)
    undischarged = tuple(
        a
        for a in cert.transitive_assumptions
        if a not in lfp.discharged_statements and a not in lfp.refuted_statements
    )

    if cert.role is LeanRole.STATEMENT:
        if reference in lfp.refuted_statements:
            return VerificationResult(
                artifact_ref=reference,
                status=VerificationStatus.FAILED,
                role=cert.role,
                declaration=cert.declaration,
                target=cert.target,
                axioms=cert.axioms,
                refuted_assumptions=(reference,),
                inconclusive_candidates=advisory,
                reason=f"statement '{reference}' was refuted",
            )
        if refuted:
            return VerificationResult(
                artifact_ref=reference,
                status=VerificationStatus.FAILED,
                role=cert.role,
                declaration=cert.declaration,
                target=cert.target,
                axioms=cert.axioms,
                undischarged_assumptions=undischarged,
                discharged_assumptions=discharged,
                refuted_assumptions=refuted,
                inconclusive_candidates=advisory,
                reason=f"assumed statement refuted: {', '.join(refuted)}",
            )
        if undischarged:
            return VerificationResult(
                artifact_ref=reference,
                status=VerificationStatus.CONDITIONAL,
                role=cert.role,
                declaration=cert.declaration,
                target=cert.target,
                axioms=cert.axioms,
                undischarged_assumptions=undischarged,
                discharged_assumptions=discharged,
                inconclusive_candidates=advisory,
            )
        if cert.contribution_kind is ContributionKind.AXIOM:
            return VerificationResult(
                artifact_ref=reference,
                status=VerificationStatus.WELL_FORMED,
                role=cert.role,
                declaration=cert.declaration,
                target=cert.target,
                axioms=cert.axioms,
                discharged_assumptions=discharged,
                inconclusive_candidates=advisory,
            )
        if reference in lfp.discharged_statements:
            return VerificationResult(
                artifact_ref=reference,
                status=VerificationStatus.VERIFIED,
                role=cert.role,
                declaration=cert.declaration,
                target=cert.target,
                axioms=cert.axioms,
                discharged_assumptions=discharged,
                inconclusive_candidates=advisory,
            )
        return VerificationResult(
            artifact_ref=reference,
            status=VerificationStatus.WELL_FORMED,
            role=cert.role,
            declaration=cert.declaration,
            target=cert.target,
            axioms=cert.axioms,
            discharged_assumptions=discharged,
            inconclusive_candidates=advisory,
        )

    base_success = (
        VerificationStatus.WELL_FORMED
        if cert.role is LeanRole.CONTEXT
        else VerificationStatus.VERIFIED
    )
    if refuted:
        return VerificationResult(
            artifact_ref=reference,
            status=VerificationStatus.FAILED,
            role=cert.role,
            declaration=cert.declaration,
            target=cert.target,
            axioms=cert.axioms,
            undischarged_assumptions=undischarged,
            discharged_assumptions=discharged,
            refuted_assumptions=refuted,
            inconclusive_candidates=advisory,
            reason=f"assumed statement refuted: {', '.join(refuted)}",
        )
    if undischarged:
        return VerificationResult(
            artifact_ref=reference,
            status=VerificationStatus.CONDITIONAL,
            role=cert.role,
            declaration=cert.declaration,
            target=cert.target,
            axioms=cert.axioms,
            undischarged_assumptions=undischarged,
            discharged_assumptions=discharged,
            inconclusive_candidates=advisory,
        )
    return VerificationResult(
        artifact_ref=reference,
        status=base_success,
        role=cert.role,
        declaration=cert.declaration,
        target=cert.target,
        axioms=cert.axioms,
        discharged_assumptions=discharged,
        inconclusive_candidates=advisory,
    )


class ContributionLookup(Protocol):
    """Read-only view over committed contributions for verification."""

    def get(self, reference: ArtifactRef) -> Contribution | None:
        """Return the contribution identified by reference, if present."""

    def all_contributions(self) -> tuple[tuple[ArtifactRef, Contribution], ...]:
        """Return all known contributions in deterministic order."""


type ContributionSource = (
    ContributionLookup
    | Mapping[ArtifactRef, Contribution]
    | KnowledgeGraphIndex
    | ArtifactLedgerSnapshot
)


@dataclass(frozen=True, slots=True)
class _MappingLookup:
    contributions: Mapping[ArtifactRef, Contribution]

    def get(self, reference: ArtifactRef) -> Contribution | None:
        return self.contributions.get(reference)

    def all_contributions(self) -> tuple[tuple[ArtifactRef, Contribution], ...]:
        return tuple(self.contributions.items())


@dataclass(frozen=True, slots=True)
class _IndexLookup:
    index: KnowledgeGraphIndex

    def get(self, reference: ArtifactRef) -> Contribution | None:
        indexed = self.index.get(reference)
        if indexed is None or not isinstance(indexed.artifact, Contribution):
            return None
        return indexed.artifact

    def all_contributions(self) -> tuple[tuple[ArtifactRef, Contribution], ...]:
        items: list[tuple[ArtifactRef, Contribution]] = []
        for indexed in self.index.contributions():
            if isinstance(indexed.artifact, Contribution):
                items.append((indexed.artifact_ref, indexed.artifact))
        return tuple(items)


def _as_lookup(source: ContributionSource) -> ContributionLookup:
    if isinstance(source, KnowledgeGraphIndex):
        return _IndexLookup(index=source)
    if isinstance(source, ArtifactLedgerSnapshot):
        index = KnowledgeGraphIndex()
        index.refresh(source)
        return _IndexLookup(index=index)
    if isinstance(source, Mapping):
        return _MappingLookup(contributions=source)
    return source


@dataclass(frozen=True, slots=True)
class _OleanEntry:
    module: str
    path: Path
    sha256: str
    sidecars: tuple[tuple[str, Path, str], ...] = ()
    size_bytes: int = 0
    sidecar_sizes: tuple[int, ...] = ()

    def to_json(self) -> dict[str, str]:
        return {"module": self.module, "path": str(self.path)}

    def total_bytes(self) -> int:
        return self.size_bytes + sum(self.sidecar_sizes)


@dataclass(frozen=True, slots=True)
class _VerifiedNode:
    role: LeanRole
    declaration: str | None
    self_oleans: tuple[_OleanEntry, ...]
    dep_oleans: tuple[_OleanEntry, ...]
    sealed_entrypoint_olean: _OleanEntry | None
    axioms: tuple[str, ...]
    transitive_assumptions: tuple[ArtifactRef, ...]
    assumption_decl_names: frozenset[str]
    env_key: str | None = None


class _VerificationFailure(RuntimeError):
    """Fail-closed semantic/soundness error mapped to VerificationStatus.FAILED."""


class _UnverifiableError(RuntimeError):
    """Operational/resource error mapped to VerificationStatus.UNVERIFIABLE."""

    def __init__(
        self,
        message: str,
        *,
        failure_kind: FailureKind = FailureKind.OPERATIONAL_ERROR,
    ) -> None:
        super().__init__(message)
        self.failure_kind = failure_kind


@dataclass(frozen=True, slots=True)
class _ToolchainInfo:
    version: str
    sysroot: Path
    libdir: Path
    lean_exe: str
    checker_dir: Path
    checker_runner: Path
    checker_executable: Path | None
    mathlib: MathlibInstallation | None
    checker_source_sha256: str
    mathlib_fingerprint: str

    @property
    def library_paths(self) -> tuple[Path, ...]:
        return self.mathlib.libraries if self.mathlib else ()


@dataclass(slots=True)
class _VerificationSession:
    lookup: ContributionLookup
    session_dir: Path
    trusted_store_dir: Path
    deadline: float
    proofs_by_target: Mapping[ArtifactRef, tuple[ArtifactRef, ...]]
    refutations_by_target: Mapping[ArtifactRef, tuple[ArtifactRef, ...]]
    dependency_referenced_refs: frozenset[ArtifactRef]
    verified_cache: dict[ArtifactRef, _VerifiedNode]
    cert_cache: dict[ArtifactRef, LocalArtifactCertificate]
    timeout_override: float | None = None


@final
class LeanVerifier:
    """Verifies Lean 4 contributions via isolated compilation and kernel replay."""

    __slots__ = (
        "__weakref__",
        "_allow_unsandboxed",
        "_cache",
        "_cgroup_root",
        "_checker_finalizer",
        "_checker_max_heartbeats",
        "_fast_probe_timeout_seconds",
        "_lean_binary",
        "_mathlib_root",
        "_max_artifact_olean_bytes",
        "_max_closure_nodes",
        "_max_closure_olean_bytes",
        "_max_olean_bytes",
        "_max_output_bytes",
        "_max_pids",
        "_max_tmpfs_bytes",
        "_memory_max_bytes",
        "_timeout_seconds",
        "_toolchain_info",
        "_total_timeout_seconds",
    )

    def __init__(
        self,
        *,
        lean_binary: str = "lean",
        mathlib_root: Path | None = None,
        timeout_seconds: float = 60.0,
        total_timeout_seconds: float = 300.0,
        allow_unsandboxed: bool = False,
        memory_max_bytes: int = DEFAULT_MEMORY_MAX_BYTES,
        max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
        max_olean_bytes: int = DEFAULT_MAX_OLEAN_BYTES,
        max_artifact_olean_bytes: int = DEFAULT_MAX_ARTIFACT_OLEAN_BYTES,
        max_tmpfs_bytes: int = DEFAULT_MAX_TMPFS_BYTES,
        max_pids: int = DEFAULT_MAX_PIDS,
        checker_max_heartbeats: int = DEFAULT_CHECKER_MAX_HEARTBEATS,
        cgroup_root: Path | None = None,
        cache_dir: Path | None = None,
        max_blob_store_bytes: int = DEFAULT_MAX_BLOB_STORE_BYTES,
        max_closure_nodes: int = _DEFAULT_MAX_CLOSURE_NODES,
        max_closure_olean_bytes: int = _DEFAULT_MAX_CLOSURE_OLEAN_BYTES,
        fast_probe_timeout_seconds: float | None = _DEFAULT_FAST_PROBE_TIMEOUT_SECONDS,
    ) -> None:
        if not isinstance(lean_binary, str) or not lean_binary.strip():
            raise ValueError("lean_binary must not be blank")
        if (
            not isinstance(timeout_seconds, (int, float))
            or isinstance(timeout_seconds, bool)
            or not math.isfinite(timeout_seconds)
            or timeout_seconds <= 0
        ):
            raise ValueError("timeout_seconds must be a finite positive number")
        if (
            not isinstance(total_timeout_seconds, (int, float))
            or isinstance(total_timeout_seconds, bool)
            or not math.isfinite(total_timeout_seconds)
            or total_timeout_seconds <= 0
        ):
            raise ValueError("total_timeout_seconds must be a finite positive number")
        if fast_probe_timeout_seconds is not None and (
            not isinstance(fast_probe_timeout_seconds, (int, float))
            or isinstance(fast_probe_timeout_seconds, bool)
            or not math.isfinite(fast_probe_timeout_seconds)
            or fast_probe_timeout_seconds <= 0
        ):
            raise ValueError("fast_probe_timeout_seconds must be a finite positive number or None")
        if not isinstance(allow_unsandboxed, bool):
            raise TypeError("allow_unsandboxed must be a bool")
        for field_name, field_value in (
            ("memory_max_bytes", memory_max_bytes),
            ("max_output_bytes", max_output_bytes),
            ("max_olean_bytes", max_olean_bytes),
            ("max_artifact_olean_bytes", max_artifact_olean_bytes),
            ("max_tmpfs_bytes", max_tmpfs_bytes),
            ("max_pids", max_pids),
            ("checker_max_heartbeats", checker_max_heartbeats),
            ("max_closure_nodes", max_closure_nodes),
            ("max_closure_olean_bytes", max_closure_olean_bytes),
        ):
            if (
                isinstance(field_value, bool)
                or not isinstance(field_value, int)
                or field_value <= 0
            ):
                raise ValueError(f"{field_name} must be a positive integer")
        self._lean_binary = lean_binary
        self._mathlib_root = mathlib_root
        self._timeout_seconds = float(timeout_seconds)
        self._total_timeout_seconds = float(total_timeout_seconds)
        self._fast_probe_timeout_seconds = (
            float(fast_probe_timeout_seconds) if fast_probe_timeout_seconds is not None else None
        )
        self._allow_unsandboxed = allow_unsandboxed
        self._memory_max_bytes = memory_max_bytes
        self._max_output_bytes = max_output_bytes
        self._max_olean_bytes = max_olean_bytes
        self._max_artifact_olean_bytes = max_artifact_olean_bytes
        self._max_tmpfs_bytes = max_tmpfs_bytes
        self._max_pids = max_pids
        self._checker_max_heartbeats = checker_max_heartbeats
        self._max_closure_nodes = max_closure_nodes
        self._max_closure_olean_bytes = max_closure_olean_bytes
        self._cgroup_root = (
            cgroup_root if cgroup_root is not None else resolve_default_cgroup_root()
        )
        self._cache: PersistentVerificationCache | None = (
            PersistentVerificationCache(cache_dir, max_blob_store_bytes=max_blob_store_bytes)
            if cache_dir is not None
            else None
        )
        self._toolchain_info: _ToolchainInfo | None = None
        self._checker_finalizer: (
            weakref.finalize[[tempfile.TemporaryDirectory[str]], LeanVerifier] | None
        ) = None

    @property
    def cache(self) -> PersistentVerificationCache | None:
        """Return the configured persistent verification cache, if enabled."""
        return self._cache

    def close(self) -> None:
        """Release any temporary files created for the compiled kernel checker."""
        finalizer = self._checker_finalizer
        self._checker_finalizer = None
        self._toolchain_info = None
        if finalizer is not None:
            finalizer()

    def __enter__(self) -> LeanVerifier:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def local_lean_version(self) -> str:
        """Return the version string of the configured local `lean` binary."""
        return self._ensure_toolchain().version

    def verify_local(
        self,
        reference: ArtifactRef,
        contributions: ContributionSource,
        *,
        timeout_override: float | None = None,
    ) -> LocalArtifactCertificate:
        """Verify ONLY `reference` and its pinned closure (zero candidate proof search)."""
        lookup = _as_lookup(contributions)
        dependency_referenced = _collect_dependency_referenced_refs(lookup)
        effective_budget = (
            min(self._total_timeout_seconds, timeout_override)
            if timeout_override is not None
            else self._total_timeout_seconds
        )
        deadline = time.monotonic() + effective_budget
        with tempfile.TemporaryDirectory(prefix="discovery_net_verify_") as session_root:
            session_dir = Path(session_root)
            trusted_store_dir = session_dir / "trusted_oleans"
            trusted_store_dir.mkdir(parents=True, exist_ok=True)
            session = _VerificationSession(
                lookup=lookup,
                session_dir=session_dir,
                trusted_store_dir=trusted_store_dir,
                deadline=deadline,
                proofs_by_target={},
                refutations_by_target={},
                dependency_referenced_refs=dependency_referenced,
                verified_cache={},
                cert_cache={},
                timeout_override=timeout_override,
            )
            return self._certify_local_in_session(reference=reference, session=session)

    def verify(
        self,
        reference: ArtifactRef,
        contributions: ContributionSource,
        *,
        proof_hints: Mapping[ArtifactRef, ArtifactRef] | None = None,
    ) -> VerificationResult:
        """Verify one Lean contribution and resolve assumptions via O(V + E) LFP."""
        lookup = _as_lookup(contributions)
        proofs_by_target, refutations_by_target, dependency_referenced = _index_graph_relations(
            lookup
        )
        deadline = time.monotonic() + self._total_timeout_seconds
        with tempfile.TemporaryDirectory(prefix="discovery_net_verify_") as session_root:
            session_dir = Path(session_root)
            trusted_store_dir = session_dir / "trusted_oleans"
            trusted_store_dir.mkdir(parents=True, exist_ok=True)
            session = _VerificationSession(
                lookup=lookup,
                session_dir=session_dir,
                trusted_store_dir=trusted_store_dir,
                deadline=deadline,
                proofs_by_target=proofs_by_target,
                refutations_by_target=refutations_by_target,
                dependency_referenced_refs=dependency_referenced,
                verified_cache={},
                cert_cache={},
            )
            root_cert = self._certify_local_in_session(reference=reference, session=session)
            if root_cert.local_status is not LocalStatus.LOCALLY_VALID:
                return evaluate_certificates(reference, session.cert_cache)

            seed_targets: list[ArtifactRef] = []
            if root_cert.role is LeanRole.STATEMENT:
                seed_targets.append(reference)
            seed_targets.extend(root_cert.transitive_assumptions)
            if not seed_targets:
                return evaluate_certificates(reference, session.cert_cache)

            self._resolve_candidates_tiered(
                seed_targets=tuple(seed_targets),
                session=session,
                proof_hints=proof_hints,
            )
            return evaluate_certificates(reference, session.cert_cache)

    def _certify_local_in_session(
        self,
        *,
        reference: ArtifactRef,
        session: _VerificationSession,
        force_retry: bool = False,
    ) -> LocalArtifactCertificate:
        if not force_retry:
            cached_cert = session.cert_cache.get(reference)
            if cached_cert is not None:
                return cached_cert

        contribution = session.lookup.get(reference)
        if contribution is None:
            missing = LocalArtifactCertificate(
                artifact_ref=reference,
                local_status=LocalStatus.FAILED,
                reason=f"artifact '{reference}' was not found",
            )
            session.cert_cache[reference] = missing
            return missing
        if contribution.lean is None:
            non_lean = LocalArtifactCertificate(
                artifact_ref=reference,
                local_status=LocalStatus.FAILED,
                contribution_kind=contribution.kind,
                reason=f"artifact '{reference}' does not declare a LeanSpec",
            )
            session.cert_cache[reference] = non_lean
            return non_lean
        spec = contribution.lean

        try:
            node = self._compile_and_verify_node(
                reference=reference,
                session=session,
                stack=frozenset(),
            )
        except _VerificationFailure as error:
            failed = LocalArtifactCertificate(
                artifact_ref=reference,
                local_status=LocalStatus.FAILED,
                contribution_kind=contribution.kind,
                role=spec.role,
                declaration=spec.declaration,
                target=spec.target,
                reason=str(error),
            )
            session.cert_cache[reference] = failed
            return failed
        except _UnverifiableError as error:
            kind = error.failure_kind
            if _BUDGET_EXHAUSTED_MARKER in str(error):
                kind = FailureKind.BUDGET_EXHAUSTED
            elif kind is FailureKind.OPERATIONAL_ERROR and "timed out" in str(error).lower():
                kind = FailureKind.TIMEOUT
            unverifiable = LocalArtifactCertificate(
                artifact_ref=reference,
                local_status=LocalStatus.UNVERIFIABLE,
                contribution_kind=contribution.kind,
                role=spec.role,
                declaration=spec.declaration,
                target=spec.target,
                reason=str(error),
                failure_kind=kind,
            )
            session.cert_cache[reference] = unverifiable
            return unverifiable
        except Exception as error:
            unverifiable = LocalArtifactCertificate(
                artifact_ref=reference,
                local_status=LocalStatus.UNVERIFIABLE,
                contribution_kind=contribution.kind,
                role=spec.role,
                declaration=spec.declaration,
                target=spec.target,
                reason=f"unexpected verifier error: {error}",
                failure_kind=FailureKind.OPERATIONAL_ERROR,
            )
            session.cert_cache[reference] = unverifiable
            return unverifiable

        cert = LocalArtifactCertificate(
            artifact_ref=reference,
            local_status=LocalStatus.LOCALLY_VALID,
            contribution_kind=contribution.kind,
            role=node.role,
            declaration=node.declaration,
            target=spec.target,
            axioms=node.axioms,
            transitive_assumptions=node.transitive_assumptions,
            env_key=node.env_key,
        )
        session.cert_cache[reference] = cert
        return cert

    def _resolve_candidates_tiered(
        self,
        *,
        seed_targets: tuple[ArtifactRef, ...],
        session: _VerificationSession,
        proof_hints: Mapping[ArtifactRef, ArtifactRef] | None,
    ) -> None:
        """Schedule candidate proofs/refutations: Hints -> Fast-probe -> Full timeout."""
        # Discover all candidate proofs and refutations reachable from seed targets iteratively.
        discovered_targets: set[ArtifactRef] = set()
        target_queue: deque[ArtifactRef] = deque()
        for target in seed_targets:
            if target not in discovered_targets:
                discovered_targets.add(target)
                target_queue.append(target)

        ordered_refutations: list[ArtifactRef] = []
        ordered_proofs: list[ArtifactRef] = []
        seen_candidates: set[ArtifactRef] = set()
        hinted_proofs: list[ArtifactRef] = []
        hinted_set: set[ArtifactRef] = set()

        while target_queue:
            target = target_queue.popleft()
            target_contrib = session.lookup.get(target)
            if (
                target_contrib is not None
                and target_contrib.lean is not None
                and target not in session.cert_cache
            ):
                session.cert_cache[target] = LocalArtifactCertificate(
                    artifact_ref=target,
                    local_status=LocalStatus.LOCALLY_VALID,
                    contribution_kind=target_contrib.kind,
                    role=target_contrib.lean.role,
                    declaration=target_contrib.lean.declaration,
                    target=target_contrib.lean.target,
                    transitive_assumptions=target_contrib.lean.assumptions,
                )
            if proof_hints is not None and target in proof_hints:
                hint_ref = proof_hints[target]
                if hint_ref not in hinted_set:
                    hinted_set.add(hint_ref)
                    hinted_proofs.append(hint_ref)
                    seen_candidates.add(hint_ref)
                    _enqueue_candidate_assumptions(
                        hint_ref, session.lookup, discovered_targets, target_queue
                    )
            for ref_cand in session.refutations_by_target.get(target, ()):
                if ref_cand not in seen_candidates:
                    seen_candidates.add(ref_cand)
                    ordered_refutations.append(ref_cand)
                    _enqueue_candidate_assumptions(
                        ref_cand, session.lookup, discovered_targets, target_queue
                    )
            is_axiom = target_contrib is not None and target_contrib.kind is ContributionKind.AXIOM
            if not is_axiom:
                for proof_cand in session.proofs_by_target.get(target, ()):
                    if proof_cand not in seen_candidates:
                        seen_candidates.add(proof_cand)
                        ordered_proofs.append(proof_cand)
                        _enqueue_candidate_assumptions(
                            proof_cand, session.lookup, discovered_targets, target_queue
                        )

        # Tier 0: Explicit proof hints with full timeout.
        for cand_ref in hinted_proofs:
            if time.monotonic() >= session.deadline:
                return
            self._certify_local_in_session(reference=cand_ref, session=session)

        # Tier 1: Fast-probe pass across refutations and proofs so cheap witnesses
        # clear before slow spam consumes the overall budget.
        use_fast_probe = (
            self._fast_probe_timeout_seconds is not None
            and self._fast_probe_timeout_seconds < self._timeout_seconds
        )
        slow_candidates: list[ArtifactRef] = []
        tier1_order = (*ordered_refutations, *ordered_proofs)

        prev_override = session.timeout_override
        try:
            if use_fast_probe:
                session.timeout_override = self._fast_probe_timeout_seconds
            for cand_ref in tier1_order:
                if time.monotonic() >= session.deadline:
                    return
                cert = self._certify_local_in_session(reference=cand_ref, session=session)
                if cert.failure_kind is FailureKind.BUDGET_EXHAUSTED:
                    return
                if use_fast_probe and cert.failure_kind is FailureKind.TIMEOUT:
                    slow_candidates.append(cand_ref)

            if not use_fast_probe or not slow_candidates:
                return

            # Tier 2: Full-timeout escalation only for candidates whose target is not yet settled.
            session.timeout_override = prev_override
            lfp_after_t1 = compute_lfp_state(session.cert_cache)
            for cand_ref in slow_candidates:
                if time.monotonic() >= session.deadline:
                    return
                cand_contrib = session.lookup.get(cand_ref)
                if cand_contrib is None or cand_contrib.lean is None:
                    continue
                cand_target = cand_contrib.lean.target
                if (
                    cand_contrib.lean.role is LeanRole.PROOF
                    and cand_target is not None
                    and cand_target in lfp_after_t1.discharged_statements
                ):
                    continue
                cert = self._certify_local_in_session(
                    reference=cand_ref,
                    session=session,
                    force_retry=True,
                )
                if cert.failure_kind is FailureKind.BUDGET_EXHAUSTED:
                    return
                if cert.local_status is LocalStatus.LOCALLY_VALID:
                    lfp_after_t1 = compute_lfp_state(session.cert_cache)
        finally:
            session.timeout_override = prev_override

    def _compile_and_verify_node(
        self,
        *,
        reference: ArtifactRef,
        session: _VerificationSession,
        stack: frozenset[ArtifactRef],
        require_oleans: bool = False,
    ) -> _VerifiedNode:
        cached = session.verified_cache.get(reference)
        if cached is not None and (not require_oleans or bool(cached.self_oleans)):
            return cached

        if reference in stack:
            raise _VerificationFailure(f"cyclic Lean reference involving '{reference}'")

        contribution = session.lookup.get(reference)
        if contribution is None:
            raise _VerificationFailure(f"missing referenced artifact '{reference}'")
        if contribution.lean is None:
            raise _VerificationFailure(f"referenced artifact '{reference}' is not a Lean artifact")
        spec = contribution.lean

        toolchain = self._ensure_toolchain(deadline=session.deadline)
        _require_matching_toolchain(spec.toolchain, toolchain.version)

        # Single-pass iterative topological sort + closure invariant enforcement (O(V + E),
        # immune to Python RecursionError on deep chains and bounded by max_closure_nodes).
        closure_order = self._plan_closure_order(
            reference,
            session.lookup,
            expected_toolchain=spec.toolchain,
            mathlib=toolchain.mathlib,
            outer_stack=stack,
        )

        # Verify every node in topological order (leaves first, root last).
        for idx, node_ref in enumerate(closure_order):
            is_root = idx == len(closure_order) - 1
            need_oleans = require_oleans or not is_root
            existing = session.verified_cache.get(node_ref)
            if existing is not None and (not need_oleans or bool(existing.self_oleans)):
                continue
            self._verify_single_node(
                reference=node_ref,
                session=session,
                toolchain=toolchain,
                outer_stack=stack | {reference},
                need_oleans=need_oleans,
            )

        return session.verified_cache[reference]

    def _verify_single_node(
        self,
        *,
        reference: ArtifactRef,
        session: _VerificationSession,
        toolchain: _ToolchainInfo,
        outer_stack: frozenset[ArtifactRef],
        need_oleans: bool,
    ) -> _VerifiedNode:
        contribution = session.lookup.get(reference)
        assert contribution is not None and contribution.lean is not None
        spec = contribution.lean

        dep_nodes = [session.verified_cache[dep_ref] for dep_ref in spec.dependencies]
        assumption_nodes = [session.verified_cache[a_ref] for a_ref in spec.assumptions]

        # Verify target statement independently (if present) with full `.olean` materialization.
        target_node: _VerifiedNode | None = None
        if spec.target is not None:
            target_contrib = session.lookup.get(spec.target)
            if target_contrib is None:
                raise _VerificationFailure(f"missing target '{spec.target}'")
            if target_contrib.lean is None or target_contrib.lean.role is not LeanRole.STATEMENT:
                raise _VerificationFailure(
                    f"target '{spec.target}' must be a Lean statement artifact"
                )
            if target_contrib.lean.toolchain != spec.toolchain:
                raise _VerificationFailure(
                    f"toolchain mismatch between '{reference}' and target '{spec.target}'"
                )
            target_node = self._compile_and_verify_node(
                reference=spec.target,
                session=session,
                stack=outer_stack | {reference},
                require_oleans=True,
            )

        # Collect ordered upstream .olean files (deps first, then sealed assumptions)
        dep_oleans = _collect_upstream_oleans(dep_nodes, assumption_nodes)
        upstream_bytes = sum(entry.total_bytes() for entry in dep_oleans)
        if target_node is not None:
            upstream_bytes += sum(entry.total_bytes() for entry in target_node.dep_oleans)
            upstream_bytes += sum(entry.total_bytes() for entry in target_node.self_oleans)
        if upstream_bytes > self._max_closure_olean_bytes:
            raise _UnverifiableError(
                f"upstream .olean closure for '{reference}' ({upstream_bytes} bytes) "
                f"exceeds limit ({self._max_closure_olean_bytes} bytes)",
                failure_kind=FailureKind.CLOSURE_LIMIT,
            )

        # Track transitive assumptions & allowed assumption declaration names
        transitive_assumptions_set: set[ArtifactRef] = set(spec.assumptions)
        assumption_decl_names: set[str] = set()
        upstream_env_keys: list[str] = []
        for dep_node in dep_nodes:
            transitive_assumptions_set.update(dep_node.transitive_assumptions)
            assumption_decl_names.update(dep_node.assumption_decl_names)
            if dep_node.env_key is not None:
                upstream_env_keys.append(dep_node.env_key)
        for assumption_node in assumption_nodes:
            transitive_assumptions_set.update(assumption_node.transitive_assumptions)
            assumption_decl_names.update(assumption_node.assumption_decl_names)
            if assumption_node.declaration is not None:
                assumption_decl_names.add(assumption_node.declaration)
            if assumption_node.env_key is not None:
                upstream_env_keys.append(assumption_node.env_key)
        if target_node is not None and target_node.env_key is not None:
            upstream_env_keys.append(f"target:{target_node.env_key}")

        env_key = compute_env_key(
            artifact_ref=reference,
            lean_version=toolchain.version,
            lean_cli_flags=_LEAN_COMPILE_CLI_FLAGS,
            mathlib_fingerprint=toolchain.mathlib_fingerprint,
            checker_source_sha256=toolchain.checker_source_sha256,
            upstream_env_keys=tuple(upstream_env_keys),
        )
        effective_timeout = (
            session.timeout_override
            if session.timeout_override is not None
            else self._timeout_seconds
        )
        policy_hash = compute_resource_policy_hash(
            timeout_seconds=effective_timeout,
            memory_max_bytes=self._memory_max_bytes,
            max_output_bytes=self._max_output_bytes,
            max_olean_bytes=self._max_olean_bytes,
            max_artifact_olean_bytes=self._max_artifact_olean_bytes,
            max_closure_nodes=self._max_closure_nodes,
            max_closure_olean_bytes=self._max_closure_olean_bytes,
            checker_max_heartbeats=self._checker_max_heartbeats,
        )

        # Persistent cache lookup (if enabled)
        if self._cache is not None:
            cached_node = self._try_load_from_persistent_cache(
                env_key=env_key,
                policy_hash=policy_hash,
                spec=spec,
                dep_oleans=dep_oleans,
                transitive_assumptions=tuple(sorted(transitive_assumptions_set)),
                assumption_decl_names=frozenset(assumption_decl_names),
                need_oleans=need_oleans,
            )
            if cached_node is not None:
                session.verified_cache[reference] = cached_node
                return cached_node

        # Cache miss: compile and kernel-check this artifact cleanly.
        try:
            node = self._compile_and_check_uncached(
                reference=reference,
                contribution=contribution,
                dep_oleans=dep_oleans,
                target_node=target_node,
                transitive_assumptions=tuple(sorted(transitive_assumptions_set)),
                assumption_decl_names=frozenset(assumption_decl_names),
                env_key=env_key,
                toolchain=toolchain,
                session=session,
            )
        except _VerificationFailure as error:
            if self._cache is not None:
                with self._cache.single_flight_lock(env_key):
                    self._cache.put_certificate(
                        env_key=env_key,
                        certificate=LocalArtifactCertificate(
                            artifact_ref=reference,
                            local_status=LocalStatus.FAILED,
                            contribution_kind=contribution.kind,
                            role=spec.role,
                            declaration=spec.declaration,
                            target=spec.target,
                            reason=str(error),
                            env_key=env_key,
                        ),
                    )
            raise
        except _UnverifiableError as error:
            if self._cache is not None:
                with self._cache.single_flight_lock(env_key):
                    self._cache.put_negative(
                        env_key=env_key,
                        resource_policy_hash=policy_hash,
                        artifact_ref=reference,
                        contribution_kind=contribution.kind,
                        role=spec.role,
                        declaration=spec.declaration,
                        target=spec.target,
                        failure_kind=error.failure_kind,
                        reason=str(error),
                    )
            raise

        if self._cache is not None:
            retain_blobs = (
                spec.role in {LeanRole.CONTEXT, LeanRole.STATEMENT}
                or reference in session.dependency_referenced_refs
            )
            pinned = spec.role in {LeanRole.CONTEXT, LeanRole.STATEMENT}
            self._store_node_in_persistent_cache(
                reference=reference,
                contribution=contribution,
                node=node,
                env_key=env_key,
                retain_blobs=retain_blobs,
                pinned=pinned,
            )

        session.verified_cache[reference] = node
        return node

    def _try_load_from_persistent_cache(
        self,
        *,
        env_key: str,
        policy_hash: str,
        spec: object,
        dep_oleans: tuple[_OleanEntry, ...],
        transitive_assumptions: tuple[ArtifactRef, ...],
        assumption_decl_names: frozenset[str],
        need_oleans: bool,
    ) -> _VerifiedNode | None:
        assert self._cache is not None
        del spec
        record = self._cache.get_certificate(env_key)
        if record is not None:
            cert = record.certificate
            if cert.local_status is LocalStatus.FAILED:
                raise _VerificationFailure(cert.reason or "cached verification failure")
            if cert.local_status is LocalStatus.LOCALLY_VALID and cert.role is not None:
                if not need_oleans:
                    return _VerifiedNode(
                        role=cert.role,
                        declaration=cert.declaration,
                        self_oleans=(),
                        dep_oleans=dep_oleans,
                        sealed_entrypoint_olean=None,
                        axioms=cert.axioms,
                        transitive_assumptions=transitive_assumptions,
                        assumption_decl_names=assumption_decl_names,
                        env_key=env_key,
                    )
                hydrated_self = self._hydrate_cached_oleans(record.self_oleans)
                if hydrated_self is None:
                    return None
                hydrated_sealed: _OleanEntry | None = None
                if cert.role is LeanRole.STATEMENT:
                    if record.sealed_entrypoint_olean is None:
                        return None
                    sealed_list = self._hydrate_cached_oleans((record.sealed_entrypoint_olean,))
                    if sealed_list is None:
                        return None
                    hydrated_sealed = sealed_list[0]
                return _VerifiedNode(
                    role=cert.role,
                    declaration=cert.declaration,
                    self_oleans=hydrated_self,
                    dep_oleans=dep_oleans,
                    sealed_entrypoint_olean=hydrated_sealed,
                    axioms=cert.axioms,
                    transitive_assumptions=transitive_assumptions,
                    assumption_decl_names=assumption_decl_names,
                    env_key=env_key,
                )

        neg = self._cache.get_negative(env_key=env_key, resource_policy_hash=policy_hash)
        if neg is not None:
            raise _UnverifiableError(
                neg.reason or "cached resource limit failure",
                failure_kind=neg.failure_kind or FailureKind.OPERATIONAL_ERROR,
            )
        return None

    def _hydrate_cached_oleans(
        self,
        entries: tuple[CachedOleanFile, ...],
    ) -> tuple[_OleanEntry, ...] | None:
        assert self._cache is not None
        if not entries:
            return None
        hydrated: list[_OleanEntry] = []
        for item in entries:
            blob_path = self._cache.get_verified_blob(item.sha256, max_bytes=self._max_olean_bytes)
            if blob_path is None:
                return None
            sidecars: list[tuple[str, Path, str]] = []
            sidecar_sizes: list[int] = []
            for suffix, side_sha, side_size in item.sidecars:
                side_path = self._cache.get_verified_blob(side_sha, max_bytes=self._max_olean_bytes)
                if side_path is None:
                    return None
                sidecars.append((suffix, side_path, side_sha))
                sidecar_sizes.append(side_size)
            hydrated.append(
                _OleanEntry(
                    module=item.module,
                    path=blob_path,
                    sha256=item.sha256,
                    sidecars=tuple(sidecars),
                    size_bytes=item.size_bytes,
                    sidecar_sizes=tuple(sidecar_sizes),
                )
            )
        return tuple(hydrated)

    def _store_node_in_persistent_cache(
        self,
        *,
        reference: ArtifactRef,
        contribution: Contribution,
        node: _VerifiedNode,
        env_key: str,
        retain_blobs: bool,
        pinned: bool,
    ) -> None:
        assert self._cache is not None and contribution.lean is not None
        spec = contribution.lean
        with self._cache.single_flight_lock(env_key):
            cached_self: list[CachedOleanFile] = []
            cached_sealed: CachedOleanFile | None = None
            if retain_blobs:
                for entry in node.self_oleans:
                    self._cache.put_blob(
                        entry.path,
                        sha256=entry.sha256,
                        size_bytes=entry.size_bytes,
                        pinned=pinned,
                    )
                    side_manifest: list[tuple[str, str, int]] = []
                    for idx, (suffix, side_path, side_sha) in enumerate(entry.sidecars):
                        side_size = (
                            entry.sidecar_sizes[idx]
                            if idx < len(entry.sidecar_sizes)
                            else side_path.stat().st_size
                        )
                        self._cache.put_blob(
                            side_path,
                            sha256=side_sha,
                            size_bytes=side_size,
                            pinned=pinned,
                        )
                        side_manifest.append((suffix, side_sha, side_size))
                    cached_self.append(
                        CachedOleanFile(
                            module=entry.module,
                            sha256=entry.sha256,
                            size_bytes=entry.size_bytes,
                            sidecars=tuple(side_manifest),
                        )
                    )
                if node.sealed_entrypoint_olean is not None:
                    sealed = node.sealed_entrypoint_olean
                    self._cache.put_blob(
                        sealed.path,
                        sha256=sealed.sha256,
                        size_bytes=sealed.size_bytes,
                        pinned=True,
                    )
                    cached_sealed = CachedOleanFile(
                        module=sealed.module,
                        sha256=sealed.sha256,
                        size_bytes=sealed.size_bytes,
                    )

            self._cache.put_certificate(
                env_key=env_key,
                certificate=LocalArtifactCertificate(
                    artifact_ref=reference,
                    local_status=LocalStatus.LOCALLY_VALID,
                    contribution_kind=contribution.kind,
                    role=node.role,
                    declaration=node.declaration,
                    target=spec.target,
                    axioms=node.axioms,
                    transitive_assumptions=node.transitive_assumptions,
                    env_key=env_key,
                ),
                self_oleans=tuple(cached_self),
                sealed_entrypoint_olean=cached_sealed,
            )

    def _compile_and_check_uncached(
        self,
        *,
        reference: ArtifactRef,
        contribution: Contribution,
        dep_oleans: tuple[_OleanEntry, ...],
        target_node: _VerifiedNode | None,
        transitive_assumptions: tuple[ArtifactRef, ...],
        assumption_decl_names: frozenset[str],
        env_key: str,
        toolchain: _ToolchainInfo,
        session: _VerificationSession,
    ) -> _VerifiedNode:
        assert contribution.lean is not None
        spec = contribution.lean
        slot_name = f"artifact_{len(session.verified_cache)}_{_safe_dir_label(reference)}"
        trusted_artifact_dir = session.trusted_store_dir / slot_name
        trusted_artifact_dir.mkdir(parents=True, exist_ok=True)
        self_oleans = self._compile_artifact_files(
            contribution=contribution,
            dep_oleans=dep_oleans,
            trusted_out_dir=trusted_artifact_dir / "compiled",
            toolchain=toolchain,
            deadline=session.deadline,
            timeout_override=session.timeout_override,
        )

        # Verify SHA-256 integrity of every upstream/target .olean before running trusted checker
        all_checked_entries: list[_OleanEntry] = [*dep_oleans, *self_oleans]
        if target_node is not None:
            all_checked_entries.extend(target_node.dep_oleans)
            all_checked_entries.extend(target_node.self_oleans)
        _verify_olean_digests(all_checked_entries)

        # Run trusted kernel checker inside the OS sandbox (never writing into trusted_store_dir)
        checker_work_dir = session.session_dir / f"check_{slot_name}"
        checker_work_dir.mkdir(parents=True, exist_ok=True)
        ro_paths_list: list[Path] = [session.trusted_store_dir]
        if self._cache is not None:
            ro_paths_list.append(self._cache.root_dir / "blobs")
        checker_ro_paths = tuple(ro_paths_list)

        if spec.role is LeanRole.CONTEXT:
            response = self._run_checker(
                toolchain=toolchain,
                work_dir=checker_work_dir,
                ro_paths=checker_ro_paths,
                deadline=session.deadline,
                timeout_override=session.timeout_override,
                payload={
                    "command": "verify_context",
                    "sysroot": str(toolchain.sysroot),
                    "dep_oleans": [entry.to_json() for entry in dep_oleans],
                    "self_oleans": [entry.to_json() for entry in self_oleans],
                    "allowed_assumptions": sorted(assumption_decl_names),
                },
            )
            return _VerifiedNode(
                role=spec.role,
                declaration=None,
                self_oleans=self_oleans,
                dep_oleans=dep_oleans,
                sealed_entrypoint_olean=None,
                axioms=_extract_axioms(response),
                transitive_assumptions=transitive_assumptions,
                assumption_decl_names=assumption_decl_names,
                env_key=env_key,
            )

        if spec.role is LeanRole.STATEMENT:
            assert spec.declaration is not None
            helper_oleans = self_oleans[:-1]
            entrypoint_olean = self_oleans[-1]
            sealed_staging_root = checker_work_dir / "sealed_staging"
            sealed_staging_out = sealed_staging_root / Path(spec.entrypoint).with_suffix(".olean")
            sealed_staging_out.parent.mkdir(parents=True, exist_ok=True)
            verified_deps_dir = checker_work_dir / "verified_deps_for_seal"
            _materialize_oleans(verified_deps_dir, (*dep_oleans, *helper_oleans))
            response = self._run_checker(
                toolchain=toolchain,
                work_dir=checker_work_dir,
                ro_paths=checker_ro_paths,
                deadline=session.deadline,
                timeout_override=session.timeout_override,
                payload={
                    "command": "verify_and_seal_statement",
                    "sysroot": str(toolchain.sysroot),
                    "dep_oleans": [entry.to_json() for entry in dep_oleans],
                    "helper_oleans": [entry.to_json() for entry in helper_oleans],
                    "entrypoint_olean": entrypoint_olean.to_json(),
                    "declaration": spec.declaration,
                    "sealed_out_path": str(sealed_staging_out),
                    "verified_olean_dirs": [str(verified_deps_dir)],
                    "allowed_assumptions": sorted(assumption_decl_names),
                },
            )
            sealed_root = trusted_artifact_dir / "sealed"
            sealed_out = sealed_root / Path(spec.entrypoint).with_suffix(".olean")
            sealed_sha256, sealed_size = self._copy_untrusted_olean(
                sealed_staging_out,
                sealed_out,
                root_dir=sealed_staging_root,
                rel_path=spec.entrypoint,
                require_olean_magic=True,
                remaining_artifact_bytes=self._max_olean_bytes,
            )
            return _VerifiedNode(
                role=spec.role,
                declaration=spec.declaration,
                self_oleans=self_oleans,
                dep_oleans=dep_oleans,
                sealed_entrypoint_olean=_OleanEntry(
                    module=entrypoint_olean.module,
                    path=sealed_out,
                    sha256=sealed_sha256,
                    size_bytes=sealed_size,
                ),
                axioms=_extract_axioms(response),
                transitive_assumptions=transitive_assumptions,
                assumption_decl_names=assumption_decl_names,
                env_key=env_key,
            )

        assert spec.declaration is not None
        if spec.role is LeanRole.REFUTATION:
            mode = "refutes"
        elif spec.target is not None:
            mode = "proves"
        else:
            mode = "standalone"
        request: dict[str, object] = {
            "command": "verify_proof",
            "sysroot": str(toolchain.sysroot),
            "dep_oleans": [entry.to_json() for entry in dep_oleans],
            "self_oleans": [entry.to_json() for entry in self_oleans],
            "declaration": spec.declaration,
            "mode": mode,
            "allowed_assumptions": sorted(assumption_decl_names),
        }
        if target_node is not None:
            assert target_node.declaration is not None
            request["target"] = {
                "dep_oleans": [entry.to_json() for entry in target_node.dep_oleans],
                "self_oleans": [entry.to_json() for entry in target_node.self_oleans],
                "declaration": target_node.declaration,
            }
        response = self._run_checker(
            toolchain=toolchain,
            work_dir=checker_work_dir,
            ro_paths=checker_ro_paths,
            deadline=session.deadline,
            timeout_override=session.timeout_override,
            payload=request,
        )
        return _VerifiedNode(
            role=spec.role,
            declaration=spec.declaration,
            self_oleans=self_oleans,
            dep_oleans=dep_oleans,
            sealed_entrypoint_olean=None,
            axioms=_extract_axioms(response),
            transitive_assumptions=transitive_assumptions,
            assumption_decl_names=assumption_decl_names,
            env_key=env_key,
        )

    def _plan_closure_order(
        self,
        root_ref: ArtifactRef,
        lookup: ContributionLookup,
        *,
        expected_toolchain: str,
        mathlib: MathlibInstallation | None,
        outer_stack: frozenset[ArtifactRef],
    ) -> tuple[ArtifactRef, ...]:
        """Iteratively validate closure invariants and return topological build order."""
        state: dict[ArtifactRef, int] = {}  # 0=unseen, 1=on-stack, 2=done
        seen_paths: dict[str, tuple[ArtifactRef, str]] = {}
        order: list[ArtifactRef] = []
        work_stack: list[tuple[ArtifactRef, bool]] = [(root_ref, False)]

        while work_stack:
            ref, expanded = work_stack.pop()
            if expanded:
                state[ref] = 2
                order.append(ref)
                continue

            cur_state = state.get(ref, 0)
            if cur_state == 2:
                continue
            if cur_state == 1 or ref in outer_stack:
                raise _VerificationFailure(f"cyclic Lean dependency involving '{ref}'")

            if len(state) >= self._max_closure_nodes:
                raise _UnverifiableError(
                    f"Lean dependency closure exceeded maximum node count "
                    f"({self._max_closure_nodes})",
                    failure_kind=FailureKind.CLOSURE_LIMIT,
                )

            contribution = lookup.get(ref)
            if contribution is None:
                raise _VerificationFailure(f"missing referenced artifact '{ref}'")
            if contribution.lean is None:
                raise _VerificationFailure(f"referenced artifact '{ref}' has no LeanSpec")
            spec = contribution.lean
            if spec.toolchain != expected_toolchain:
                raise _VerificationFailure(
                    f"toolchain mismatch: '{ref}' pins '{spec.toolchain}', "
                    f"expected '{expected_toolchain}'"
                )

            for source_file in contribution.files:
                if not source_file.path.endswith(".lean"):
                    continue
                try:
                    validate_lean_module_path(source_file.path)
                except ValueError as error:
                    raise _VerificationFailure(str(error)) from error
                if mathlib is not None:
                    root = _path_to_module(source_file.path).partition(".")[0]
                    if root.casefold() in mathlib.reserved_roots:
                        raise _VerificationFailure(
                            f"'{source_file.path}' shadows a trusted Mathlib package"
                        )
                folded = source_file.path.casefold()
                previous = seen_paths.get(folded)
                if previous is not None and previous[0] != ref:
                    raise _VerificationFailure(
                        f"Lean module path collision on '{source_file.path}' "
                        f"between '{previous[0]}' and '{ref}'"
                    )
                seen_paths[folded] = (ref, source_file.path)

            for dep_ref in spec.dependencies:
                dep_contrib = lookup.get(dep_ref)
                if dep_contrib is None:
                    raise _VerificationFailure(f"missing dependency '{dep_ref}'")
                if (
                    dep_contrib.lean is None
                    or dep_contrib.lean.role not in _ALLOWED_DEPENDENCY_ROLES
                ):
                    raise _VerificationFailure(
                        f"dependency '{dep_ref}' must be a Lean context or proof artifact"
                    )
            for assumed_ref in spec.assumptions:
                assumed_contrib = lookup.get(assumed_ref)
                if assumed_contrib is None:
                    raise _VerificationFailure(f"missing assumption '{assumed_ref}'")
                if (
                    assumed_contrib.lean is None
                    or assumed_contrib.lean.role is not LeanRole.STATEMENT
                ):
                    raise _VerificationFailure(
                        f"assumption '{assumed_ref}' must be a Lean statement artifact"
                    )

            state[ref] = 1
            work_stack.append((ref, True))
            upstreams = (*spec.dependencies, *spec.assumptions)
            for upstream_ref in reversed(upstreams):
                up_state = state.get(upstream_ref, 0)
                if up_state == 1 or upstream_ref in outer_stack:
                    raise _VerificationFailure(f"cyclic Lean dependency involving '{upstream_ref}'")
                if up_state == 0:
                    work_stack.append((upstream_ref, False))

        return tuple(order)

    def _compile_artifact_files(
        self,
        *,
        contribution: Contribution,
        dep_oleans: tuple[_OleanEntry, ...],
        trusted_out_dir: Path,
        toolchain: _ToolchainInfo,
        deadline: float,
        timeout_override: float | None = None,
    ) -> tuple[_OleanEntry, ...]:
        assert contribution.lean is not None
        lean_files = tuple(f for f in contribution.files if f.path.endswith(".lean"))
        ordered_paths = _order_artifact_lean_files(
            lean_files=lean_files,
            entrypoint=contribution.lean.entrypoint,
        )

        # Throwaway directory completely separate from session_dir & trusted_store_dir.
        # Keep both read-only source files (`ro_src`) and dependencies (`ro_deps`) outside `work`.
        with tempfile.TemporaryDirectory(prefix="discovery_net_untrusted_") as untrusted_root:
            compile_root = Path(untrusted_root).resolve()
            ro_deps_dir = compile_root / "ro_deps"
            ro_src_dir = compile_root / "ro_src"
            work_dir = compile_root / "work"
            out_dir = work_dir / "out"
            home_dir = work_dir / "home"
            tmp_dir = work_dir / "tmp"
            ro_deps_dir.mkdir(parents=True, exist_ok=True)
            ro_src_dir.mkdir(parents=True, exist_ok=True)
            out_dir.mkdir(parents=True, exist_ok=True)
            home_dir.mkdir(parents=True, exist_ok=True)
            tmp_dir.mkdir(parents=True, exist_ok=True)

            for source_file in lean_files:
                destination = ro_src_dir / source_file.path
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_text(source_file.content, encoding="utf-8")

            _materialize_oleans(ro_deps_dir, dep_oleans)
            _set_tree_readonly(ro_deps_dir)
            _set_tree_readonly(ro_src_dir)
            try:
                compiled: list[_OleanEntry] = []
                remaining_artifact_bytes = self._max_artifact_olean_bytes
                search_dirs = (toolchain.libdir, *toolchain.library_paths, ro_deps_dir, out_dir)
                clean_env = _clean_subprocess_env(
                    lean_path=os.pathsep.join(map(str, search_dirs)),
                    home_dir=home_dir,
                    tmp_dir=tmp_dir,
                )
                for rel_path in ordered_paths:
                    src_file = ro_src_dir / rel_path
                    out_olean = out_dir / Path(rel_path).with_suffix(".olean")
                    out_olean.parent.mkdir(parents=True, exist_ok=True)
                    raw_args = (
                        toolchain.lean_exe,
                        "--threads=1",
                        f"--root={ro_src_dir}",
                        "-D",
                        "autoImplicit=false",
                        "-D",
                        "relaxedAutoImplicit=false",
                        "-o",
                        str(out_olean),
                        str(src_file),
                    )
                    sandboxed_args = _wrap_with_os_sandbox(
                        raw_args,
                        writable_dir=work_dir,
                        ro_deps_dir=ro_deps_dir,
                        sysroot=toolchain.sysroot,
                        library_paths=toolchain.library_paths,
                        allow_unsandboxed=self._allow_unsandboxed,
                        extra_ro_paths=(ro_src_dir,),
                        exec_path=Path(toolchain.lean_exe),
                        tmpfs_size_bytes=self._max_tmpfs_bytes,
                        tmpfs_dirs=(home_dir, tmp_dir),
                    )
                    self._run_lean_process(
                        args=sandboxed_args,
                        cwd=ro_src_dir,
                        env=clean_env,
                        label=f"compiling '{rel_path}'",
                        deadline=deadline,
                        failure_is_unverifiable=False,
                        timeout_override=timeout_override,
                    )
                    trusted_olean = trusted_out_dir / Path(rel_path).with_suffix(".olean")
                    olean_sha256, olean_size = self._copy_untrusted_olean(
                        out_olean,
                        trusted_olean,
                        root_dir=out_dir,
                        rel_path=rel_path,
                        require_olean_magic=True,
                        remaining_artifact_bytes=remaining_artifact_bytes,
                    )
                    remaining_artifact_bytes -= olean_size
                    sidecars: list[tuple[str, Path, str]] = []
                    sidecar_sizes: list[int] = []
                    for suffix in _OLEAN_MODULE_SIDECAR_SUFFIXES:
                        out_sidecar = out_olean.with_name(out_olean.name + suffix)
                        if out_sidecar.exists() or out_sidecar.is_symlink():
                            trusted_sidecar = trusted_olean.with_name(trusted_olean.name + suffix)
                            sidecar_sha256, sidecar_size = self._copy_untrusted_olean(
                                out_sidecar,
                                trusted_sidecar,
                                root_dir=out_dir,
                                rel_path=f"{rel_path}{suffix}",
                                require_olean_magic=False,
                                remaining_artifact_bytes=remaining_artifact_bytes,
                            )
                            remaining_artifact_bytes -= sidecar_size
                            sidecars.append((suffix, trusted_sidecar, sidecar_sha256))
                            sidecar_sizes.append(sidecar_size)
                    compiled.append(
                        _OleanEntry(
                            module=_path_to_module(rel_path),
                            path=trusted_olean,
                            sha256=olean_sha256,
                            sidecars=tuple(sidecars),
                            size_bytes=olean_size,
                            sidecar_sizes=tuple(sidecar_sizes),
                        )
                    )
                return tuple(compiled)
            finally:
                _set_tree_writable(ro_src_dir)
                _set_tree_writable(ro_deps_dir)

    def _copy_untrusted_olean(
        self,
        src: Path,
        dst: Path,
        *,
        root_dir: Path,
        rel_path: str,
        require_olean_magic: bool,
        remaining_artifact_bytes: int,
    ) -> tuple[str, int]:
        effective_limit = min(self._max_olean_bytes, max(0, remaining_artifact_bytes))
        try:
            return stream_copy_regular_file_nofollow(
                src,
                dst,
                root_dir=root_dir,
                rel_path=rel_path,
                max_file_bytes=effective_limit,
                require_olean_magic=require_olean_magic,
            )
        except OleanSizeLimitError as error:
            raise _UnverifiableError(
                str(error),
                failure_kind=FailureKind.OLEAN_SIZE_LIMIT,
            ) from error
        except OleanIntegrityError as error:
            raise _VerificationFailure(str(error)) from error

    def _run_checker(
        self,
        *,
        toolchain: _ToolchainInfo,
        work_dir: Path,
        ro_paths: tuple[Path, ...],
        deadline: float,
        payload: dict[str, object],
        timeout_override: float | None = None,
    ) -> dict[str, object]:
        resolved_work = work_dir.resolve()
        request_path = resolved_work / "checker_request.json"
        response_path = resolved_work / "checker_response.json"
        request_payload = dict(payload)
        request_payload["mathlib"] = toolchain.mathlib is not None
        request_payload["response_path"] = str(response_path)
        request_payload["max_heartbeats"] = self._checker_max_heartbeats
        request_path.write_text(json.dumps(request_payload), encoding="utf-8")
        home_dir = resolved_work / "checker_home"
        tmp_dir = resolved_work / "checker_tmp"
        home_dir.mkdir(parents=True, exist_ok=True)
        tmp_dir.mkdir(parents=True, exist_ok=True)
        search_dirs = (toolchain.libdir, toolchain.checker_dir, *toolchain.library_paths)
        clean_env = _clean_subprocess_env(
            lean_path=os.pathsep.join(map(str, search_dirs)),
            home_dir=home_dir,
            shared_lib_dir=toolchain.libdir,
            tmp_dir=tmp_dir,
        )
        # Pass `--threads=1` only to `lean --run`, never to the native checker binary.
        if toolchain.checker_executable is not None:
            checker_args: tuple[str, ...] = (str(toolchain.checker_executable), str(request_path))
            exec_path = toolchain.checker_executable
        else:
            checker_args = (
                toolchain.lean_exe,
                "--threads=1",
                "--run",
                str(toolchain.checker_runner),
                str(request_path),
            )
            exec_path = Path(toolchain.lean_exe)
        sandboxed_checker_args = _wrap_with_os_sandbox(
            checker_args,
            writable_dir=resolved_work,
            ro_deps_dir=toolchain.checker_dir,
            sysroot=toolchain.sysroot,
            library_paths=toolchain.library_paths,
            allow_unsandboxed=self._allow_unsandboxed,
            extra_ro_paths=ro_paths,
            exec_path=exec_path,
            tmpfs_size_bytes=self._max_tmpfs_bytes,
            tmpfs_dirs=(home_dir, tmp_dir),
        )
        self._run_lean_process(
            args=sandboxed_checker_args,
            cwd=toolchain.checker_dir,
            env=clean_env,
            label="running kernel checker",
            deadline=deadline,
            failure_is_unverifiable=True,
            timeout_override=timeout_override,
        )
        if not response_path.is_file():
            raise _UnverifiableError("kernel checker did not write a response file")
        try:
            raw_response = read_bounded_text(
                response_path,
                max_bytes=MAX_CHECKER_RESPONSE_BYTES,
            ).strip()
        except OleanSizeLimitError as error:
            raise _UnverifiableError(
                str(error),
                failure_kind=FailureKind.OUTPUT_LIMIT,
            ) from error
        if not raw_response:
            raise _UnverifiableError("kernel checker produced an empty response")
        try:
            decoded: object = json.loads(raw_response)
        except json.JSONDecodeError as error:
            raise _UnverifiableError(
                f"kernel checker returned malformed output: {raw_response[:200]}"
            ) from error
        if not isinstance(decoded, dict):
            raise _UnverifiableError("kernel checker returned non-object JSON")
        if decoded.get("ok") is not True:
            reason = decoded.get("reason")
            raise _VerificationFailure(
                str(reason) if isinstance(reason, str) and reason else "kernel check failed"
            )
        return decoded

    def _ensure_toolchain(self, *, deadline: float | None = None) -> _ToolchainInfo:
        if self._toolchain_info is not None:
            return self._toolchain_info

        version_out = self._run_simple_lean_query(("--version",))
        match = _LEAN_VERSION_RE.search(version_out)
        if match is None:
            raise _UnverifiableError(f"could not parse Lean version from: {version_out.strip()}")
        version = match.group(1)
        mathlib = None
        if self._mathlib_root is not None:
            try:
                mathlib = load_mathlib(self._mathlib_root, version)
            except (OSError, ValueError, subprocess.SubprocessError) as error:
                raise _UnverifiableError(
                    f"Mathlib unavailable: {error}",
                    failure_kind=FailureKind.MATHLIB_UNAVAILABLE,
                ) from error
        sysroot = Path(self._run_simple_lean_query(("--print-prefix",)).strip()).resolve()
        libdir = Path(self._run_simple_lean_query(("--print-libdir",)).strip()).resolve()
        direct_lean = sysroot / "bin" / "lean"
        lean_exe = str(direct_lean) if direct_lean.is_file() else self._lean_binary

        if not self._allow_unsandboxed:
            self._probe_os_sandbox(
                lean_exe=lean_exe,
                sysroot=sysroot,
                libdir=libdir,
                deadline=deadline,
            )

        checker_source = load_checker_lean_source()
        checker_source_sha256 = hashlib.sha256(checker_source.encode("utf-8")).hexdigest()
        checker_runner_sha256 = hashlib.sha256(CHECKER_RUNNER_SOURCE.encode("utf-8")).hexdigest()
        mathlib_fp = mathlib_env_fingerprint(version, mathlib)

        leanc_path = sysroot / "bin" / "leanc"
        build_mode = "native" if leanc_path.is_file() else "interpreted"

        if self._cache is not None:
            checker_key = compute_checker_cache_key(
                lean_version=version,
                checker_source_sha256=checker_source_sha256,
                checker_runner_sha256=checker_runner_sha256,
                build_mode=build_mode,
            )
            persistent_checker_dir = self._cache.checker_dir_for(checker_key)
            with self._cache.single_flight_lock(f"checker_{checker_key}"):
                ready_marker = persistent_checker_dir / ".ready"
                if not ready_marker.is_file():
                    staging_dir = Path(
                        tempfile.mkdtemp(
                            prefix="checker_stage_",
                            dir=self._cache.root_dir / "checkers",
                        )
                    ).resolve()
                    try:
                        _, built_exe = self._build_checker_in_dir(
                            checker_dir=staging_dir,
                            checker_source=checker_source,
                            lean_exe=lean_exe,
                            libdir=libdir,
                            leanc_path=leanc_path,
                            deadline=deadline,
                        )
                        ready_marker_stage = staging_dir / ".ready"
                        ready_marker_stage.write_text(
                            "native" if built_exe is not None else "interpreted",
                            encoding="ascii",
                        )
                        if persistent_checker_dir.exists():
                            _set_tree_writable(persistent_checker_dir)
                            shutil.rmtree(persistent_checker_dir)
                        os.replace(staging_dir, persistent_checker_dir)
                        _set_tree_readonly(persistent_checker_dir, preserve_executable=True)
                    except Exception:
                        _set_tree_writable(staging_dir)
                        shutil.rmtree(staging_dir, ignore_errors=True)
                        raise

                mode_text = ready_marker.read_text(encoding="ascii").strip()
                cached_exe = persistent_checker_dir / "discovery_verify_checker"
                checker_executable: Path | None = (
                    cached_exe if mode_text == "native" and cached_exe.is_file() else None
                )
                checker_runner = persistent_checker_dir / "RunChecker.lean"
                self._toolchain_info = _ToolchainInfo(
                    version=version,
                    sysroot=sysroot,
                    libdir=libdir,
                    lean_exe=lean_exe,
                    checker_dir=persistent_checker_dir,
                    checker_runner=checker_runner,
                    checker_executable=checker_executable,
                    mathlib=mathlib,
                    checker_source_sha256=checker_source_sha256,
                    mathlib_fingerprint=mathlib_fp,
                )
                return self._toolchain_info

        tempdir = tempfile.TemporaryDirectory(prefix="discovery_net_checker_")
        checker_dir = Path(tempdir.name).resolve()
        try:
            checker_runner, checker_executable = self._build_checker_in_dir(
                checker_dir=checker_dir,
                checker_source=checker_source,
                lean_exe=lean_exe,
                libdir=libdir,
                leanc_path=leanc_path,
                deadline=deadline,
            )
        except Exception:
            _cleanup_tempdir_obj(tempdir)
            raise

        _set_tree_readonly(checker_dir, preserve_executable=True)
        self._checker_finalizer = weakref.finalize(self, _cleanup_tempdir_obj, tempdir)
        self._toolchain_info = _ToolchainInfo(
            version=version,
            sysroot=sysroot,
            libdir=libdir,
            lean_exe=lean_exe,
            checker_dir=checker_dir,
            checker_runner=checker_runner,
            checker_executable=checker_executable,
            mathlib=mathlib,
            checker_source_sha256=checker_source_sha256,
            mathlib_fingerprint=mathlib_fp,
        )
        return self._toolchain_info

    def _build_checker_in_dir(
        self,
        *,
        checker_dir: Path,
        checker_source: str,
        lean_exe: str,
        libdir: Path,
        leanc_path: Path,
        deadline: float | None,
    ) -> tuple[Path, Path | None]:
        checker_src = checker_dir / CHECKER_MODULE_PATH
        checker_src.parent.mkdir(parents=True, exist_ok=True)
        checker_src.write_text(checker_source, encoding="utf-8")
        checker_olean = checker_src.with_suffix(".olean")
        checker_runner = checker_dir / "RunChecker.lean"
        checker_runner.write_text(CHECKER_RUNNER_SOURCE, encoding="utf-8")

        home_dir = checker_dir / "home"
        home_dir.mkdir(parents=True, exist_ok=True)
        clean_env = _clean_subprocess_env(lean_path=str(libdir), home_dir=home_dir)
        checker_executable: Path | None = None
        checker_build_timeout = max(self._timeout_seconds, 60.0)
        if leanc_path.is_file():
            native_src = checker_dir / "DiscoveryVerify" / "NativeMain.lean"
            native_src.write_text(
                f"{checker_source}\n"
                "def main (args : List String) : IO Unit := DiscoveryVerify.runChecker args\n",
                encoding="utf-8",
            )
            c_file = checker_dir / "Checker.c"
            exe_path = checker_dir / "discovery_verify_checker"
            try:
                self._run_lean_process(
                    args=(
                        lean_exe,
                        f"--root={checker_dir}",
                        "-c",
                        str(c_file),
                        str(native_src),
                    ),
                    cwd=checker_dir,
                    env=clean_env,
                    label="emitting trusted kernel checker C code",
                    deadline=deadline,
                    failure_is_unverifiable=True,
                    timeout_override=checker_build_timeout,
                    is_trusted_build=True,
                )
                self._run_lean_process(
                    args=(
                        str(leanc_path),
                        "-O2",
                        "-o",
                        str(exe_path),
                        str(c_file),
                        f"-Wl,-rpath,{libdir}",
                        "-lleanshared",
                    ),
                    cwd=checker_dir,
                    env=clean_env,
                    label="compiling trusted kernel checker binary",
                    deadline=deadline,
                    failure_is_unverifiable=True,
                    timeout_override=checker_build_timeout,
                    is_trusted_build=True,
                )
                checker_executable = exe_path
            except (_VerificationFailure, _UnverifiableError):
                checker_executable = None

        if checker_executable is None:
            self._run_lean_process(
                args=(
                    lean_exe,
                    f"--root={checker_dir}",
                    "-o",
                    str(checker_olean),
                    str(checker_src),
                ),
                cwd=checker_dir,
                env=clean_env,
                label="building trusted kernel checker",
                deadline=deadline,
                failure_is_unverifiable=True,
                timeout_override=checker_build_timeout,
                is_trusted_build=True,
            )
        return checker_runner, checker_executable

    def _run_simple_lean_query(self, flags: tuple[str, ...]) -> str:
        try:
            completed = subprocess.run(
                (self._lean_binary, *flags),
                capture_output=True,
                check=False,
                encoding="utf-8",
                errors="replace",
                timeout=15.0,
            )
        except OSError as error:
            raise _UnverifiableError(
                f"Lean binary '{self._lean_binary}' is not executable: {error}"
            ) from error
        except subprocess.TimeoutExpired as error:
            raise _UnverifiableError("timed out querying Lean toolchain") from error
        if completed.returncode != 0:
            raise _UnverifiableError(
                f"Lean toolchain query failed: {(completed.stderr or completed.stdout).strip()}"
            )
        return completed.stdout

    def _probe_os_sandbox(
        self,
        *,
        lean_exe: str,
        sysroot: Path,
        libdir: Path,
        deadline: float | None,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="discovery_net_sandbox_probe_") as probe_root:
            root_path = Path(probe_root).resolve()
            ro_deps_dir = root_path / "ro_deps"
            work_dir = root_path / "work"
            home_dir = work_dir / "home"
            tmp_dir = work_dir / "tmp"
            ro_deps_dir.mkdir(parents=True, exist_ok=True)
            home_dir.mkdir(parents=True, exist_ok=True)
            tmp_dir.mkdir(parents=True, exist_ok=True)
            sandboxed_args = _wrap_with_os_sandbox(
                (lean_exe, "--version"),
                writable_dir=work_dir,
                ro_deps_dir=ro_deps_dir,
                sysroot=sysroot,
                allow_unsandboxed=False,
                exec_path=Path(lean_exe),
                tmpfs_size_bytes=self._max_tmpfs_bytes,
                tmpfs_dirs=(home_dir, tmp_dir),
            )
            clean_env = _clean_subprocess_env(
                lean_path=str(libdir),
                home_dir=home_dir,
                tmp_dir=tmp_dir,
            )
            self._run_lean_process(
                args=sandboxed_args,
                cwd=work_dir,
                env=clean_env,
                label="probing OS sandbox",
                deadline=deadline,
                failure_is_unverifiable=True,
                timeout_override=15.0,
                is_trusted_build=True,
            )

    def _run_lean_process(
        self,
        *,
        args: tuple[str, ...],
        cwd: Path,
        env: dict[str, str],
        label: str,
        deadline: float | None,
        failure_is_unverifiable: bool,
        timeout_override: float | None = None,
        is_trusted_build: bool = False,
    ) -> str:
        call_timeout = self._timeout_seconds if timeout_override is None else timeout_override
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise _UnverifiableError(
                    f"{_BUDGET_EXHAUSTED_MARKER} before {label}",
                    failure_kind=FailureKind.BUDGET_EXHAUSTED,
                )
            call_timeout = min(call_timeout, remaining)

        cpu_limit = max(1, math.ceil(call_timeout))
        if is_trusted_build:
            max_output = max(self._max_output_bytes, DEFAULT_MAX_OUTPUT_BYTES)
            memory_max = max(self._memory_max_bytes, DEFAULT_MEMORY_MAX_BYTES)
            fsize_limit = max(self._max_olean_bytes, self._max_tmpfs_bytes, DEFAULT_MAX_TMPFS_BYTES)
            cgroup_root: Path | None = None
        else:
            max_output = self._max_output_bytes
            memory_max = self._memory_max_bytes
            fsize_limit = max(self._max_olean_bytes, self._max_tmpfs_bytes)
            cgroup_root = self._cgroup_root

        try:
            outcome = run_bounded_process(
                args=args,
                cwd=cwd,
                env=env,
                timeout_seconds=call_timeout,
                cpu_limit_seconds=cpu_limit,
                fsize_limit_bytes=fsize_limit,
                max_output_bytes=max_output,
                memory_max_bytes=memory_max,
                max_pids=self._max_pids,
                cgroup_root=cgroup_root,
            )
        except OSError as error:
            raise _UnverifiableError(f"failed {label}: {error}") from error

        if outcome.output_limit_exceeded:
            raise _UnverifiableError(
                f"Lean process exceeded output limit ({max_output} bytes) while {label}",
                failure_kind=FailureKind.OUTPUT_LIMIT,
            )
        if outcome.oom_killed:
            raise _UnverifiableError(
                f"Lean process exceeded memory limit ({memory_max} bytes) while {label}",
                failure_kind=FailureKind.OOM_KILL,
            )
        if outcome.file_size_limit_exceeded:
            raise _UnverifiableError(
                f"Lean process exceeded file size limit ({fsize_limit} bytes) while {label}",
                failure_kind=FailureKind.FILE_SIZE_LIMIT,
            )
        if outcome.timed_out:
            raise _UnverifiableError(
                f"Lean process timed out after {call_timeout:g}s while {label}",
                failure_kind=FailureKind.TIMEOUT,
            )
        if outcome.cpu_limit_exceeded:
            raise _UnverifiableError(
                f"Lean process timed out (CPU limit {cpu_limit}s) while {label}",
                failure_kind=FailureKind.TIMEOUT,
            )

        if outcome.returncode != 0:
            details = (outcome.stderr or outcome.stdout).strip()
            if self._mathlib_root is None and "unknown module prefix 'Mathlib'" in details:
                raise _UnverifiableError(
                    "Mathlib is unavailable. Pass --mathlib-root with a trusted pinned build.",
                    failure_kind=FailureKind.MATHLIB_UNAVAILABLE,
                )
            snippet = details[:600] if details else f"exit code {outcome.returncode}"
            if failure_is_unverifiable:
                raise _UnverifiableError(f"Lean checker error while {label}: {snippet}")
            raise _VerificationFailure(f"Lean failed while {label}: {snippet}")
        return outcome.stdout


def _cleanup_tempdir_obj(tempdir: tempfile.TemporaryDirectory[str]) -> None:
    _set_tree_writable(Path(tempdir.name))
    tempdir.cleanup()


def _index_graph_relations(
    lookup: ContributionLookup,
) -> tuple[
    dict[ArtifactRef, tuple[ArtifactRef, ...]],
    dict[ArtifactRef, tuple[ArtifactRef, ...]],
    frozenset[ArtifactRef],
]:
    proofs: defaultdict[ArtifactRef, list[ArtifactRef]] = defaultdict(list)
    refutations: defaultdict[ArtifactRef, list[ArtifactRef]] = defaultdict(list)
    dep_referenced: set[ArtifactRef] = set()
    for ref, contrib in lookup.all_contributions():
        if contrib.lean is None:
            continue
        dep_referenced.update(contrib.lean.dependencies)
        if contrib.lean.target is None:
            continue
        if contrib.lean.role is LeanRole.PROOF:
            proofs[contrib.lean.target].append(ref)
        elif contrib.lean.role is LeanRole.REFUTATION:
            refutations[contrib.lean.target].append(ref)
    return (
        {target: tuple(refs) for target, refs in proofs.items()},
        {target: tuple(refs) for target, refs in refutations.items()},
        frozenset(dep_referenced),
    )


def _collect_dependency_referenced_refs(lookup: ContributionLookup) -> frozenset[ArtifactRef]:
    refs: set[ArtifactRef] = set()
    for _ref, contrib in lookup.all_contributions():
        if contrib.lean is not None:
            refs.update(contrib.lean.dependencies)
    return frozenset(refs)


def _enqueue_candidate_assumptions(
    candidate_ref: ArtifactRef,
    lookup: ContributionLookup,
    discovered_targets: set[ArtifactRef],
    target_queue: deque[ArtifactRef],
) -> None:
    """Iteratively enqueue assumptions reachable via candidate's dependencies & assumptions."""
    seen: set[ArtifactRef] = set()
    stack: list[ArtifactRef] = [candidate_ref]
    while stack:
        cur = stack.pop()
        if cur in seen:
            continue
        seen.add(cur)
        contrib = lookup.get(cur)
        if contrib is None or contrib.lean is None:
            continue
        for assumption in contrib.lean.assumptions:
            if assumption not in discovered_targets:
                discovered_targets.add(assumption)
                target_queue.append(assumption)
            if assumption not in seen:
                stack.append(assumption)
        for dep in contrib.lean.dependencies:
            if dep not in seen:
                stack.append(dep)


def _file_sha256(path: Path) -> str:
    digest, _ = stream_file_sha256(path)
    return digest


def _verify_olean_digests(entries: list[_OleanEntry]) -> None:
    seen: set[Path] = set()
    for entry in entries:
        if entry.path in seen:
            continue
        seen.add(entry.path)
        if not entry.path.is_file() or _file_sha256(entry.path) != entry.sha256:
            raise _VerificationFailure(
                f"integrity check failed for compiled module '{entry.module}'"
            )
        for suffix, sidecar_path, sidecar_sha256 in entry.sidecars:
            if not sidecar_path.is_file() or _file_sha256(sidecar_path) != sidecar_sha256:
                raise _VerificationFailure(
                    f"integrity check failed for compiled module '{entry.module}' ({suffix})"
                )


def _check_session_deadline(session: _VerificationSession) -> None:
    if time.monotonic() >= session.deadline:
        raise _UnverifiableError(
            _BUDGET_EXHAUSTED_MARKER,
            failure_kind=FailureKind.BUDGET_EXHAUSTED,
        )


def _wrap_with_os_sandbox(
    args: tuple[str, ...],
    *,
    writable_dir: Path,
    ro_deps_dir: Path,
    sysroot: Path,
    library_paths: tuple[Path, ...] = (),
    allow_unsandboxed: bool = False,
    extra_ro_paths: tuple[Path, ...] = (),
    exec_path: Path | None = None,
    tmpfs_size_bytes: int = DEFAULT_MAX_TMPFS_BYTES,
    tmpfs_dirs: tuple[Path, ...] = (),
) -> tuple[str, ...]:
    """Run untrusted Lean compilation or kernel replay in an OS sandbox (fail closed)."""
    resolved_exec: Path | None = None
    if exec_path is not None:
        resolved_exec = exec_path.resolve()
    elif args:
        candidate_exec = Path(args[0])
        if candidate_exec.is_absolute():
            resolved_exec = candidate_exec.resolve()

    if sys.platform == "darwin" and shutil.which("sandbox-exec") is not None:
        profile = _macos_seatbelt_profile(
            writable_dir=writable_dir,
            ro_deps_dir=ro_deps_dir,
            sysroot=sysroot,
            library_paths=library_paths,
            extra_ro_paths=extra_ro_paths,
            exec_path=resolved_exec,
        )
        return ("sandbox-exec", "-p", profile, *args)
    if sys.platform.startswith("linux") and shutil.which("bwrap") is not None:
        bwrap_args: list[str] = [
            "bwrap",
            "--unshare-net",
            "--unshare-pid",
            "--unshare-ipc",
            "--unshare-uts",
            "--new-session",
            "--cap-drop",
            "ALL",
            "--die-with-parent",
            "--dev",
            "/dev",
            "--proc",
            "/proc",
            "--size",
            str(tmpfs_size_bytes),
            "--tmpfs",
            "/tmp",
        ]
        for system_path in _LINUX_BWRAP_SYSTEM_RO_PATHS:
            if os.path.islink(system_path):
                bwrap_args.extend(("--symlink", os.readlink(system_path), system_path))
            elif os.path.exists(system_path):
                bwrap_args.extend(("--ro-bind", system_path, system_path))
        ro_paths: list[Path] = [
            sysroot.resolve(),
            *(lib.resolve() for lib in library_paths),
            ro_deps_dir.resolve(),
            *(path.resolve() for path in extra_ro_paths),
        ]
        seen_ro: set[str] = set()
        for ro_path in ro_paths:
            ro_real = str(ro_path)
            if ro_real not in seen_ro:
                seen_ro.add(ro_real)
                bwrap_args.extend(("--ro-bind", ro_real, ro_real))
        writable_real = str(writable_dir.resolve())
        bwrap_args.extend(("--bind", writable_real, writable_real))
        for tmpfs_dir in tmpfs_dirs:
            tmpfs_real = str(tmpfs_dir.resolve())
            bwrap_args.extend(("--size", str(tmpfs_size_bytes), "--tmpfs", tmpfs_real))
        bwrap_args.extend(("--", *args))
        return tuple(bwrap_args)
    if allow_unsandboxed:
        return args
    raise _UnverifiableError(
        "no OS sandbox available for untrusted Lean compilation "
        "(install bubblewrap 'bwrap' on Linux or sandbox-exec on macOS)",
        failure_kind=FailureKind.SANDBOX_UNAVAILABLE,
    )


def _seatbelt_quote(path: Path) -> str:
    escaped = str(path).replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _macos_seatbelt_profile(
    *,
    writable_dir: Path,
    ro_deps_dir: Path,
    sysroot: Path,
    library_paths: tuple[Path, ...],
    extra_ro_paths: tuple[Path, ...] = (),
    exec_path: Path | None = None,
) -> str:
    # Deny-default Seatbelt profile (dev-only tier on macOS; production uses Linux bwrap+cgroups):
    # - Denies network access and process-fork (prevents fork bombs & setsid escape)
    # - Allows exec ONLY for the resolved target binary
    # - Read access to runtime, pinned libraries, upstream modules, read-only source, and work dir
    # - Allows writing ONLY inside `writable_dir` and `/dev/null`
    writable_real = writable_dir.resolve()
    readable: list[Path] = [
        sysroot.resolve(),
        *(lib.resolve() for lib in library_paths),
        ro_deps_dir.resolve(),
        *(path.resolve() for path in extra_ro_paths),
        writable_real,
    ]
    unique_readable: list[Path] = []
    seen_readable: set[Path] = set()
    for path in readable:
        if path not in seen_readable:
            seen_readable.add(path)
            unique_readable.append(path)
    read_rules = " ".join(f"(subpath {_seatbelt_quote(path)})" for path in unique_readable)
    exec_rule = (
        f"(allow process-exec (literal {_seatbelt_quote(exec_path)}))"
        if exec_path is not None
        else "(allow process-exec)"
    )
    return "\n".join(
        (
            "(version 1)",
            "(deny default)",
            '(import "bsd.sb")',
            "(deny network*)",
            "(deny process-fork)",
            exec_rule,
            f"(allow file-read* {read_rules})",
            f'(allow file-write* (subpath {_seatbelt_quote(writable_real)}) (literal "/dev/null"))',
        )
    )


def _normalize_toolchain_version(toolchain: str) -> str:
    value = toolchain
    if ":" in value:
        _, _, value = value.rpartition(":")
    if value.startswith("v"):
        value = value[1:]
    return value


def _require_matching_toolchain(pinned: str, local_version: str) -> None:
    normalized = _normalize_toolchain_version(pinned)
    if normalized != local_version:
        raise _UnverifiableError(
            f"toolchain mismatch: artifact pins '{pinned}' (version {normalized}), "
            f"local Lean is {local_version}",
            failure_kind=FailureKind.TOOLCHAIN_MISMATCH,
        )


def _path_to_module(path: str) -> str:
    return path[: -len(".lean")].replace("/", ".")


def _extract_imports(content: str) -> tuple[str, ...]:
    imports: list[str] = []
    for line in content.splitlines():
        match = _IMPORT_LINE_RE.match(line)
        if match is not None:
            imports.append(match.group(1))
    return tuple(imports)


def _order_artifact_lean_files(
    *,
    lean_files: tuple[SourceFile, ...],
    entrypoint: str,
) -> tuple[str, ...]:
    mod_to_path = {_path_to_module(f.path): f.path for f in lean_files}
    deps: dict[str, tuple[str, ...]] = {}
    for source_file in lean_files:
        local_deps = tuple(
            mod_to_path[mod] for mod in _extract_imports(source_file.content) if mod in mod_to_path
        )
        if source_file.path != entrypoint and entrypoint in local_deps:
            raise _VerificationFailure(
                f"helper file '{source_file.path}' must not import entrypoint '{entrypoint}'"
            )
        deps[source_file.path] = local_deps

    # Topological sort with deterministic lexical tie-breaking, placing entrypoint last
    state: dict[str, int] = {}
    order: list[str] = []

    def visit(path: str) -> None:
        current_state = state.get(path, 0)
        if current_state == 1:
            raise _VerificationFailure(f"cyclic intra-artifact Lean import involving '{path}'")
        if current_state == 2:
            return
        state[path] = 1
        for dep_path in deps[path]:
            visit(dep_path)
        state[path] = 2
        order.append(path)

    for source_file in lean_files:
        if source_file.path != entrypoint:
            visit(source_file.path)
    visit(entrypoint)
    return tuple(order)


def _collect_upstream_oleans(
    dep_nodes: list[_VerifiedNode],
    assumption_nodes: list[_VerifiedNode],
) -> tuple[_OleanEntry, ...]:
    ordered: list[_OleanEntry] = []
    seen: dict[str, Path] = {}

    def push(entry: _OleanEntry) -> None:
        existing = seen.get(entry.module)
        if existing is not None:
            if existing != entry.path:
                raise _VerificationFailure(
                    f"conflicting compiled modules for '{entry.module}' in dependency closure"
                )
            return
        seen[entry.module] = entry.path
        ordered.append(entry)

    for dep_node in dep_nodes:
        for entry in dep_node.dep_oleans:
            push(entry)
        for entry in dep_node.self_oleans:
            push(entry)

    for assumption_node in assumption_nodes:
        for entry in assumption_node.dep_oleans:
            push(entry)
        for entry in assumption_node.self_oleans[:-1]:
            push(entry)
        assert assumption_node.sealed_entrypoint_olean is not None
        push(assumption_node.sealed_entrypoint_olean)

    return tuple(ordered)


def _materialize_oleans(target_dir: Path, entries: tuple[_OleanEntry, ...]) -> None:
    target_dir.mkdir(parents=True, exist_ok=True)
    for entry in entries:
        rel_path = Path(*entry.module.split(".")).with_suffix(".olean")
        destination = target_dir / rel_path
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(entry.path, destination)
        for suffix, sidecar_path, _ in entry.sidecars:
            shutil.copyfile(sidecar_path, destination.with_name(destination.name + suffix))


def _set_tree_readonly(root: Path, *, preserve_executable: bool = False) -> None:
    for dirpath, _dirnames, filenames in os.walk(root):
        for filename in filenames:
            file_path = Path(dirpath) / filename
            mode = 0o555 if preserve_executable and os.access(file_path, os.X_OK) else 0o444
            os.chmod(file_path, mode)
    for dirpath, _dirnames, _filenames in os.walk(root, topdown=False):
        os.chmod(Path(dirpath), 0o555)


def _set_tree_writable(root: Path) -> None:
    if not root.exists():
        return
    for dirpath, _dirnames, _filenames in os.walk(root):
        os.chmod(Path(dirpath), 0o755)
    for dirpath, _dirnames, filenames in os.walk(root):
        for filename in filenames:
            os.chmod(Path(dirpath) / filename, 0o644)


def _clean_subprocess_env(
    *,
    lean_path: str,
    home_dir: Path,
    shared_lib_dir: Path | None = None,
    tmp_dir: Path | None = None,
) -> dict[str, str]:
    env: dict[str, str] = {
        "LEAN_PATH": lean_path,
        "HOME": str(home_dir),
    }
    if tmp_dir is not None:
        env["TMPDIR"] = str(tmp_dir)
    if shared_lib_dir is not None:
        env["DYLD_LIBRARY_PATH"] = str(shared_lib_dir)
        env["LD_LIBRARY_PATH"] = str(shared_lib_dir)
    system_path = os.environ.get("PATH")
    if system_path is not None:
        env["PATH"] = system_path
    return env


def _safe_dir_label(reference: ArtifactRef) -> str:
    return "".join(ch for ch in reference[-12:] if ch.isalnum()) or "ref"


def _extract_axioms(response: dict[str, object]) -> tuple[str, ...]:
    raw = response.get("axioms")
    if not isinstance(raw, list):
        return ()
    return tuple(str(item) for item in raw if isinstance(item, str))
