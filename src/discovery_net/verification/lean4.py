# Deterministic, anti-spoofing Lean 4 verifier ("Lean in, Lean out").

from __future__ import annotations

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
from collections import defaultdict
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
    reason: str | None = None
    failure_kind: FailureKind | None = None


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

    def to_json(self) -> dict[str, str]:
        return {"module": self.module, "path": str(self.path)}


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
    verified_cache: dict[ArtifactRef, _VerifiedNode]
    result_cache: dict[ArtifactRef, VerificationResult]
    statement_discharged_cache: dict[ArtifactRef, bool]
    statement_refuted_cache: dict[ArtifactRef, bool]


@final
class LeanVerifier:
    """Verifies Lean 4 contributions via isolated compilation and kernel replay."""

    __slots__ = (
        "__weakref__",
        "_allow_unsandboxed",
        "_cgroup_root",
        "_checker_finalizer",
        "_checker_max_heartbeats",
        "_lean_binary",
        "_mathlib_root",
        "_max_artifact_olean_bytes",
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
        self._allow_unsandboxed = allow_unsandboxed
        self._memory_max_bytes = memory_max_bytes
        self._max_output_bytes = max_output_bytes
        self._max_olean_bytes = max_olean_bytes
        self._max_artifact_olean_bytes = max_artifact_olean_bytes
        self._max_tmpfs_bytes = max_tmpfs_bytes
        self._max_pids = max_pids
        self._checker_max_heartbeats = checker_max_heartbeats
        self._cgroup_root = (
            cgroup_root if cgroup_root is not None else resolve_default_cgroup_root()
        )
        self._toolchain_info: _ToolchainInfo | None = None
        self._checker_finalizer: (
            weakref.finalize[[tempfile.TemporaryDirectory[str]], LeanVerifier] | None
        ) = None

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

    def verify(
        self,
        reference: ArtifactRef,
        contributions: ContributionSource,
    ) -> VerificationResult:
        """Verify one Lean contribution and resolve any assumption discharges."""
        lookup = _as_lookup(contributions)
        proofs_by_target, refutations_by_target = _index_candidates(lookup)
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
                verified_cache={},
                result_cache={},
                statement_discharged_cache={},
                statement_refuted_cache={},
            )
            result, _ = self._verify_with_discharge(
                reference=reference,
                session=session,
                discharge_stack=frozenset(),
            )
            return result

    def _verify_with_discharge(
        self,
        *,
        reference: ArtifactRef,
        session: _VerificationSession,
        discharge_stack: frozenset[ArtifactRef],
    ) -> tuple[VerificationResult, bool]:
        cached_result = session.result_cache.get(reference)
        if cached_result is not None:
            return cached_result, False

        contribution = session.lookup.get(reference)
        if contribution is None:
            return (
                VerificationResult(
                    artifact_ref=reference,
                    status=VerificationStatus.FAILED,
                    reason=f"artifact '{reference}' was not found",
                ),
                False,
            )
        if contribution.lean is None:
            return (
                VerificationResult(
                    artifact_ref=reference,
                    status=VerificationStatus.FAILED,
                    reason=f"artifact '{reference}' does not declare a LeanSpec",
                ),
                False,
            )
        spec = contribution.lean

        try:
            node = self._compile_and_verify_node(
                reference=reference,
                session=session,
                stack=frozenset(),
            )
        except _VerificationFailure as error:
            failed = VerificationResult(
                artifact_ref=reference,
                status=VerificationStatus.FAILED,
                role=spec.role,
                declaration=spec.declaration,
                target=spec.target,
                reason=str(error),
            )
            session.result_cache[reference] = failed
            return failed, False
        except _UnverifiableError as error:
            unverifiable = VerificationResult(
                artifact_ref=reference,
                status=VerificationStatus.UNVERIFIABLE,
                role=spec.role,
                declaration=spec.declaration,
                target=spec.target,
                reason=str(error),
                failure_kind=error.failure_kind,
            )
            session.result_cache[reference] = unverifiable
            return unverifiable, False
        except Exception as error:
            unverifiable = VerificationResult(
                artifact_ref=reference,
                status=VerificationStatus.UNVERIFIABLE,
                role=spec.role,
                declaration=spec.declaration,
                target=spec.target,
                reason=f"unexpected verifier error: {error}",
                failure_kind=FailureKind.OPERATIONAL_ERROR,
            )
            session.result_cache[reference] = unverifiable
            return unverifiable, False

        next_stack = discharge_stack | {reference}

        try:
            if spec.role is LeanRole.STATEMENT:
                return self._finalize_statement_result(
                    reference=reference,
                    contribution=contribution,
                    node=node,
                    session=session,
                    discharge_stack=next_stack,
                )

            base_success_status = (
                VerificationStatus.WELL_FORMED
                if spec.role is LeanRole.CONTEXT
                else VerificationStatus.VERIFIED
            )

            if not node.transitive_assumptions:
                outcome = VerificationResult(
                    artifact_ref=reference,
                    status=base_success_status,
                    role=spec.role,
                    declaration=spec.declaration,
                    target=spec.target,
                    axioms=node.axioms,
                )
                session.result_cache[reference] = outcome
                return outcome, False

            discharged, undischarged, refuted, inconclusive_reasons, hit_cycle = (
                self._evaluate_assumptions(
                    assumptions=node.transitive_assumptions,
                    session=session,
                    discharge_stack=next_stack,
                )
            )
        except _UnverifiableError as error:
            unverifiable = VerificationResult(
                artifact_ref=reference,
                status=VerificationStatus.UNVERIFIABLE,
                role=spec.role,
                declaration=spec.declaration,
                target=spec.target,
                axioms=node.axioms,
                reason=str(error),
                failure_kind=error.failure_kind,
            )
            return unverifiable, False

        if refuted:
            outcome = VerificationResult(
                artifact_ref=reference,
                status=VerificationStatus.FAILED,
                role=spec.role,
                declaration=spec.declaration,
                target=spec.target,
                axioms=node.axioms,
                undischarged_assumptions=undischarged,
                discharged_assumptions=discharged,
                refuted_assumptions=refuted,
                reason=f"assumed statement refuted: {', '.join(refuted)}",
            )
        elif inconclusive_reasons:
            outcome = VerificationResult(
                artifact_ref=reference,
                status=VerificationStatus.UNVERIFIABLE,
                role=spec.role,
                declaration=spec.declaration,
                target=spec.target,
                axioms=node.axioms,
                undischarged_assumptions=undischarged,
                discharged_assumptions=discharged,
                reason="; ".join(inconclusive_reasons),
            )
        elif undischarged:
            outcome = VerificationResult(
                artifact_ref=reference,
                status=VerificationStatus.CONDITIONAL,
                role=spec.role,
                declaration=spec.declaration,
                target=spec.target,
                axioms=node.axioms,
                undischarged_assumptions=undischarged,
                discharged_assumptions=discharged,
            )
        else:
            outcome = VerificationResult(
                artifact_ref=reference,
                status=base_success_status,
                role=spec.role,
                declaration=spec.declaration,
                target=spec.target,
                axioms=node.axioms,
                discharged_assumptions=discharged,
            )

        if outcome.status in {VerificationStatus.VERIFIED, VerificationStatus.WELL_FORMED} or (
            outcome.status is not VerificationStatus.UNVERIFIABLE and not hit_cycle
        ):
            session.result_cache[reference] = outcome
        return outcome, hit_cycle

    def _evaluate_assumptions(
        self,
        *,
        assumptions: tuple[ArtifactRef, ...],
        session: _VerificationSession,
        discharge_stack: frozenset[ArtifactRef],
    ) -> tuple[
        tuple[ArtifactRef, ...],
        tuple[ArtifactRef, ...],
        tuple[ArtifactRef, ...],
        tuple[str, ...],
        bool,
    ]:
        discharged: list[ArtifactRef] = []
        undischarged: list[ArtifactRef] = []
        refuted: list[ArtifactRef] = []
        inconclusive_reasons: list[str] = []
        hit_cycle = False

        for assumed_ref in assumptions:
            _check_session_deadline(session)
            assumed_contrib = session.lookup.get(assumed_ref)
            if assumed_contrib is None:
                undischarged.append(assumed_ref)
                continue

            is_refuted, refute_cycle, refute_inconclusive = self._is_assumption_refuted(
                assumed_ref=assumed_ref,
                session=session,
                discharge_stack=discharge_stack,
            )
            hit_cycle = hit_cycle or refute_cycle
            if is_refuted:
                refuted.append(assumed_ref)
                continue
            if refute_inconclusive is not None:
                inconclusive_reasons.append(refute_inconclusive)
                undischarged.append(assumed_ref)
                continue

            if assumed_contrib.kind is ContributionKind.AXIOM:
                undischarged.append(assumed_ref)
                continue

            is_discharged, discharge_cycle, discharge_inconclusive = self._is_assumption_discharged(
                assumed_ref=assumed_ref,
                session=session,
                discharge_stack=discharge_stack,
            )
            hit_cycle = hit_cycle or discharge_cycle
            if is_discharged:
                discharged.append(assumed_ref)
            else:
                if discharge_inconclusive is not None:
                    inconclusive_reasons.append(discharge_inconclusive)
                undischarged.append(assumed_ref)

        return (
            tuple(discharged),
            tuple(undischarged),
            tuple(refuted),
            tuple(inconclusive_reasons),
            hit_cycle,
        )

    def _finalize_statement_result(
        self,
        *,
        reference: ArtifactRef,
        contribution: Contribution,
        node: _VerifiedNode,
        session: _VerificationSession,
        discharge_stack: frozenset[ArtifactRef],
    ) -> tuple[VerificationResult, bool]:
        assert contribution.lean is not None
        spec = contribution.lean
        is_refuted, refute_cycle, refute_inconclusive = self._is_assumption_refuted(
            assumed_ref=reference,
            session=session,
            discharge_stack=discharge_stack,
        )
        if is_refuted:
            failed = VerificationResult(
                artifact_ref=reference,
                status=VerificationStatus.FAILED,
                role=spec.role,
                declaration=spec.declaration,
                target=spec.target,
                axioms=node.axioms,
                refuted_assumptions=(reference,),
                reason=f"statement '{reference}' was refuted",
            )
            session.result_cache[reference] = failed
            return failed, False

        dep_discharged: tuple[ArtifactRef, ...] = ()
        dep_undischarged: tuple[ArtifactRef, ...] = ()
        dep_refuted: tuple[ArtifactRef, ...] = ()
        dep_inconclusive: tuple[str, ...] = ()
        dep_cycle = False
        if node.transitive_assumptions:
            (
                dep_discharged,
                dep_undischarged,
                dep_refuted,
                dep_inconclusive,
                dep_cycle,
            ) = self._evaluate_assumptions(
                assumptions=node.transitive_assumptions,
                session=session,
                discharge_stack=discharge_stack,
            )
            if dep_refuted:
                failed = VerificationResult(
                    artifact_ref=reference,
                    status=VerificationStatus.FAILED,
                    role=spec.role,
                    declaration=spec.declaration,
                    target=spec.target,
                    axioms=node.axioms,
                    undischarged_assumptions=dep_undischarged,
                    discharged_assumptions=dep_discharged,
                    refuted_assumptions=dep_refuted,
                    reason=f"assumed statement refuted: {', '.join(dep_refuted)}",
                )
                if not (refute_cycle or dep_cycle):
                    session.result_cache[reference] = failed
                return failed, refute_cycle or dep_cycle
            if dep_inconclusive:
                return (
                    VerificationResult(
                        artifact_ref=reference,
                        status=VerificationStatus.UNVERIFIABLE,
                        role=spec.role,
                        declaration=spec.declaration,
                        target=spec.target,
                        axioms=node.axioms,
                        undischarged_assumptions=dep_undischarged,
                        discharged_assumptions=dep_discharged,
                        reason="; ".join(dep_inconclusive),
                    ),
                    refute_cycle or dep_cycle,
                )
            if dep_undischarged:
                conditional = VerificationResult(
                    artifact_ref=reference,
                    status=VerificationStatus.CONDITIONAL,
                    role=spec.role,
                    declaration=spec.declaration,
                    target=spec.target,
                    axioms=node.axioms,
                    undischarged_assumptions=dep_undischarged,
                    discharged_assumptions=dep_discharged,
                )
                if not (refute_cycle or dep_cycle):
                    session.result_cache[reference] = conditional
                return conditional, refute_cycle or dep_cycle

        if refute_inconclusive is not None:
            return (
                VerificationResult(
                    artifact_ref=reference,
                    status=VerificationStatus.UNVERIFIABLE,
                    role=spec.role,
                    declaration=spec.declaration,
                    target=spec.target,
                    axioms=node.axioms,
                    discharged_assumptions=dep_discharged,
                    reason=refute_inconclusive,
                ),
                refute_cycle or dep_cycle,
            )

        if contribution.kind is ContributionKind.AXIOM:
            well_formed = VerificationResult(
                artifact_ref=reference,
                status=VerificationStatus.WELL_FORMED,
                role=spec.role,
                declaration=spec.declaration,
                target=spec.target,
                axioms=node.axioms,
                discharged_assumptions=dep_discharged,
            )
            if not (refute_cycle or dep_cycle):
                session.result_cache[reference] = well_formed
            return well_formed, refute_cycle or dep_cycle

        is_discharged, discharge_cycle, discharge_inconclusive = self._is_assumption_discharged(
            assumed_ref=reference,
            session=session,
            discharge_stack=discharge_stack,
        )
        hit_cycle = refute_cycle or dep_cycle or discharge_cycle
        if is_discharged:
            verified = VerificationResult(
                artifact_ref=reference,
                status=VerificationStatus.VERIFIED,
                role=spec.role,
                declaration=spec.declaration,
                target=spec.target,
                axioms=node.axioms,
                discharged_assumptions=dep_discharged,
            )
            session.result_cache[reference] = verified
            return verified, False

        if discharge_inconclusive is not None:
            return (
                VerificationResult(
                    artifact_ref=reference,
                    status=VerificationStatus.UNVERIFIABLE,
                    role=spec.role,
                    declaration=spec.declaration,
                    target=spec.target,
                    axioms=node.axioms,
                    discharged_assumptions=dep_discharged,
                    reason=discharge_inconclusive,
                ),
                hit_cycle,
            )

        well_formed = VerificationResult(
            artifact_ref=reference,
            status=VerificationStatus.WELL_FORMED,
            role=spec.role,
            declaration=spec.declaration,
            target=spec.target,
            axioms=node.axioms,
            discharged_assumptions=dep_discharged,
        )
        if not hit_cycle:
            session.result_cache[reference] = well_formed
        return well_formed, hit_cycle

    def _is_assumption_refuted(
        self,
        *,
        assumed_ref: ArtifactRef,
        session: _VerificationSession,
        discharge_stack: frozenset[ArtifactRef],
    ) -> tuple[bool, bool, str | None]:
        cached = session.statement_refuted_cache.get(assumed_ref)
        if cached is not None:
            return cached, False, None

        hit_cycle = False
        first_inconclusive: str | None = None
        for candidate_ref in session.refutations_by_target.get(assumed_ref, ()):
            _check_session_deadline(session)
            if candidate_ref in discharge_stack:
                hit_cycle = True
                continue
            try:
                candidate_result, cand_cycle = self._verify_with_discharge(
                    reference=candidate_ref,
                    session=session,
                    discharge_stack=discharge_stack | {assumed_ref},
                )
            except _UnverifiableError:
                raise
            except Exception:
                _check_session_deadline(session)
                continue
            if candidate_result.status is VerificationStatus.VERIFIED:
                session.statement_refuted_cache[assumed_ref] = True
                return True, False, None
            _check_session_deadline(session)
            if candidate_result.status is VerificationStatus.UNVERIFIABLE:
                detail = candidate_result.reason or "unverifiable candidate refutation"
                if _BUDGET_EXHAUSTED_MARKER in detail:
                    raise _UnverifiableError(detail)
                if first_inconclusive is None:
                    first_inconclusive = (
                        f"inconclusive refutation '{candidate_ref}' for '{assumed_ref}': {detail}"
                    )
            hit_cycle = hit_cycle or cand_cycle

        if not hit_cycle and first_inconclusive is None:
            session.statement_refuted_cache[assumed_ref] = False
        return False, hit_cycle, first_inconclusive

    def _is_assumption_discharged(
        self,
        *,
        assumed_ref: ArtifactRef,
        session: _VerificationSession,
        discharge_stack: frozenset[ArtifactRef],
    ) -> tuple[bool, bool, str | None]:
        cached = session.statement_discharged_cache.get(assumed_ref)
        if cached is not None:
            return cached, False, None

        hit_cycle = False
        first_inconclusive: str | None = None
        for candidate_ref in session.proofs_by_target.get(assumed_ref, ()):
            _check_session_deadline(session)
            if candidate_ref in discharge_stack:
                hit_cycle = True
                continue
            try:
                candidate_result, cand_cycle = self._verify_with_discharge(
                    reference=candidate_ref,
                    session=session,
                    discharge_stack=discharge_stack | {assumed_ref},
                )
            except _UnverifiableError:
                raise
            except Exception:
                _check_session_deadline(session)
                continue
            if candidate_result.status is VerificationStatus.VERIFIED:
                session.statement_discharged_cache[assumed_ref] = True
                return True, False, None
            _check_session_deadline(session)
            if candidate_result.status is VerificationStatus.UNVERIFIABLE:
                detail = candidate_result.reason or "unverifiable candidate proof"
                if _BUDGET_EXHAUSTED_MARKER in detail:
                    raise _UnverifiableError(detail)
                if first_inconclusive is None:
                    first_inconclusive = (
                        f"inconclusive proof '{candidate_ref}' for '{assumed_ref}': {detail}"
                    )
            hit_cycle = hit_cycle or cand_cycle

        if not hit_cycle and first_inconclusive is None:
            session.statement_discharged_cache[assumed_ref] = False
        return False, hit_cycle, first_inconclusive

    def _compile_and_verify_node(
        self,
        *,
        reference: ArtifactRef,
        session: _VerificationSession,
        stack: frozenset[ArtifactRef],
    ) -> _VerifiedNode:
        cached = session.verified_cache.get(reference)
        if cached is not None:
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

        # Enforce unique `.lean` module paths and toolchain consistency across closure
        self._check_closure_invariants(
            reference, session.lookup, expected_toolchain=spec.toolchain, mathlib=toolchain.mathlib
        )

        next_stack = stack | {reference}

        # Verify transitive dependencies (CONTEXT or PROOF)
        dep_nodes: list[_VerifiedNode] = []
        for dep_ref in spec.dependencies:
            dep_contrib = session.lookup.get(dep_ref)
            if dep_contrib is None:
                raise _VerificationFailure(f"missing dependency '{dep_ref}'")
            if dep_contrib.lean is None or dep_contrib.lean.role not in _ALLOWED_DEPENDENCY_ROLES:
                raise _VerificationFailure(
                    f"dependency '{dep_ref}' must be a Lean context or proof artifact"
                )
            dep_nodes.append(
                self._compile_and_verify_node(
                    reference=dep_ref,
                    session=session,
                    stack=next_stack,
                )
            )

        # Verify & seal assumptions (STATEMENT)
        assumption_nodes: list[_VerifiedNode] = []
        for assumed_ref in spec.assumptions:
            assumed_contrib = session.lookup.get(assumed_ref)
            if assumed_contrib is None:
                raise _VerificationFailure(f"missing assumption '{assumed_ref}'")
            if assumed_contrib.lean is None or assumed_contrib.lean.role is not LeanRole.STATEMENT:
                raise _VerificationFailure(
                    f"assumption '{assumed_ref}' must be a Lean statement artifact"
                )
            assumption_nodes.append(
                self._compile_and_verify_node(
                    reference=assumed_ref,
                    session=session,
                    stack=next_stack,
                )
            )

        # Verify target statement independently (if present)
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
                stack=next_stack,
            )

        # Collect ordered upstream .olean files (deps first, then sealed assumptions)
        dep_oleans = _collect_upstream_oleans(dep_nodes, assumption_nodes)

        # Track transitive assumptions & allowed assumption declaration names
        transitive_assumptions_set: set[ArtifactRef] = set(spec.assumptions)
        assumption_decl_names: set[str] = set()
        for dep_node in dep_nodes:
            transitive_assumptions_set.update(dep_node.transitive_assumptions)
            assumption_decl_names.update(dep_node.assumption_decl_names)
        for assumption_node in assumption_nodes:
            transitive_assumptions_set.update(assumption_node.transitive_assumptions)
            assumption_decl_names.update(assumption_node.assumption_decl_names)
            if assumption_node.declaration is not None:
                assumption_decl_names.add(assumption_node.declaration)

        # Compile this artifact in a separate throwaway directory (never exposing trusted store)
        slot_name = f"artifact_{len(session.verified_cache)}_{_safe_dir_label(reference)}"
        trusted_artifact_dir = session.trusted_store_dir / slot_name
        trusted_artifact_dir.mkdir(parents=True, exist_ok=True)
        self_oleans = self._compile_artifact_files(
            contribution=contribution,
            dep_oleans=dep_oleans,
            trusted_out_dir=trusted_artifact_dir / "compiled",
            toolchain=toolchain,
            deadline=session.deadline,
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
        checker_ro_paths = (session.trusted_store_dir,)

        if spec.role is LeanRole.CONTEXT:
            response = self._run_checker(
                toolchain=toolchain,
                work_dir=checker_work_dir,
                ro_paths=checker_ro_paths,
                deadline=session.deadline,
                payload={
                    "command": "verify_context",
                    "sysroot": str(toolchain.sysroot),
                    "dep_oleans": [entry.to_json() for entry in dep_oleans],
                    "self_oleans": [entry.to_json() for entry in self_oleans],
                    "allowed_assumptions": sorted(assumption_decl_names),
                },
            )
            node = _VerifiedNode(
                role=spec.role,
                declaration=None,
                self_oleans=self_oleans,
                dep_oleans=dep_oleans,
                sealed_entrypoint_olean=None,
                axioms=_extract_axioms(response),
                transitive_assumptions=tuple(sorted(transitive_assumptions_set)),
                assumption_decl_names=frozenset(assumption_decl_names),
            )
        elif spec.role is LeanRole.STATEMENT:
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
            sealed_sha256, _ = self._copy_untrusted_olean(
                sealed_staging_out,
                sealed_out,
                root_dir=sealed_staging_root,
                rel_path=spec.entrypoint,
                require_olean_magic=True,
                remaining_artifact_bytes=self._max_olean_bytes,
            )
            node = _VerifiedNode(
                role=spec.role,
                declaration=spec.declaration,
                self_oleans=self_oleans,
                dep_oleans=dep_oleans,
                sealed_entrypoint_olean=_OleanEntry(
                    module=entrypoint_olean.module,
                    path=sealed_out,
                    sha256=sealed_sha256,
                ),
                axioms=_extract_axioms(response),
                transitive_assumptions=tuple(sorted(transitive_assumptions_set)),
                assumption_decl_names=frozenset(assumption_decl_names),
            )
        else:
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
                payload=request,
            )
            node = _VerifiedNode(
                role=spec.role,
                declaration=spec.declaration,
                self_oleans=self_oleans,
                dep_oleans=dep_oleans,
                sealed_entrypoint_olean=None,
                axioms=_extract_axioms(response),
                transitive_assumptions=tuple(sorted(transitive_assumptions_set)),
                assumption_decl_names=frozenset(assumption_decl_names),
            )

        session.verified_cache[reference] = node
        return node

    def _check_closure_invariants(
        self,
        root_ref: ArtifactRef,
        lookup: ContributionLookup,
        *,
        expected_toolchain: str,
        mathlib: MathlibInstallation | None,
    ) -> None:
        visited: set[ArtifactRef] = set()
        seen_paths: dict[str, tuple[ArtifactRef, str]] = {}

        def walk(ref: ArtifactRef, path_stack: frozenset[ArtifactRef]) -> None:
            if ref in path_stack:
                raise _VerificationFailure(f"cyclic Lean dependency involving '{ref}'")
            if ref in visited:
                return
            visited.add(ref)
            contribution = lookup.get(ref)
            if contribution is None:
                raise _VerificationFailure(f"missing referenced artifact '{ref}'")
            if contribution.lean is None:
                raise _VerificationFailure(f"referenced artifact '{ref}' has no LeanSpec")
            if contribution.lean.toolchain != expected_toolchain:
                raise _VerificationFailure(
                    f"toolchain mismatch: '{ref}' pins '{contribution.lean.toolchain}', "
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

            next_stack = path_stack | {ref}
            for upstream_ref in (*contribution.lean.dependencies, *contribution.lean.assumptions):
                walk(upstream_ref, next_stack)

        walk(root_ref, frozenset())

    def _compile_artifact_files(
        self,
        *,
        contribution: Contribution,
        dep_oleans: tuple[_OleanEntry, ...],
        trusted_out_dir: Path,
        toolchain: _ToolchainInfo,
        deadline: float,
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
                    compiled.append(
                        _OleanEntry(
                            module=_path_to_module(rel_path),
                            path=trusted_olean,
                            sha256=olean_sha256,
                            sidecars=tuple(sidecars),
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

        tempdir = tempfile.TemporaryDirectory(prefix="discovery_net_checker_")
        checker_dir = Path(tempdir.name).resolve()
        checker_src = checker_dir / CHECKER_MODULE_PATH
        checker_src.parent.mkdir(parents=True, exist_ok=True)
        checker_source = load_checker_lean_source()
        checker_src.write_text(checker_source, encoding="utf-8")
        checker_olean = checker_src.with_suffix(".olean")
        checker_runner = checker_dir / "RunChecker.lean"
        checker_runner.write_text(CHECKER_RUNNER_SOURCE, encoding="utf-8")

        home_dir = checker_dir / "home"
        home_dir.mkdir(parents=True, exist_ok=True)
        clean_env = _clean_subprocess_env(lean_path=str(libdir), home_dir=home_dir)
        checker_executable: Path | None = None
        leanc_path = sysroot / "bin" / "leanc"
        checker_build_timeout = max(self._timeout_seconds, 60.0)
        try:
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
        )
        return self._toolchain_info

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


def _index_candidates(
    lookup: ContributionLookup,
) -> tuple[dict[ArtifactRef, tuple[ArtifactRef, ...]], dict[ArtifactRef, tuple[ArtifactRef, ...]]]:
    proofs: defaultdict[ArtifactRef, list[ArtifactRef]] = defaultdict(list)
    refutations: defaultdict[ArtifactRef, list[ArtifactRef]] = defaultdict(list)
    for ref, contrib in lookup.all_contributions():
        if contrib.lean is None or contrib.lean.target is None:
            continue
        if contrib.lean.role is LeanRole.PROOF:
            proofs[contrib.lean.target].append(ref)
        elif contrib.lean.role is LeanRole.REFUTATION:
            refutations[contrib.lean.target].append(ref)
    return (
        {target: tuple(refs) for target, refs in proofs.items()},
        {target: tuple(refs) for target, refs in refutations.items()},
    )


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
