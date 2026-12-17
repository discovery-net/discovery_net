"""Lean verifier facade and session orchestration."""

from __future__ import annotations

import math
import tempfile
import time
import weakref
from collections import defaultdict
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final, final

from discovery_net.knowledge_graph import (
    ArtifactRef,
    Contribution,
    ContributionKind,
    LeanRole,
    validate_lean_module_path,
)
from discovery_net.verification._mathlib import MathlibInstallation

from .artifacts import (
    _collect_upstream_oleans,
    _file_sha256,
    _materialize_oleans,
    _OleanEntry,
    _safe_dir_label,
    _set_tree_writable,
    _verify_olean_digests,
)
from .artifacts import _VerifiedNode as _VerifiedNode
from .certificates import VerificationResult as VerificationResult
from .certificates import VerificationStatus as VerificationStatus
from .certificates import _UnverifiableError as _UnverifiableError
from .certificates import _VerificationFailure
from .checker import check
from .compiler import Runtime, _path_to_module
from .lookup import ContributionLookup as ContributionLookup
from .lookup import ContributionSource as ContributionSource
from .lookup import _as_lookup
from .process_limits import Limits
from .sandbox import _wrap_with_os_sandbox as _wrap_with_os_sandbox
from .toolchain import _require_matching_toolchain, _ToolchainInfo, discover

_ALLOWED_DEPENDENCY_ROLES: Final = frozenset({LeanRole.CONTEXT, LeanRole.PROOF})
_OLEAN_MODULE_SIDECAR_SUFFIXES: Final[tuple[str, ...]] = (".server", ".private")
_BUDGET_EXHAUSTED_MARKER: Final = "overall verification time budget exhausted"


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
        "_checker_finalizer",
        "_lean_binary",
        "_limits",
        "_mathlib_root",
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
        memory_max_bytes: int = 2 << 30,
        max_output_bytes: int = 4 << 20,
        max_olean_bytes: int = 64 << 20,
        max_artifact_olean_bytes: int = 128 << 20,
        max_tmpfs_bytes: int = 128 << 20,
        max_pids: int = 64,
        checker_max_heartbeats: int = 200_000_000,
        cgroup_root: Path | None = None,
        limits: Limits | None = None,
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
        self._limits = limits or Limits(
            memory_max_bytes,
            max_output_bytes,
            max_olean_bytes,
            max_artifact_olean_bytes,
            max_tmpfs_bytes,
            max_pids,
            checker_max_heartbeats,
            cgroup_root,
        )
        self._lean_binary = lean_binary
        self._mathlib_root = mathlib_root
        self._timeout_seconds = float(timeout_seconds)
        self._total_timeout_seconds = float(total_timeout_seconds)
        self._allow_unsandboxed = allow_unsandboxed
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
            session_dir = Path(session_root).resolve()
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
                failure_kind=error.failure_kind,
                status=VerificationStatus.UNVERIFIABLE,
                role=spec.role,
                declaration=spec.declaration,
                target=spec.target,
                reason=str(error),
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
        self_oleans = self._runtime(toolchain, session.deadline).compile(
            contribution, dep_oleans, trusted_artifact_dir / "compiled"
        )
        # Verify SHA-256 integrity of every upstream/target .olean before running trusted checker
        all_checked_entries: list[_OleanEntry] = [*dep_oleans, *self_oleans]
        if target_node is not None:
            all_checked_entries.extend(target_node.dep_oleans)
            all_checked_entries.extend(target_node.self_oleans)
        _verify_olean_digests(all_checked_entries)

        # Run trusted kernel checker (never imports untrusted .oleans)
        checker_work_dir = session.session_dir / f"check_{slot_name}"
        checker_work_dir.mkdir(parents=True, exist_ok=True)

        if spec.role is LeanRole.CONTEXT:
            response = self._run_checker(
                toolchain=toolchain,
                work_dir=checker_work_dir,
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
            sealed_root = trusted_artifact_dir / "sealed"
            sealed_out = sealed_root / Path(spec.entrypoint).with_suffix(".olean")
            sealed_out.parent.mkdir(parents=True, exist_ok=True)
            verified_deps_dir = checker_work_dir / "verified_deps_for_seal"
            _materialize_oleans(verified_deps_dir, (*dep_oleans, *helper_oleans))
            response = self._run_checker(
                toolchain=toolchain,
                work_dir=checker_work_dir,
                deadline=session.deadline,
                payload={
                    "command": "verify_and_seal_statement",
                    "sysroot": str(toolchain.sysroot),
                    "dep_oleans": [entry.to_json() for entry in dep_oleans],
                    "helper_oleans": [entry.to_json() for entry in helper_oleans],
                    "entrypoint_olean": entrypoint_olean.to_json(),
                    "declaration": spec.declaration,
                    "sealed_out_path": str(sealed_out),
                    "verified_olean_dirs": [str(verified_deps_dir)],
                    "allowed_assumptions": sorted(assumption_decl_names),
                },
            )
            node = _VerifiedNode(
                role=spec.role,
                declaration=spec.declaration,
                self_oleans=self_oleans,
                dep_oleans=dep_oleans,
                sealed_entrypoint_olean=_OleanEntry(
                    module=entrypoint_olean.module,
                    path=sealed_out,
                    sha256=_file_sha256(sealed_out),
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

    def _ensure_toolchain(self, *, deadline: float | None = None) -> _ToolchainInfo:
        if self._toolchain_info is None:
            temp = tempfile.TemporaryDirectory()
            try:
                self._toolchain_info = discover(
                    self._lean_binary,
                    self._mathlib_root,
                    Path(temp.name).resolve(),
                    deadline or time.monotonic() + self._total_timeout_seconds,
                )
                self._checker_finalizer = weakref.finalize(self, _cleanup_tempdir_obj, temp)
            except BaseException:
                _cleanup_tempdir_obj(temp)
                raise
        return self._toolchain_info

    def _runtime(self, tool: _ToolchainInfo, end: float) -> Runtime:
        return Runtime(tool, self._limits, end, self._timeout_seconds, self._allow_unsandboxed)

    def _run_checker(
        self,
        *,
        toolchain: _ToolchainInfo,
        work_dir: Path,
        deadline: float,
        payload: dict[str, object],
    ) -> dict[str, object]:
        return check(self._runtime(toolchain, deadline), work_dir, payload)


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


def _check_session_deadline(session: _VerificationSession) -> None:
    if time.monotonic() >= session.deadline:
        raise _UnverifiableError(_BUDGET_EXHAUSTED_MARKER)


def _extract_axioms(response: dict[str, object]) -> tuple[str, ...]:
    raw = response.get("axioms")
    if not isinstance(raw, list):
        return ()
    return tuple(str(item) for item in raw if isinstance(item, str))
