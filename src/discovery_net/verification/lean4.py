"""Deterministic, anti-spoofing Lean 4 verifier facade and orchestration."""

from __future__ import annotations

import shutil
import sys
import tempfile
import time
import weakref
from collections import defaultdict
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final, final

from discovery_net.indexing import KnowledgeGraphIndex
from discovery_net.knowledge_graph import ArtifactRef, Contribution, ContributionKind, LeanRole
from discovery_net.ledger.reader import ArtifactLedgerSnapshot
from discovery_net.verification.certificates import (
    DEFAULT_CHECKER_MAX_HEARTBEATS,
    DEFAULT_CHECKER_MAX_REC_DEPTH,
    DEFAULT_MAX_ARTIFACT_OLEAN_BYTES,
    DEFAULT_MAX_CHECKER_RESPONSE_BYTES,
    DEFAULT_MAX_OLEAN_BYTES,
    DEFAULT_MAX_OUTPUT_BYTES,
    DEFAULT_MAX_PIDS,
    DEFAULT_MAX_TMPFS_BYTES,
    DEFAULT_MEMORY_MAX_BYTES,
    ContributionLookup,
    FailureKind,
    OleanEntry,
    ResourcePolicy,
    UnverifiableError,
    VerificationFailure,
    VerificationResult,
    VerificationStatus,
    VerifiedNode,
)
from discovery_net.verification.checker import (
    CheckerExecutionContext,
    build_context_request,
    build_proof_request,
    build_statement_request,
    extract_axioms,
    run_checker,
)
from discovery_net.verification.closure import check_closure_invariants
from discovery_net.verification.compiler import (
    CompileContext,
    collect_upstream_oleans,
    compile_artifact_files,
    file_sha256,
    materialize_oleans,
    set_tree_readonly,
    set_tree_writable,
    verify_olean_digests,
)
from discovery_net.verification.process_limits import (
    BUDGET_EXHAUSTED_MARKER,
    check_deadline,
    resolve_default_cgroup_root,
)
from discovery_net.verification.sandbox import SandboxPaths, wrap_with_os_sandbox
from discovery_net.verification.toolchain import (
    ToolchainInfo,
    build_toolchain_info,
    require_matching_toolchain,
)

# Backwards-compatible aliases used by existing unit tests.
_UnverifiableError = UnverifiableError
_VerificationFailure = VerificationFailure
_VerifiedNode = VerifiedNode
_ALLOWED_DEPENDENCY_ROLES: Final = frozenset({LeanRole.CONTEXT, LeanRole.PROOF})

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
        return tuple(
            (indexed.artifact_ref, indexed.artifact)
            for indexed in self.index.contributions()
            if isinstance(indexed.artifact, Contribution)
        )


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


@dataclass(slots=True)
class _VerificationSession:
    lookup: ContributionLookup
    session_dir: Path
    trusted_store_dir: Path
    deadline: float
    proofs_by_target: Mapping[ArtifactRef, tuple[ArtifactRef, ...]]
    refutations_by_target: Mapping[ArtifactRef, tuple[ArtifactRef, ...]]
    verified_cache: dict[ArtifactRef, VerifiedNode]
    result_cache: dict[ArtifactRef, VerificationResult]
    statement_discharged_cache: dict[ArtifactRef, bool]
    statement_refuted_cache: dict[ArtifactRef, bool]


@dataclass(frozen=True, slots=True)
class _AssumptionEval:
    discharged: tuple[ArtifactRef, ...]
    undischarged: tuple[ArtifactRef, ...]
    refuted: tuple[ArtifactRef, ...]
    inconclusive: tuple[str, ...]
    hit_cycle: bool


@final
class LeanVerifier:
    """Verifies Lean 4 contributions via isolated compilation and kernel replay."""

    __slots__ = (
        "__weakref__",
        "_checker_finalizer",
        "_lean_binary",
        "_mathlib_root",
        "_policy",
        "_toolchain_info",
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
        max_checker_response_bytes: int = DEFAULT_MAX_CHECKER_RESPONSE_BYTES,
        checker_max_heartbeats: int = DEFAULT_CHECKER_MAX_HEARTBEATS,
        checker_max_rec_depth: int = DEFAULT_CHECKER_MAX_REC_DEPTH,
        cgroup_root: Path | None = None,
        resource_policy: ResourcePolicy | None = None,
    ) -> None:
        """Configure a lazy Lean 4 verifier without probing the host toolchain yet."""
        if not isinstance(lean_binary, str) or not lean_binary.strip():
            raise ValueError("lean_binary must not be blank")
        resolved_cgroup = cgroup_root if cgroup_root is not None else resolve_default_cgroup_root()
        self._policy = (
            resource_policy
            if resource_policy is not None
            else ResourcePolicy(
                timeout_seconds=timeout_seconds,
                total_timeout_seconds=total_timeout_seconds,
                memory_max_bytes=memory_max_bytes,
                max_output_bytes=max_output_bytes,
                max_olean_bytes=max_olean_bytes,
                max_artifact_olean_bytes=max_artifact_olean_bytes,
                max_tmpfs_bytes=max_tmpfs_bytes,
                max_pids=max_pids,
                max_checker_response_bytes=max_checker_response_bytes,
                checker_max_heartbeats=checker_max_heartbeats,
                checker_max_rec_depth=checker_max_rec_depth,
                cgroup_root=resolved_cgroup,
                allow_unsandboxed=allow_unsandboxed,
            )
        )
        self._lean_binary = lean_binary
        self._mathlib_root = mathlib_root
        self._toolchain_info: ToolchainInfo | None = None
        self._checker_finalizer: (
            weakref.finalize[[tempfile.TemporaryDirectory[str]], object] | None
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
        deadline = time.monotonic() + self._policy.total_timeout_seconds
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
        if contribution is None or contribution.lean is None:
            return _missing_or_non_lean_result(reference, contribution), False
        node, error_result = self._compile_node_or_result(reference, contribution, session)
        if error_result is not None:
            session.result_cache[reference] = error_result
            return error_result, False
        assert node is not None
        return self._finalize_verified_node(
            reference=reference,
            contribution=contribution,
            node=node,
            session=session,
            discharge_stack=discharge_stack | {reference},
        )

    def _compile_node_or_result(
        self,
        reference: ArtifactRef,
        contribution: Contribution,
        session: _VerificationSession,
    ) -> tuple[VerifiedNode | None, VerificationResult | None]:
        assert contribution.lean is not None
        spec = contribution.lean
        try:
            node = self._compile_and_verify_node(
                reference=reference,
                session=session,
                stack=frozenset(),
            )
            return node, None
        except VerificationFailure as error:
            return None, _result(reference, spec, VerificationStatus.FAILED, reason=str(error))
        except UnverifiableError as error:
            return None, _result(
                reference,
                spec,
                VerificationStatus.UNVERIFIABLE,
                reason=str(error),
                failure_kind=error.failure_kind,
            )
        # lint-reason: preserve baseline fail-closed UNVERIFIABLE boundary
        except Exception as error:
            return None, _result(
                reference,
                spec,
                VerificationStatus.UNVERIFIABLE,
                reason=f"unexpected verifier error: {error}",
                failure_kind=FailureKind.OPERATIONAL_ERROR,
            )

    def _finalize_verified_node(
        self,
        *,
        reference: ArtifactRef,
        contribution: Contribution,
        node: VerifiedNode,
        session: _VerificationSession,
        discharge_stack: frozenset[ArtifactRef],
    ) -> tuple[VerificationResult, bool]:
        assert contribution.lean is not None
        spec = contribution.lean
        try:
            if spec.role is LeanRole.STATEMENT:
                return self._finalize_statement_result(
                    reference=reference,
                    contribution=contribution,
                    node=node,
                    session=session,
                    discharge_stack=discharge_stack,
                )
            return self._finalize_non_statement_result(
                reference=reference,
                contribution=contribution,
                node=node,
                session=session,
                discharge_stack=discharge_stack,
            )
        except UnverifiableError as error:
            return (
                _result(
                    reference,
                    spec,
                    VerificationStatus.UNVERIFIABLE,
                    axioms=node.axioms,
                    reason=str(error),
                    failure_kind=error.failure_kind,
                ),
                False,
            )

    def _finalize_non_statement_result(
        self,
        *,
        reference: ArtifactRef,
        contribution: Contribution,
        node: VerifiedNode,
        session: _VerificationSession,
        discharge_stack: frozenset[ArtifactRef],
    ) -> tuple[VerificationResult, bool]:
        assert contribution.lean is not None
        spec = contribution.lean
        base_status = (
            VerificationStatus.WELL_FORMED
            if spec.role is LeanRole.CONTEXT
            else VerificationStatus.VERIFIED
        )
        if not node.transitive_assumptions:
            outcome = _result(reference, spec, base_status, axioms=node.axioms)
            session.result_cache[reference] = outcome
            return outcome, False
        evaluated = self._evaluate_assumptions(
            assumptions=node.transitive_assumptions,
            session=session,
            discharge_stack=discharge_stack,
        )
        outcome = _build_assumption_outcome(reference, spec, node, base_status, evaluated)
        if _should_cache_outcome(outcome, evaluated.hit_cycle):
            session.result_cache[reference] = outcome
        return outcome, evaluated.hit_cycle

    def _finalize_statement_result(
        self,
        *,
        reference: ArtifactRef,
        contribution: Contribution,
        node: VerifiedNode,
        session: _VerificationSession,
        discharge_stack: frozenset[ArtifactRef],
    ) -> tuple[VerificationResult, bool]:
        assert contribution.lean is not None
        spec = contribution.lean
        is_refuted, refute_cycle, refute_inc = self._is_assumption_refuted(
            assumed_ref=reference,
            session=session,
            discharge_stack=discharge_stack,
        )
        if is_refuted:
            failed = _result(
                reference,
                spec,
                VerificationStatus.FAILED,
                axioms=node.axioms,
                refuted_assumptions=(reference,),
                reason=f"statement '{reference}' was refuted",
            )
            session.result_cache[reference] = failed
            return failed, False
        dep_eval = self._evaluate_statement_deps(node, session, discharge_stack)
        early = _early_statement_dep_outcome(reference, spec, node, dep_eval, refute_cycle, session)
        if early is not None:
            return early
        return self._resolve_statement_discharge(
            reference=reference,
            contribution=contribution,
            node=node,
            dep_eval=dep_eval,
            refute_cycle=refute_cycle,
            refute_inc=refute_inc,
            session=session,
            discharge_stack=discharge_stack,
        )

    def _evaluate_statement_deps(
        self,
        node: VerifiedNode,
        session: _VerificationSession,
        discharge_stack: frozenset[ArtifactRef],
    ) -> _AssumptionEval:
        if not node.transitive_assumptions:
            return _AssumptionEval((), (), (), (), False)
        return self._evaluate_assumptions(
            assumptions=node.transitive_assumptions,
            session=session,
            discharge_stack=discharge_stack,
        )

    def _resolve_statement_discharge(
        self,
        *,
        reference: ArtifactRef,
        contribution: Contribution,
        node: VerifiedNode,
        dep_eval: _AssumptionEval,
        refute_cycle: bool,
        refute_inc: str | None,
        session: _VerificationSession,
        discharge_stack: frozenset[ArtifactRef],
    ) -> tuple[VerificationResult, bool]:
        assert contribution.lean is not None
        spec = contribution.lean
        base_cycle = refute_cycle or dep_eval.hit_cycle
        if refute_inc is not None:
            return (
                _result(
                    reference,
                    spec,
                    VerificationStatus.UNVERIFIABLE,
                    axioms=node.axioms,
                    discharged_assumptions=dep_eval.discharged,
                    reason=refute_inc,
                ),
                base_cycle,
            )
        if contribution.kind is ContributionKind.AXIOM:
            return _cache_if_acyclic(
                reference,
                _result(
                    reference,
                    spec,
                    VerificationStatus.WELL_FORMED,
                    axioms=node.axioms,
                    discharged_assumptions=dep_eval.discharged,
                ),
                base_cycle,
                session,
            )
        is_discharged, dis_cycle, dis_inc = self._is_assumption_discharged(
            assumed_ref=reference,
            session=session,
            discharge_stack=discharge_stack,
        )
        hit_cycle = base_cycle or dis_cycle
        if is_discharged:
            verified = _result(
                reference,
                spec,
                VerificationStatus.VERIFIED,
                axioms=node.axioms,
                discharged_assumptions=dep_eval.discharged,
            )
            session.result_cache[reference] = verified
            return verified, False
        if dis_inc is not None:
            return (
                _result(
                    reference,
                    spec,
                    VerificationStatus.UNVERIFIABLE,
                    axioms=node.axioms,
                    discharged_assumptions=dep_eval.discharged,
                    reason=dis_inc,
                ),
                hit_cycle,
            )
        return _cache_if_acyclic(
            reference,
            _result(
                reference,
                spec,
                VerificationStatus.WELL_FORMED,
                axioms=node.axioms,
                discharged_assumptions=dep_eval.discharged,
            ),
            hit_cycle,
            session,
        )

    def _evaluate_assumptions(
        self,
        *,
        assumptions: tuple[ArtifactRef, ...],
        session: _VerificationSession,
        discharge_stack: frozenset[ArtifactRef],
    ) -> _AssumptionEval:
        discharged: list[ArtifactRef] = []
        undischarged: list[ArtifactRef] = []
        refuted: list[ArtifactRef] = []
        inconclusive: list[str] = []
        hit_cycle = False
        for assumed_ref in assumptions:
            check_deadline(session.deadline)
            hit_cycle = self._classify_one_assumption(
                assumed_ref=assumed_ref,
                session=session,
                discharge_stack=discharge_stack,
                discharged=discharged,
                undischarged=undischarged,
                refuted=refuted,
                inconclusive=inconclusive,
                hit_cycle=hit_cycle,
            )
        return _AssumptionEval(
            tuple(discharged),
            tuple(undischarged),
            tuple(refuted),
            tuple(inconclusive),
            hit_cycle,
        )

    def _classify_one_assumption(
        self,
        *,
        assumed_ref: ArtifactRef,
        session: _VerificationSession,
        discharge_stack: frozenset[ArtifactRef],
        discharged: list[ArtifactRef],
        undischarged: list[ArtifactRef],
        refuted: list[ArtifactRef],
        inconclusive: list[str],
        hit_cycle: bool,
    ) -> bool:
        assumed_contrib = session.lookup.get(assumed_ref)
        if assumed_contrib is None:
            undischarged.append(assumed_ref)
            return hit_cycle
        is_refuted, refute_cycle, refute_inc = self._is_assumption_refuted(
            assumed_ref=assumed_ref,
            session=session,
            discharge_stack=discharge_stack,
        )
        hit_cycle = hit_cycle or refute_cycle
        if is_refuted:
            refuted.append(assumed_ref)
            return hit_cycle
        if refute_inc is not None:
            inconclusive.append(refute_inc)
            undischarged.append(assumed_ref)
            return hit_cycle
        if assumed_contrib.kind is ContributionKind.AXIOM:
            undischarged.append(assumed_ref)
            return hit_cycle
        is_discharged, dis_cycle, dis_inc = self._is_assumption_discharged(
            assumed_ref=assumed_ref,
            session=session,
            discharge_stack=discharge_stack,
        )
        if is_discharged:
            discharged.append(assumed_ref)
            return hit_cycle or dis_cycle
        if dis_inc is not None:
            inconclusive.append(dis_inc)
        undischarged.append(assumed_ref)
        return hit_cycle or dis_cycle

    def _is_assumption_refuted(
        self,
        *,
        assumed_ref: ArtifactRef,
        session: _VerificationSession,
        discharge_stack: frozenset[ArtifactRef],
    ) -> tuple[bool, bool, str | None]:
        return self._search_candidates(
            assumed_ref=assumed_ref,
            candidates=session.refutations_by_target.get(assumed_ref, ()),
            cache=session.statement_refuted_cache,
            kind_label="refutation",
            session=session,
            discharge_stack=discharge_stack,
        )

    def _is_assumption_discharged(
        self,
        *,
        assumed_ref: ArtifactRef,
        session: _VerificationSession,
        discharge_stack: frozenset[ArtifactRef],
    ) -> tuple[bool, bool, str | None]:
        return self._search_candidates(
            assumed_ref=assumed_ref,
            candidates=session.proofs_by_target.get(assumed_ref, ()),
            cache=session.statement_discharged_cache,
            kind_label="proof",
            session=session,
            discharge_stack=discharge_stack,
        )

    def _search_candidates(
        self,
        *,
        assumed_ref: ArtifactRef,
        candidates: tuple[ArtifactRef, ...],
        cache: dict[ArtifactRef, bool],
        kind_label: str,
        session: _VerificationSession,
        discharge_stack: frozenset[ArtifactRef],
    ) -> tuple[bool, bool, str | None]:
        cached = cache.get(assumed_ref)
        if cached is not None:
            return cached, False, None
        hit_cycle = False
        first_inconclusive: str | None = None
        for candidate_ref in candidates:
            check_deadline(session.deadline)
            if candidate_ref in discharge_stack:
                hit_cycle = True
                continue
            cand_result, cand_cycle = self._run_one_candidate(
                candidate_ref, assumed_ref, session, discharge_stack
            )
            if cand_result is None:
                continue
            if cand_result.status is VerificationStatus.VERIFIED:
                cache[assumed_ref] = True
                return True, False, None
            first_inconclusive = _capture_candidate_inconclusive(
                cand_result, candidate_ref, assumed_ref, kind_label, first_inconclusive
            )
            hit_cycle = hit_cycle or cand_cycle
        if not hit_cycle and first_inconclusive is None:
            cache[assumed_ref] = False
        return False, hit_cycle, first_inconclusive

    def _run_one_candidate(
        self,
        candidate_ref: ArtifactRef,
        assumed_ref: ArtifactRef,
        session: _VerificationSession,
        discharge_stack: frozenset[ArtifactRef],
    ) -> tuple[VerificationResult | None, bool]:
        try:
            result, cand_cycle = self._verify_with_discharge(
                reference=candidate_ref,
                session=session,
                discharge_stack=discharge_stack | {assumed_ref},
            )
        except UnverifiableError:
            raise
        except Exception:  # lint-reason: isolate candidate failure during baseline discharge search
            check_deadline(session.deadline)
            return None, False
        check_deadline(session.deadline)
        return result, cand_cycle

    def _compile_and_verify_node(
        self,
        *,
        reference: ArtifactRef,
        session: _VerificationSession,
        stack: frozenset[ArtifactRef],
    ) -> VerifiedNode:
        cached = session.verified_cache.get(reference)
        if cached is not None:
            return cached
        if reference in stack:
            raise VerificationFailure(f"cyclic Lean reference involving '{reference}'")
        contribution = _require_lean_contribution(reference, session.lookup)
        assert contribution.lean is not None
        spec = contribution.lean
        toolchain = self._ensure_toolchain(deadline=session.deadline)
        require_matching_toolchain(spec.toolchain, toolchain.version)
        check_closure_invariants(
            reference,
            session.lookup,
            expected_toolchain=spec.toolchain,
            mathlib=toolchain.mathlib,
        )
        next_stack = stack | {reference}
        dep_nodes = self._verify_dependencies(spec.dependencies, session, next_stack)
        assumption_nodes = self._verify_assumptions(spec.assumptions, session, next_stack)
        target_node = self._verify_target(reference, contribution, session, next_stack)
        node = self._compile_and_replay_single(
            reference=reference,
            contribution=contribution,
            dep_nodes=dep_nodes,
            assumption_nodes=assumption_nodes,
            target_node=target_node,
            toolchain=toolchain,
            session=session,
        )
        session.verified_cache[reference] = node
        return node

    def _verify_dependencies(
        self,
        dep_refs: tuple[ArtifactRef, ...],
        session: _VerificationSession,
        next_stack: frozenset[ArtifactRef],
    ) -> list[VerifiedNode]:
        nodes: list[VerifiedNode] = []
        for dep_ref in dep_refs:
            dep_contrib = session.lookup.get(dep_ref)
            if dep_contrib is None:
                raise VerificationFailure(f"missing dependency '{dep_ref}'")
            if dep_contrib.lean is None or dep_contrib.lean.role not in _ALLOWED_DEPENDENCY_ROLES:
                raise VerificationFailure(
                    f"dependency '{dep_ref}' must be a Lean context or proof artifact"
                )
            nodes.append(
                self._compile_and_verify_node(reference=dep_ref, session=session, stack=next_stack)
            )
        return nodes

    def _verify_assumptions(
        self,
        assumption_refs: tuple[ArtifactRef, ...],
        session: _VerificationSession,
        next_stack: frozenset[ArtifactRef],
    ) -> list[VerifiedNode]:
        nodes: list[VerifiedNode] = []
        for assumed_ref in assumption_refs:
            assumed_contrib = session.lookup.get(assumed_ref)
            if assumed_contrib is None:
                raise VerificationFailure(f"missing assumption '{assumed_ref}'")
            if assumed_contrib.lean is None or assumed_contrib.lean.role is not LeanRole.STATEMENT:
                raise VerificationFailure(
                    f"assumption '{assumed_ref}' must be a Lean statement artifact"
                )
            nodes.append(
                self._compile_and_verify_node(
                    reference=assumed_ref,
                    session=session,
                    stack=next_stack,
                )
            )
        return nodes

    def _verify_target(
        self,
        reference: ArtifactRef,
        contribution: Contribution,
        session: _VerificationSession,
        next_stack: frozenset[ArtifactRef],
    ) -> VerifiedNode | None:
        assert contribution.lean is not None
        spec = contribution.lean
        if spec.target is None:
            return None
        target_contrib = session.lookup.get(spec.target)
        if target_contrib is None:
            raise VerificationFailure(f"missing target '{spec.target}'")
        if target_contrib.lean is None or target_contrib.lean.role is not LeanRole.STATEMENT:
            raise VerificationFailure(f"target '{spec.target}' must be a Lean statement artifact")
        if target_contrib.lean.toolchain != spec.toolchain:
            raise VerificationFailure(
                f"toolchain mismatch between '{reference}' and target '{spec.target}'"
            )
        return self._compile_and_verify_node(
            reference=spec.target,
            session=session,
            stack=next_stack,
        )

    def _compile_and_replay_single(
        self,
        *,
        reference: ArtifactRef,
        contribution: Contribution,
        dep_nodes: list[VerifiedNode],
        assumption_nodes: list[VerifiedNode],
        target_node: VerifiedNode | None,
        toolchain: ToolchainInfo,
        session: _VerificationSession,
    ) -> VerifiedNode:
        assert contribution.lean is not None
        dep_oleans = collect_upstream_oleans(dep_nodes, assumption_nodes)
        transitive_assumptions, assumption_decl_names = _collect_assumption_metadata(
            contribution.lean.assumptions, dep_nodes, assumption_nodes
        )
        slot_name = f"artifact_{len(session.verified_cache)}_{_safe_dir_label(reference)}"
        trusted_artifact_dir = session.trusted_store_dir / slot_name
        trusted_artifact_dir.mkdir(parents=True, exist_ok=True)
        self_oleans = compile_artifact_files(
            contribution=contribution,
            dep_oleans=dep_oleans,
            trusted_out_dir=trusted_artifact_dir / "compiled",
            context=CompileContext(
                toolchain=toolchain,
                policy=self._policy,
                deadline=session.deadline,
                wrap_sandbox=self._wrap_sandbox,
                mathlib_configured=self._mathlib_root is not None,
            ),
        )
        _verify_all_digests(dep_oleans, self_oleans, target_node)
        return self._replay_in_checker(
            contribution=contribution,
            dep_oleans=dep_oleans,
            self_oleans=self_oleans,
            target_node=target_node,
            trusted_artifact_dir=trusted_artifact_dir,
            trusted_store_dir=session.trusted_store_dir,
            checker_work_dir=session.session_dir / f"check_{slot_name}",
            toolchain=toolchain,
            deadline=session.deadline,
            transitive_assumptions=transitive_assumptions,
            assumption_decl_names=assumption_decl_names,
        )

    def _replay_in_checker(
        self,
        *,
        contribution: Contribution,
        dep_oleans: tuple[OleanEntry, ...],
        self_oleans: tuple[OleanEntry, ...],
        target_node: VerifiedNode | None,
        trusted_artifact_dir: Path,
        trusted_store_dir: Path,
        checker_work_dir: Path,
        toolchain: ToolchainInfo,
        deadline: float,
        transitive_assumptions: tuple[ArtifactRef, ...],
        assumption_decl_names: frozenset[str],
    ) -> VerifiedNode:
        assert contribution.lean is not None
        spec = contribution.lean
        checker_work_dir.mkdir(parents=True, exist_ok=True)
        sealed_dir = trusted_artifact_dir / "sealed"
        rw_dirs = (sealed_dir,) if spec.role is LeanRole.STATEMENT else ()
        if spec.role is LeanRole.STATEMENT:
            sealed_dir.mkdir(parents=True, exist_ok=True)
        context = CheckerExecutionContext(
            toolchain=toolchain,
            work_dir=checker_work_dir,
            policy=self._policy,
            deadline=deadline,
            wrap_sandbox=self._wrap_sandbox,
            mathlib_configured=self._mathlib_root is not None,
            ro_input_dirs=(trusted_store_dir,),
            rw_output_dirs=rw_dirs,
        )
        if spec.role is LeanRole.CONTEXT:
            response = run_checker(
                context=context,
                payload=build_context_request(
                    sysroot=toolchain.sysroot,
                    dep_oleans=dep_oleans,
                    self_oleans=self_oleans,
                    allowed_assumptions=assumption_decl_names,
                ),
            )
            return VerifiedNode(
                role=spec.role,
                declaration=None,
                self_oleans=self_oleans,
                dep_oleans=dep_oleans,
                sealed_entrypoint_olean=None,
                axioms=extract_axioms(response),
                transitive_assumptions=transitive_assumptions,
                assumption_decl_names=assumption_decl_names,
            )
        if spec.role is LeanRole.STATEMENT:
            return self._replay_statement(
                contribution=contribution,
                dep_oleans=dep_oleans,
                self_oleans=self_oleans,
                trusted_artifact_dir=trusted_artifact_dir,
                context=context,
                transitive_assumptions=transitive_assumptions,
                assumption_decl_names=assumption_decl_names,
            )
        assert spec.declaration is not None
        response = run_checker(
            context=context,
            payload=build_proof_request(
                sysroot=toolchain.sysroot,
                role=spec.role,
                declaration=spec.declaration,
                dep_oleans=dep_oleans,
                self_oleans=self_oleans,
                target_node=target_node,
                allowed_assumptions=assumption_decl_names,
            ),
        )
        return VerifiedNode(
            role=spec.role,
            declaration=spec.declaration,
            self_oleans=self_oleans,
            dep_oleans=dep_oleans,
            sealed_entrypoint_olean=None,
            axioms=extract_axioms(response),
            transitive_assumptions=transitive_assumptions,
            assumption_decl_names=assumption_decl_names,
        )

    def _replay_statement(
        self,
        *,
        contribution: Contribution,
        dep_oleans: tuple[OleanEntry, ...],
        self_oleans: tuple[OleanEntry, ...],
        trusted_artifact_dir: Path,
        context: CheckerExecutionContext,
        transitive_assumptions: tuple[ArtifactRef, ...],
        assumption_decl_names: frozenset[str],
    ) -> VerifiedNode:
        assert contribution.lean is not None
        spec = contribution.lean
        assert spec.declaration is not None
        helper_oleans = self_oleans[:-1]
        entrypoint_olean = self_oleans[-1]
        sealed_out = trusted_artifact_dir / "sealed" / Path(spec.entrypoint).with_suffix(".olean")
        sealed_out.parent.mkdir(parents=True, exist_ok=True)
        verified_deps_dir = context.work_dir / "verified_deps_for_seal"
        materialize_oleans(verified_deps_dir, (*dep_oleans, *helper_oleans))
        response = run_checker(
            context=context,
            payload=build_statement_request(
                sysroot=context.toolchain.sysroot,
                dep_oleans=dep_oleans,
                helper_oleans=helper_oleans,
                entrypoint_olean=entrypoint_olean,
                declaration=spec.declaration,
                sealed_out=sealed_out,
                verified_deps_dir=verified_deps_dir,
                allowed_assumptions=assumption_decl_names,
            ),
        )
        return VerifiedNode(
            role=spec.role,
            declaration=spec.declaration,
            self_oleans=self_oleans,
            dep_oleans=dep_oleans,
            sealed_entrypoint_olean=OleanEntry(
                module=entrypoint_olean.module,
                path=sealed_out,
                sha256=file_sha256(sealed_out),
            ),
            axioms=extract_axioms(response),
            transitive_assumptions=transitive_assumptions,
            assumption_decl_names=assumption_decl_names,
        )

    def _ensure_toolchain(self, *, deadline: float | None = None) -> ToolchainInfo:
        if self._toolchain_info is not None:
            return self._toolchain_info
        info, finalizer = build_toolchain_info(
            owner=self,
            lean_binary=self._lean_binary,
            mathlib_root=self._mathlib_root,
            policy=self._policy,
            deadline=deadline,
            wrap_sandbox=self._wrap_sandbox,
            set_readonly=lambda path: set_tree_readonly(path, preserve_executable=True),
            cleanup_tempdir=_cleanup_tempdir_obj,
        )
        self._toolchain_info = info
        self._checker_finalizer = finalizer
        return info

    def _wrap_sandbox(self, args: tuple[str, ...], paths: SandboxPaths) -> tuple[str, ...]:
        return wrap_with_os_sandbox(
            args,
            paths=paths,
            allow_unsandboxed=self._policy.allow_unsandboxed,
            platform=sys.platform,
            which=shutil.which,
        )


def _wrap_with_os_sandbox(
    args: tuple[str, ...],
    *,
    writable_dir: Path,
    ro_deps_dir: Path,
    sysroot: Path,
    library_paths: tuple[Path, ...] = (),
    allow_unsandboxed: bool = False,
) -> tuple[str, ...]:
    """Compatibility wrapper forwarding platform/which lookups to `sandbox`."""
    return wrap_with_os_sandbox(
        args,
        paths=SandboxPaths(
            writable_dir=writable_dir,
            ro_deps_dir=ro_deps_dir,
            sysroot=sysroot,
            library_paths=library_paths,
        ),
        allow_unsandboxed=allow_unsandboxed,
        platform=sys.platform,
        which=shutil.which,
    )


def _cleanup_tempdir_obj(tempdir: tempfile.TemporaryDirectory[str]) -> None:
    set_tree_writable(Path(tempdir.name))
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


def _require_lean_contribution(reference: ArtifactRef, lookup: ContributionLookup) -> Contribution:
    contribution = lookup.get(reference)
    if contribution is None:
        raise VerificationFailure(f"missing referenced artifact '{reference}'")
    if contribution.lean is None:
        raise VerificationFailure(f"referenced artifact '{reference}' is not a Lean artifact")
    return contribution


def _missing_or_non_lean_result(
    reference: ArtifactRef,
    contribution: Contribution | None,
) -> VerificationResult:
    reason = (
        f"artifact '{reference}' was not found"
        if contribution is None
        else f"artifact '{reference}' does not declare a LeanSpec"
    )
    return VerificationResult(
        artifact_ref=reference,
        status=VerificationStatus.FAILED,
        reason=reason,
    )


def _result(
    reference: ArtifactRef,
    spec: object,
    status: VerificationStatus,
    *,
    axioms: tuple[str, ...] = (),
    undischarged_assumptions: tuple[ArtifactRef, ...] = (),
    discharged_assumptions: tuple[ArtifactRef, ...] = (),
    refuted_assumptions: tuple[ArtifactRef, ...] = (),
    reason: str | None = None,
    failure_kind: FailureKind | None = None,
) -> VerificationResult:
    from discovery_net.knowledge_graph import LeanSpec

    assert isinstance(spec, LeanSpec)
    return VerificationResult(
        artifact_ref=reference,
        status=status,
        role=spec.role,
        declaration=spec.declaration,
        target=spec.target,
        axioms=axioms,
        undischarged_assumptions=undischarged_assumptions,
        discharged_assumptions=discharged_assumptions,
        refuted_assumptions=refuted_assumptions,
        reason=reason,
        failure_kind=failure_kind,
    )


def _build_assumption_outcome(
    reference: ArtifactRef,
    spec: object,
    node: VerifiedNode,
    base_status: VerificationStatus,
    evaluated: _AssumptionEval,
) -> VerificationResult:
    if evaluated.refuted:
        return _result(
            reference,
            spec,
            VerificationStatus.FAILED,
            axioms=node.axioms,
            undischarged_assumptions=evaluated.undischarged,
            discharged_assumptions=evaluated.discharged,
            refuted_assumptions=evaluated.refuted,
            reason=f"assumed statement refuted: {', '.join(evaluated.refuted)}",
        )
    if evaluated.inconclusive:
        return _result(
            reference,
            spec,
            VerificationStatus.UNVERIFIABLE,
            axioms=node.axioms,
            undischarged_assumptions=evaluated.undischarged,
            discharged_assumptions=evaluated.discharged,
            reason="; ".join(evaluated.inconclusive),
        )
    if evaluated.undischarged:
        return _result(
            reference,
            spec,
            VerificationStatus.CONDITIONAL,
            axioms=node.axioms,
            undischarged_assumptions=evaluated.undischarged,
            discharged_assumptions=evaluated.discharged,
        )
    return _result(
        reference,
        spec,
        base_status,
        axioms=node.axioms,
        discharged_assumptions=evaluated.discharged,
    )


def _early_statement_dep_outcome(
    reference: ArtifactRef,
    spec: object,
    node: VerifiedNode,
    dep_eval: _AssumptionEval,
    refute_cycle: bool,
    session: _VerificationSession,
) -> tuple[VerificationResult, bool] | None:
    cycle = refute_cycle or dep_eval.hit_cycle
    if dep_eval.refuted:
        failed = _result(
            reference,
            spec,
            VerificationStatus.FAILED,
            axioms=node.axioms,
            undischarged_assumptions=dep_eval.undischarged,
            discharged_assumptions=dep_eval.discharged,
            refuted_assumptions=dep_eval.refuted,
            reason=f"assumed statement refuted: {', '.join(dep_eval.refuted)}",
        )
        return _cache_if_acyclic(reference, failed, cycle, session)
    if dep_eval.inconclusive:
        return (
            _result(
                reference,
                spec,
                VerificationStatus.UNVERIFIABLE,
                axioms=node.axioms,
                undischarged_assumptions=dep_eval.undischarged,
                discharged_assumptions=dep_eval.discharged,
                reason="; ".join(dep_eval.inconclusive),
            ),
            cycle,
        )
    if dep_eval.undischarged:
        conditional = _result(
            reference,
            spec,
            VerificationStatus.CONDITIONAL,
            axioms=node.axioms,
            undischarged_assumptions=dep_eval.undischarged,
            discharged_assumptions=dep_eval.discharged,
        )
        return _cache_if_acyclic(reference, conditional, cycle, session)
    return None


def _cache_if_acyclic(
    reference: ArtifactRef,
    result: VerificationResult,
    hit_cycle: bool,
    session: _VerificationSession,
) -> tuple[VerificationResult, bool]:
    if not hit_cycle:
        session.result_cache[reference] = result
    return result, hit_cycle


def _should_cache_outcome(outcome: VerificationResult, hit_cycle: bool) -> bool:
    if outcome.status in {VerificationStatus.VERIFIED, VerificationStatus.WELL_FORMED}:
        return True
    return outcome.status is not VerificationStatus.UNVERIFIABLE and not hit_cycle


def _capture_candidate_inconclusive(
    cand_result: VerificationResult,
    candidate_ref: ArtifactRef,
    assumed_ref: ArtifactRef,
    kind_label: str,
    first_inconclusive: str | None,
) -> str | None:
    if cand_result.status is not VerificationStatus.UNVERIFIABLE:
        return first_inconclusive
    detail = cand_result.reason or f"unverifiable candidate {kind_label}"
    if BUDGET_EXHAUSTED_MARKER in detail:
        raise UnverifiableError(detail, failure_kind=FailureKind.BUDGET_EXHAUSTED)
    if first_inconclusive is None:
        return f"inconclusive {kind_label} '{candidate_ref}' for '{assumed_ref}': {detail}"
    return first_inconclusive


def _collect_assumption_metadata(
    direct_assumptions: tuple[ArtifactRef, ...],
    dep_nodes: list[VerifiedNode],
    assumption_nodes: list[VerifiedNode],
) -> tuple[tuple[ArtifactRef, ...], frozenset[str]]:
    transitive: set[ArtifactRef] = set(direct_assumptions)
    decl_names: set[str] = set()
    for dep_node in dep_nodes:
        transitive.update(dep_node.transitive_assumptions)
        decl_names.update(dep_node.assumption_decl_names)
    for assumption_node in assumption_nodes:
        transitive.update(assumption_node.transitive_assumptions)
        decl_names.update(assumption_node.assumption_decl_names)
        if assumption_node.declaration is not None:
            decl_names.add(assumption_node.declaration)
    return tuple(sorted(transitive)), frozenset(decl_names)


def _verify_all_digests(
    dep_oleans: tuple[OleanEntry, ...],
    self_oleans: tuple[OleanEntry, ...],
    target_node: VerifiedNode | None,
) -> None:
    entries: list[OleanEntry] = [*dep_oleans, *self_oleans]
    if target_node is not None:
        entries.extend(target_node.dep_oleans)
        entries.extend(target_node.self_oleans)
    verify_olean_digests(entries)


def _safe_dir_label(reference: ArtifactRef) -> str:
    return "".join(ch for ch in reference[-12:] if ch.isalnum()) or "ref"
