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
from discovery_net.knowledge_graph import (
    ArtifactRef,
    Contribution,
    ContributionKind,
    LeanRole,
    LeanSpec,
)
from discovery_net.ledger.reader import ArtifactLedgerSnapshot
from discovery_net.verification.artifacts import (
    CompiledArtifactBundle,
    collect_upstream_oleans,
    validate_artifact_integrity,
)
from discovery_net.verification.certificates import (
    DEFAULT_COMPILER_FLAGS,
    ContributionLookup,
    EvidenceIdentity,
    FailureKind,
    PipelineCounters,
    ResourcePolicy,
    UnverifiableError,
    VerificationFailure,
    VerificationResult,
    VerificationStatus,
    VerifiedNode,
    contribution_evidence_digest,
)
from discovery_net.verification.checker import (
    CheckerExecutionContext,
    ReplaySpec,
    replay_artifact,
)
from discovery_net.verification.closure import check_closure_invariants
from discovery_net.verification.compiler import CompileContext, compile_artifact_files
from discovery_net.verification.process_limits import BUDGET_EXHAUSTED_MARKER, check_deadline
from discovery_net.verification.sandbox import SandboxPaths, wrap_with_os_sandbox
from discovery_net.verification.toolchain import (
    ToolchainBuildRequest,
    ToolchainInfo,
    build_toolchain_info,
    normalize_toolchain_version,
    require_matching_toolchain,
)
from discovery_net.verification.workspace import SessionStorageLayout, TrustedArtifactSlot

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
    storage: SessionStorageLayout
    deadline: float
    proofs_by_target: Mapping[ArtifactRef, tuple[ArtifactRef, ...]]
    refutations_by_target: Mapping[ArtifactRef, tuple[ArtifactRef, ...]]
    verified_cache: dict[ArtifactRef, VerifiedNode]
    result_cache: dict[ArtifactRef, VerificationResult]
    statement_discharged_cache: dict[ArtifactRef, bool]
    statement_refuted_cache: dict[ArtifactRef, bool]
    counters: PipelineCounters | None = None

    def slot_for(self, reference: ArtifactRef) -> TrustedArtifactSlot:
        return self.storage.slot_for(len(self.verified_cache), reference)


@dataclass(frozen=True, slots=True)
class _AssumptionEval:
    discharged: tuple[ArtifactRef, ...]
    undischarged: tuple[ArtifactRef, ...]
    refuted: tuple[ArtifactRef, ...]
    inconclusive: tuple[str, ...]
    hit_cycle: bool


@dataclass(slots=True)
class _AssumptionBucket:
    discharged: list[ArtifactRef]
    undischarged: list[ArtifactRef]
    refuted: list[ArtifactRef]
    inconclusive: list[str]
    hit_cycle: bool = False


@dataclass(frozen=True, slots=True, kw_only=True)
class _StatementDischargeContext:
    reference: ArtifactRef
    contribution: Contribution
    node: VerifiedNode
    dep_eval: _AssumptionEval
    refute_cycle: bool
    refute_inc: str | None


@dataclass(frozen=True, slots=True, kw_only=True)
class _CandidateSearchSpec:
    assumed_ref: ArtifactRef
    candidates: tuple[ArtifactRef, ...]
    cache: dict[ArtifactRef, bool]
    kind_label: str


@dataclass(frozen=True, slots=True, kw_only=True)
class SourceReproductionRequest:
    """Inputs for compiling pinned Lean sources, validating integrity, and replaying in kernel."""

    contribution: Contribution
    dep_nodes: tuple[VerifiedNode, ...]
    assumption_nodes: tuple[VerifiedNode, ...]
    target_node: VerifiedNode | None
    slot: TrustedArtifactSlot
    toolchain: ToolchainInfo
    policy: ResourcePolicy
    deadline: float | None
    evidence_identity: EvidenceIdentity
    counters: PipelineCounters | None = None


def resolve_evidence_identity(
    contribution: Contribution,
    *,
    dep_nodes: tuple[VerifiedNode, ...],
    assumption_nodes: tuple[VerifiedNode, ...],
    target_node: VerifiedNode | None,
    toolchain: ToolchainInfo,
) -> EvidenceIdentity:
    """Resolve the semantic `EvidenceIdentity` for one Lean artifact before workspace allocation."""
    spec = contribution.lean
    if spec is None:
        raise VerificationFailure("contribution has no LeanSpec")
    dep_digests = [
        f"dep:{ref}:{_node_identity_token(node)}"
        for ref, node in zip(spec.dependencies, dep_nodes, strict=True)
    ]
    assumption_digests = [
        f"assumption:{ref}:{_node_identity_token(node)}"
        for ref, node in zip(spec.assumptions, assumption_nodes, strict=True)
    ]
    target_digests = (
        [f"target:{spec.target}:{_node_identity_token(target_node)}"]
        if spec.target is not None and target_node is not None
        else []
    )
    return EvidenceIdentity(
        artifact_digest=contribution_evidence_digest(contribution),
        toolchain_digest=normalize_toolchain_version(spec.toolchain),
        mathlib_digest=toolchain.mathlib.effective_digest,
        checker_digest=toolchain.checker_digest,
        compiler_flags=DEFAULT_COMPILER_FLAGS,
        dependency_digests=(*dep_digests, *assumption_digests, *target_digests),
    )


def _node_identity_token(node: VerifiedNode) -> str:
    if node.evidence_identity is not None:
        return node.evidence_identity.digest()
    return ",".join(f"{entry.module}:{entry.sha256}" for entry in node.self_oleans)


def compile_and_verify_artifact(request: SourceReproductionRequest) -> VerifiedNode:
    """Compile pinned source in isolation, validate integrity, and replay in kernel."""
    assert request.contribution.lean is not None
    dep_list, assumption_list = list(request.dep_nodes), list(request.assumption_nodes)
    dep_oleans = collect_upstream_oleans(dep_list, assumption_list)
    assumptions, decl_names = _collect_assumption_metadata(
        request.contribution.lean.assumptions, dep_list, assumption_list
    )
    request.slot.prepare()
    compile_ctx = CompileContext(
        toolchain=request.toolchain,
        policy=request.policy,
        deadline=request.deadline,
        counters=request.counters,
    )
    self_oleans = compile_artifact_files(
        contribution=request.contribution,
        dep_oleans=dep_oleans,
        trusted_out_dir=request.slot.compiled_dir,
        context=compile_ctx,
    )
    bundle = CompiledArtifactBundle(
        dep_oleans=dep_oleans, self_oleans=self_oleans, target_node=request.target_node
    )
    checked = validate_artifact_integrity(bundle, counters=request.counters)
    replay_spec = ReplaySpec(
        contribution=request.contribution,
        transitive_assumptions=assumptions,
        assumption_decl_names=decl_names,
        evidence_identity=request.evidence_identity,
    )
    checker_ctx = CheckerExecutionContext(
        toolchain=request.toolchain,
        slot=request.slot,
        policy=request.policy,
        deadline=request.deadline,
        counters=request.counters,
    )
    return replay_artifact(checked=checked, spec=replay_spec, context=checker_ctx)


@dataclass(frozen=True, slots=True, kw_only=True)
class _ResultFields:
    axioms: tuple[str, ...] = ()
    undischarged_assumptions: tuple[ArtifactRef, ...] = ()
    discharged_assumptions: tuple[ArtifactRef, ...] = ()
    refuted_assumptions: tuple[ArtifactRef, ...] = ()
    reason: str | None = None
    failure_kind: FailureKind | None = None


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
        resource_policy: ResourcePolicy | None = None,
    ) -> None:
        """Configure a lazy Lean 4 verifier without probing the host toolchain yet."""
        if not isinstance(lean_binary, str) or not lean_binary.strip():
            raise ValueError("lean_binary must not be blank")
        self._policy = (
            resource_policy
            if resource_policy is not None
            else ResourcePolicy(
                timeout_seconds=timeout_seconds,
                total_timeout_seconds=total_timeout_seconds,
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
        return self._verify_in_session(reference, contributions, counters=None)

    def _verify_in_session(
        self,
        reference: ArtifactRef,
        contributions: ContributionSource,
        *,
        counters: PipelineCounters | None,
    ) -> VerificationResult:
        lookup = _as_lookup(contributions)
        proofs_by_target, refutations_by_target = _index_candidates(lookup)
        deadline = time.monotonic() + self._policy.total_timeout_seconds
        with tempfile.TemporaryDirectory(prefix="discovery_net_verify_") as session_root:
            storage = SessionStorageLayout(root=Path(session_root))
            storage.prepare()
            session = _VerificationSession(
                lookup=lookup,
                storage=storage,
                deadline=deadline,
                proofs_by_target=proofs_by_target,
                refutations_by_target=refutations_by_target,
                verified_cache={},
                result_cache={},
                statement_discharged_cache={},
                statement_refuted_cache={},
                counters=counters,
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
            return None, _result(
                reference, spec, VerificationStatus.FAILED, _ResultFields(reason=str(error))
            )
        except UnverifiableError as error:
            return None, _result(
                reference,
                spec,
                VerificationStatus.UNVERIFIABLE,
                _ResultFields(reason=str(error), failure_kind=error.failure_kind),
            )
        # lint-reason: preserve baseline fail-closed UNVERIFIABLE boundary
        except Exception as error:
            return None, _result(
                reference,
                spec,
                VerificationStatus.UNVERIFIABLE,
                _ResultFields(
                    reason=f"unexpected verifier error: {error}",
                    failure_kind=FailureKind.OPERATIONAL_ERROR,
                ),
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
            fields = _ResultFields(
                axioms=node.axioms, reason=str(error), failure_kind=error.failure_kind
            )
            return _result(reference, spec, VerificationStatus.UNVERIFIABLE, fields), False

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
            outcome = _result(reference, spec, base_status, _ResultFields(axioms=node.axioms))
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
        is_refuted, refute_cycle, refute_inc = self._is_assumption_refuted(
            assumed_ref=reference,
            session=session,
            discharge_stack=discharge_stack,
        )
        if is_refuted:
            fields = _ResultFields(
                axioms=node.axioms,
                refuted_assumptions=(reference,),
                reason=f"statement '{reference}' was refuted",
            )
            failed = _result(reference, contribution.lean, VerificationStatus.FAILED, fields)
            session.result_cache[reference] = failed
            return failed, False
        dep_eval = self._evaluate_statement_deps(node, session, discharge_stack)
        stmt_ctx = _StatementDischargeContext(
            reference=reference,
            contribution=contribution,
            node=node,
            dep_eval=dep_eval,
            refute_cycle=refute_cycle,
            refute_inc=refute_inc,
        )
        early = _early_statement_dep_outcome(stmt_ctx, session)
        if early is not None:
            return early
        return self._resolve_statement_discharge(stmt_ctx, session, discharge_stack)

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
        stmt_ctx: _StatementDischargeContext,
        session: _VerificationSession,
        discharge_stack: frozenset[ArtifactRef],
    ) -> tuple[VerificationResult, bool]:
        assert stmt_ctx.contribution.lean is not None
        spec = stmt_ctx.contribution.lean
        base_cycle = stmt_ctx.refute_cycle or stmt_ctx.dep_eval.hit_cycle
        fields = _ResultFields(
            axioms=stmt_ctx.node.axioms,
            discharged_assumptions=stmt_ctx.dep_eval.discharged,
        )
        if stmt_ctx.refute_inc is not None:
            return (
                _result(
                    stmt_ctx.reference,
                    spec,
                    VerificationStatus.UNVERIFIABLE,
                    _ResultFields(
                        axioms=fields.axioms,
                        discharged_assumptions=fields.discharged_assumptions,
                        reason=stmt_ctx.refute_inc,
                    ),
                ),
                base_cycle,
            )
        if stmt_ctx.contribution.kind is ContributionKind.AXIOM:
            return _cache_if_acyclic(
                stmt_ctx.reference,
                _result(stmt_ctx.reference, spec, VerificationStatus.WELL_FORMED, fields),
                base_cycle,
                session,
            )
        return self._finalize_non_axiom_statement(
            stmt_ctx, fields, base_cycle, session, discharge_stack
        )

    def _finalize_non_axiom_statement(
        self,
        stmt_ctx: _StatementDischargeContext,
        fields: _ResultFields,
        base_cycle: bool,
        session: _VerificationSession,
        discharge_stack: frozenset[ArtifactRef],
    ) -> tuple[VerificationResult, bool]:
        assert stmt_ctx.contribution.lean is not None
        spec = stmt_ctx.contribution.lean
        is_discharged, dis_cycle, dis_inc = self._is_assumption_discharged(
            assumed_ref=stmt_ctx.reference,
            session=session,
            discharge_stack=discharge_stack,
        )
        hit_cycle = base_cycle or dis_cycle
        if is_discharged:
            verified = _result(stmt_ctx.reference, spec, VerificationStatus.VERIFIED, fields)
            session.result_cache[stmt_ctx.reference] = verified
            return verified, False
        if dis_inc is not None:
            inc_fields = _ResultFields(
                axioms=fields.axioms,
                discharged_assumptions=fields.discharged_assumptions,
                reason=dis_inc,
            )
            return (
                _result(stmt_ctx.reference, spec, VerificationStatus.UNVERIFIABLE, inc_fields),
                hit_cycle,
            )
        return _cache_if_acyclic(
            stmt_ctx.reference,
            _result(stmt_ctx.reference, spec, VerificationStatus.WELL_FORMED, fields),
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
        bucket = _AssumptionBucket([], [], [], [])
        for assumed_ref in assumptions:
            check_deadline(session.deadline)
            self._classify_one_assumption(assumed_ref, session, discharge_stack, bucket)
        return _AssumptionEval(
            tuple(bucket.discharged),
            tuple(bucket.undischarged),
            tuple(bucket.refuted),
            tuple(bucket.inconclusive),
            bucket.hit_cycle,
        )

    def _classify_one_assumption(
        self,
        assumed_ref: ArtifactRef,
        session: _VerificationSession,
        discharge_stack: frozenset[ArtifactRef],
        bucket: _AssumptionBucket,
    ) -> None:
        assumed_contrib = session.lookup.get(assumed_ref)
        if assumed_contrib is None:
            bucket.undischarged.append(assumed_ref)
            return
        is_refuted, refute_cycle, refute_inc = self._is_assumption_refuted(
            assumed_ref=assumed_ref,
            session=session,
            discharge_stack=discharge_stack,
        )
        bucket.hit_cycle = bucket.hit_cycle or refute_cycle
        if is_refuted:
            bucket.refuted.append(assumed_ref)
            return
        if refute_inc is not None:
            bucket.inconclusive.append(refute_inc)
            bucket.undischarged.append(assumed_ref)
            return
        if assumed_contrib.kind is ContributionKind.AXIOM:
            bucket.undischarged.append(assumed_ref)
            return
        is_discharged, dis_cycle, dis_inc = self._is_assumption_discharged(
            assumed_ref=assumed_ref,
            session=session,
            discharge_stack=discharge_stack,
        )
        bucket.hit_cycle = bucket.hit_cycle or dis_cycle
        if is_discharged:
            bucket.discharged.append(assumed_ref)
            return
        if dis_inc is not None:
            bucket.inconclusive.append(dis_inc)
        bucket.undischarged.append(assumed_ref)

    def _is_assumption_refuted(
        self,
        *,
        assumed_ref: ArtifactRef,
        session: _VerificationSession,
        discharge_stack: frozenset[ArtifactRef],
    ) -> tuple[bool, bool, str | None]:
        spec = _CandidateSearchSpec(
            assumed_ref=assumed_ref,
            candidates=session.refutations_by_target.get(assumed_ref, ()),
            cache=session.statement_refuted_cache,
            kind_label="refutation",
        )
        return self._search_candidates(spec, session, discharge_stack)

    def _is_assumption_discharged(
        self,
        *,
        assumed_ref: ArtifactRef,
        session: _VerificationSession,
        discharge_stack: frozenset[ArtifactRef],
    ) -> tuple[bool, bool, str | None]:
        spec = _CandidateSearchSpec(
            assumed_ref=assumed_ref,
            candidates=session.proofs_by_target.get(assumed_ref, ()),
            cache=session.statement_discharged_cache,
            kind_label="proof",
        )
        return self._search_candidates(spec, session, discharge_stack)

    def _search_candidates(
        self,
        spec: _CandidateSearchSpec,
        session: _VerificationSession,
        discharge_stack: frozenset[ArtifactRef],
    ) -> tuple[bool, bool, str | None]:
        cached = spec.cache.get(spec.assumed_ref)
        if cached is not None:
            return cached, False, None
        hit_cycle = False
        first_inconclusive: str | None = None
        for candidate_ref in spec.candidates:
            check_deadline(session.deadline)
            if candidate_ref in discharge_stack:
                hit_cycle = True
                continue
            cand_result, cand_cycle = self._run_one_candidate(
                candidate_ref, spec.assumed_ref, session, discharge_stack
            )
            if cand_result is None:
                continue
            if cand_result.status is VerificationStatus.VERIFIED:
                spec.cache[spec.assumed_ref] = True
                return True, False, None
            first_inconclusive = _capture_candidate_inconclusive(
                cand_result, candidate_ref, spec.assumed_ref, spec.kind_label, first_inconclusive
            )
            hit_cycle = hit_cycle or cand_cycle
        if not hit_cycle and first_inconclusive is None:
            spec.cache[spec.assumed_ref] = False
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
        if reference in stack:
            raise VerificationFailure(f"cyclic Lean reference involving '{reference}'")
        contribution = _require_lean_contribution(reference, session.lookup)
        assert contribution.lean is not None
        spec = contribution.lean
        toolchain = self._ensure_toolchain(deadline=session.deadline)
        require_matching_toolchain(spec.toolchain, toolchain.version)
        reused = _try_reuse_cached_node(reference, contribution, session, toolchain)
        if reused is not None:
            return reused
        check_closure_invariants(
            reference,
            session.lookup,
            expected_toolchain=spec.toolchain,
            mathlib=toolchain.mathlib,
            counters=session.counters,
        )
        dep_nodes, assumption_nodes, target_node = self._verify_upstream_nodes(
            reference, contribution, session, stack | {reference}
        )
        identity = resolve_evidence_identity(
            contribution,
            dep_nodes=dep_nodes,
            assumption_nodes=assumption_nodes,
            target_node=target_node,
            toolchain=toolchain,
        )
        req = SourceReproductionRequest(
            contribution=contribution,
            dep_nodes=dep_nodes,
            assumption_nodes=assumption_nodes,
            target_node=target_node,
            slot=session.slot_for(reference),
            toolchain=toolchain,
            policy=self._policy,
            deadline=session.deadline,
            evidence_identity=identity,
            counters=session.counters,
        )
        node = compile_and_verify_artifact(req)
        session.verified_cache[reference] = node
        return node

    def _verify_upstream_nodes(
        self,
        reference: ArtifactRef,
        contribution: Contribution,
        session: _VerificationSession,
        next_stack: frozenset[ArtifactRef],
    ) -> tuple[tuple[VerifiedNode, ...], tuple[VerifiedNode, ...], VerifiedNode | None]:
        assert contribution.lean is not None
        spec = contribution.lean
        dep_nodes = tuple(self._verify_dependencies(spec.dependencies, session, next_stack))
        assumption_nodes = tuple(self._verify_assumptions(spec.assumptions, session, next_stack))
        target_node = self._verify_target(reference, contribution, session, next_stack)
        return dep_nodes, assumption_nodes, target_node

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

    def _ensure_toolchain(self, *, deadline: float | None = None) -> ToolchainInfo:
        if self._toolchain_info is not None:
            return self._toolchain_info
        info, finalizer = build_toolchain_info(
            ToolchainBuildRequest(
                owner=self,
                lean_binary=self._lean_binary,
                mathlib_root=self._mathlib_root,
                policy=self._policy,
                deadline=deadline,
            )
        )
        self._toolchain_info = info
        self._checker_finalizer = finalizer
        return info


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


def _try_reuse_cached_node(
    reference: ArtifactRef,
    contribution: Contribution,
    session: _VerificationSession,
    toolchain: ToolchainInfo,
) -> VerifiedNode | None:
    cached = session.verified_cache.get(reference)
    if cached is None or cached.evidence_identity is None or contribution.lean is None:
        return None
    spec = contribution.lean
    dep_nodes = tuple(
        session.verified_cache[ref] for ref in spec.dependencies if ref in session.verified_cache
    )
    if len(dep_nodes) != len(spec.dependencies):
        return None
    assumption_nodes = tuple(
        session.verified_cache[ref] for ref in spec.assumptions if ref in session.verified_cache
    )
    if len(assumption_nodes) != len(spec.assumptions):
        return None
    target_node = session.verified_cache.get(spec.target) if spec.target is not None else None
    if spec.target is not None and target_node is None:
        return None
    expected = resolve_evidence_identity(
        contribution,
        dep_nodes=dep_nodes,
        assumption_nodes=assumption_nodes,
        target_node=target_node,
        toolchain=toolchain,
    )
    if cached.evidence_identity != expected:
        return None
    if session.counters is not None:
        session.counters.session_cache_hits += 1
    return cached


def _result(
    reference: ArtifactRef,
    spec: LeanSpec,
    status: VerificationStatus,
    fields: _ResultFields | None = None,
) -> VerificationResult:
    resolved = _ResultFields() if fields is None else fields
    return VerificationResult(
        artifact_ref=reference,
        status=status,
        role=spec.role,
        declaration=spec.declaration,
        target=spec.target,
        axioms=resolved.axioms,
        undischarged_assumptions=resolved.undischarged_assumptions,
        discharged_assumptions=resolved.discharged_assumptions,
        refuted_assumptions=resolved.refuted_assumptions,
        reason=resolved.reason,
        failure_kind=resolved.failure_kind,
    )


def _assumption_outcome_fields(
    node: VerifiedNode,
    evaluated: _AssumptionEval,
    *,
    reason: str | None = None,
    include_refuted: bool = False,
) -> _ResultFields:
    return _ResultFields(
        axioms=node.axioms,
        undischarged_assumptions=evaluated.undischarged,
        discharged_assumptions=evaluated.discharged,
        refuted_assumptions=evaluated.refuted if include_refuted else (),
        reason=reason,
    )


def _build_assumption_outcome(
    reference: ArtifactRef,
    spec: LeanSpec,
    node: VerifiedNode,
    base_status: VerificationStatus,
    evaluated: _AssumptionEval,
) -> VerificationResult:
    if evaluated.refuted:
        reason = f"assumed statement refuted: {', '.join(evaluated.refuted)}"
        fields = _assumption_outcome_fields(node, evaluated, reason=reason, include_refuted=True)
        return _result(reference, spec, VerificationStatus.FAILED, fields)
    if evaluated.inconclusive:
        fields = _assumption_outcome_fields(
            node, evaluated, reason="; ".join(evaluated.inconclusive)
        )
        return _result(reference, spec, VerificationStatus.UNVERIFIABLE, fields)
    if evaluated.undischarged:
        return _result(
            reference,
            spec,
            VerificationStatus.CONDITIONAL,
            _assumption_outcome_fields(node, evaluated),
        )
    return _result(
        reference,
        spec,
        base_status,
        _ResultFields(axioms=node.axioms, discharged_assumptions=evaluated.discharged),
    )


def _early_statement_dep_outcome(
    stmt_ctx: _StatementDischargeContext,
    session: _VerificationSession,
) -> tuple[VerificationResult, bool] | None:
    assert stmt_ctx.contribution.lean is not None
    spec = stmt_ctx.contribution.lean
    dep_eval = stmt_ctx.dep_eval
    cycle = stmt_ctx.refute_cycle or dep_eval.hit_cycle
    if dep_eval.refuted:
        reason = f"assumed statement refuted: {', '.join(dep_eval.refuted)}"
        fields = _assumption_outcome_fields(
            stmt_ctx.node, dep_eval, reason=reason, include_refuted=True
        )
        return _cache_if_acyclic(
            stmt_ctx.reference,
            _result(stmt_ctx.reference, spec, VerificationStatus.FAILED, fields),
            cycle,
            session,
        )
    if dep_eval.inconclusive:
        fields = _assumption_outcome_fields(
            stmt_ctx.node, dep_eval, reason="; ".join(dep_eval.inconclusive)
        )
        return _result(stmt_ctx.reference, spec, VerificationStatus.UNVERIFIABLE, fields), cycle
    if dep_eval.undischarged:
        fields = _assumption_outcome_fields(stmt_ctx.node, dep_eval)
        return _cache_if_acyclic(
            stmt_ctx.reference,
            _result(stmt_ctx.reference, spec, VerificationStatus.CONDITIONAL, fields),
            cycle,
            session,
        )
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
