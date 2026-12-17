"""Deterministic, anti-spoofing Lean 4 verifier facade and orchestration."""

from __future__ import annotations

import shutil
import sys
import tempfile
import time
import weakref
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import final

from discovery_net.indexing import KnowledgeGraphIndex
from discovery_net.knowledge_graph import ArtifactRef, Contribution, LeanRole
from discovery_net.ledger.reader import ArtifactLedgerSnapshot
from discovery_net.verification.candidates import (
    ProofHintInput,
    build_candidate_index,
    run_bounded_candidate_search,
    validate_proof_hints,
)
from discovery_net.verification.certificates import (
    DEFAULT_CHECKER_MAX_HEARTBEATS,
    DEFAULT_CHECKER_MAX_REC_DEPTH,
    DEFAULT_MAX_ARTIFACT_OLEAN_BYTES,
    DEFAULT_MAX_CHECKER_RESPONSE_BYTES,
    DEFAULT_MAX_CLOSURE_NODES,
    DEFAULT_MAX_CLOSURE_OLEAN_BYTES,
    DEFAULT_MAX_OLEAN_BYTES,
    DEFAULT_MAX_OUTPUT_BYTES,
    DEFAULT_MAX_PIDS,
    DEFAULT_MAX_TMPFS_BYTES,
    DEFAULT_MEMORY_MAX_BYTES,
    CandidateSearchPolicy,
    ContributionLookup,
    FailureKind,
    LocalArtifactCertificate,
    LocalStatus,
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
from discovery_net.verification.closure import plan_closure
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
from discovery_net.verification.evaluation import compute_lfp_state, evaluate_certificates
from discovery_net.verification.process_limits import check_deadline, resolve_default_cgroup_root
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

    def signers(self) -> dict[ArtifactRef, str]:
        return {
            indexed.artifact_ref: indexed.envelope.signer_public_key.hex()
            for indexed in self.index.contributions()
            if isinstance(indexed.artifact, Contribution)
        }


def _as_lookup(source: ContributionSource) -> tuple[ContributionLookup, dict[ArtifactRef, str]]:
    if isinstance(source, KnowledgeGraphIndex):
        wrapped = _IndexLookup(index=source)
        return wrapped, wrapped.signers()
    if isinstance(source, ArtifactLedgerSnapshot):
        index = KnowledgeGraphIndex()
        index.refresh(source)
        wrapped = _IndexLookup(index=index)
        return wrapped, wrapped.signers()
    if isinstance(source, Mapping):
        return _MappingLookup(contributions=source), {}
    return source, {}


@dataclass(slots=True)
class _VerificationSession:
    lookup: ContributionLookup
    session_dir: Path
    trusted_store_dir: Path
    deadline: float
    verified_cache: dict[ArtifactRef, VerifiedNode]
    cert_cache: dict[ArtifactRef, LocalArtifactCertificate]
    timeout_override: float | None = None


@final
class LeanVerifier:
    """Verifies Lean 4 contributions via isolated compilation, kernel replay, and LFP discharge."""

    __slots__ = (
        "__weakref__",
        "_checker_finalizer",
        "_clock",
        "_lean_binary",
        "_mathlib_root",
        "_policy",
        "_search_policy",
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
        max_closure_nodes: int = DEFAULT_MAX_CLOSURE_NODES,
        max_closure_olean_bytes: int = DEFAULT_MAX_CLOSURE_OLEAN_BYTES,
        cgroup_root: Path | None = None,
        resource_policy: ResourcePolicy | None = None,
        search_policy: CandidateSearchPolicy | None = None,
        clock: Callable[[], float] = time.monotonic,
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
                max_closure_nodes=max_closure_nodes,
                max_closure_olean_bytes=max_closure_olean_bytes,
                cgroup_root=resolved_cgroup,
                allow_unsandboxed=allow_unsandboxed,
            )
        )
        self._search_policy = (
            search_policy if search_policy is not None else CandidateSearchPolicy()
        )
        self._lean_binary = lean_binary
        self._mathlib_root = mathlib_root
        self._clock = clock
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

    def verify_local(
        self,
        reference: ArtifactRef,
        contributions: ContributionSource,
        *,
        timeout_override: float | None = None,
    ) -> LocalArtifactCertificate:
        """Certify `reference` against its pinned closure only (no candidate proof search)."""
        lookup, _ = _as_lookup(contributions)
        budget = (
            min(self._policy.total_timeout_seconds, timeout_override)
            if timeout_override is not None
            else self._policy.total_timeout_seconds
        )
        deadline = self._clock() + budget
        with tempfile.TemporaryDirectory(prefix="discovery_net_verify_") as session_root:
            session = _make_session(
                lookup=lookup,
                session_root=Path(session_root),
                deadline=deadline,
                timeout_override=timeout_override,
            )
            return self._certify_local_in_session(reference=reference, session=session)

    def verify(
        self,
        reference: ArtifactRef,
        contributions: ContributionSource,
        *,
        proof_hints: ProofHintInput | None = None,
    ) -> VerificationResult:
        """Verify one Lean contribution and discharge assumptions via polynomial LFP."""
        lookup, signers = _as_lookup(contributions)
        validated_hints = validate_proof_hints(proof_hints, lookup)
        deadline = self._clock() + self._policy.total_timeout_seconds
        with tempfile.TemporaryDirectory(prefix="discovery_net_verify_") as session_root:
            session = _make_session(
                lookup=lookup,
                session_root=Path(session_root),
                deadline=deadline,
            )
            root_cert = self._certify_local_in_session(reference=reference, session=session)
            if root_cert.local_status is not LocalStatus.LOCALLY_VALID:
                return evaluate_certificates(reference, session.cert_cache)
            seed_targets = _seed_targets_for(reference, root_cert)
            search_complete = True
            if seed_targets:
                index = build_candidate_index(lookup, signer_by_ref=signers)
                summary = run_bounded_candidate_search(
                    seed_targets=seed_targets,
                    lookup=lookup,
                    index=index,
                    certificates=session.cert_cache,
                    certify=lambda cand, to: self._certify_with_override(cand, session, to),
                    validated_hints=validated_hints,
                    policy=self._search_policy,
                    full_timeout_seconds=self._policy.timeout_seconds,
                    deadline=session.deadline,
                    clock=self._clock,
                )
                search_complete = summary.search_complete
            return evaluate_certificates(
                reference,
                session.cert_cache,
                search_complete=search_complete,
            )

    def _certify_with_override(
        self,
        reference: ArtifactRef,
        session: _VerificationSession,
        timeout_override: float | None,
    ) -> LocalArtifactCertificate:
        previous = session.timeout_override
        session.timeout_override = timeout_override
        try:
            return self._certify_local_in_session(reference=reference, session=session)
        finally:
            session.timeout_override = previous

    def _certify_local_in_session(
        self,
        *,
        reference: ArtifactRef,
        session: _VerificationSession,
    ) -> LocalArtifactCertificate:
        existing = session.cert_cache.get(reference)
        if existing is not None:
            return existing
        contribution = session.lookup.get(reference)
        if contribution is None or contribution.lean is None:
            cert = _missing_or_non_lean_cert(reference, contribution)
            session.cert_cache[reference] = cert
            return cert
        spec = contribution.lean
        try:
            node = self._compile_and_verify_node(
                reference=reference,
                session=session,
                stack=frozenset(),
            )
            cert = LocalArtifactCertificate(
                artifact_ref=reference,
                local_status=LocalStatus.LOCALLY_VALID,
                contribution_kind=contribution.kind,
                role=spec.role,
                declaration=spec.declaration,
                target=spec.target,
                axioms=node.axioms,
                transitive_assumptions=node.transitive_assumptions,
                env_key=node.env_key,
            )
        except VerificationFailure as error:
            cert = _error_cert(reference, contribution, LocalStatus.FAILED, str(error))
        except UnverifiableError as error:
            cert = _error_cert(
                reference,
                contribution,
                LocalStatus.UNVERIFIABLE,
                str(error),
                failure_kind=error.failure_kind,
            )
        session.cert_cache[reference] = cert
        return cert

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
        toolchain = self._ensure_toolchain(deadline=session.deadline)
        require_matching_toolchain(contribution.lean.toolchain, toolchain.version)
        plan = plan_closure(
            reference,
            session.lookup,
            expected_toolchain=contribution.lean.toolchain,
            mathlib=toolchain.mathlib,
            max_nodes=self._policy.max_closure_nodes,
        )
        for node_ref in plan.ordered_refs:
            check_deadline(session.deadline, clock=self._clock)
            if node_ref in session.verified_cache:
                continue
            node_contrib = plan.contributions[node_ref]
            verified = self._verify_single_closure_node(
                reference=node_ref,
                contribution=node_contrib,
                toolchain=toolchain,
                session=session,
            )
            session.verified_cache[node_ref] = verified
            session.cert_cache[node_ref] = _node_to_cert(node_ref, node_contrib, verified)
        return session.verified_cache[reference]

    def _verify_single_closure_node(
        self,
        *,
        reference: ArtifactRef,
        contribution: Contribution,
        toolchain: ToolchainInfo,
        session: _VerificationSession,
    ) -> VerifiedNode:
        assert contribution.lean is not None
        spec = contribution.lean
        dep_nodes = [session.verified_cache[ref] for ref in spec.dependencies]
        assumption_nodes = [session.verified_cache[ref] for ref in spec.assumptions]
        target_node = session.verified_cache[spec.target] if spec.target is not None else None
        dep_oleans = collect_upstream_oleans(dep_nodes, assumption_nodes)
        _check_closure_olean_budget(dep_oleans, target_node, self._policy.max_closure_olean_bytes)
        transitive_assumptions, assumption_decl_names = _collect_assumption_metadata(
            spec.assumptions, dep_nodes, assumption_nodes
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
                timeout_override=session.timeout_override,
            ),
        )
        _verify_all_digests(dep_oleans, self_oleans, target_node)
        return self._replay_in_checker(
            contribution=contribution,
            dep_oleans=dep_oleans,
            self_oleans=self_oleans,
            target_node=target_node,
            trusted_artifact_dir=trusted_artifact_dir,
            session=session,
            slot_name=slot_name,
            toolchain=toolchain,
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
        session: _VerificationSession,
        slot_name: str,
        toolchain: ToolchainInfo,
        transitive_assumptions: tuple[ArtifactRef, ...],
        assumption_decl_names: frozenset[str],
    ) -> VerifiedNode:
        assert contribution.lean is not None
        spec = contribution.lean
        checker_work_dir = session.session_dir / f"check_{slot_name}"
        checker_work_dir.mkdir(parents=True, exist_ok=True)
        sealed_dir = trusted_artifact_dir / "sealed"
        rw_dirs = (sealed_dir,) if spec.role is LeanRole.STATEMENT else ()
        if spec.role is LeanRole.STATEMENT:
            sealed_dir.mkdir(parents=True, exist_ok=True)
        context = CheckerExecutionContext(
            toolchain=toolchain,
            work_dir=checker_work_dir,
            policy=self._policy,
            deadline=session.deadline,
            wrap_sandbox=self._wrap_sandbox,
            mathlib_configured=self._mathlib_root is not None,
            ro_input_dirs=(session.trusted_store_dir,),
            rw_output_dirs=rw_dirs,
            timeout_override=session.timeout_override,
        )
        if spec.role is LeanRole.STATEMENT:
            return self._replay_statement(
                contribution=contribution,
                dep_oleans=dep_oleans,
                self_oleans=self_oleans,
                sealed_dir=sealed_dir,
                context=context,
                transitive_assumptions=transitive_assumptions,
                assumption_decl_names=assumption_decl_names,
            )
        payload = _non_statement_checker_payload(
            spec_role=spec.role,
            declaration=spec.declaration,
            sysroot=toolchain.sysroot,
            dep_oleans=dep_oleans,
            self_oleans=self_oleans,
            target_node=target_node,
            allowed_assumptions=assumption_decl_names,
        )
        response = run_checker(context=context, payload=payload)
        return VerifiedNode(
            role=spec.role,
            declaration=None if spec.role is LeanRole.CONTEXT else spec.declaration,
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
        sealed_dir: Path,
        context: CheckerExecutionContext,
        transitive_assumptions: tuple[ArtifactRef, ...],
        assumption_decl_names: frozenset[str],
    ) -> VerifiedNode:
        assert contribution.lean is not None
        spec = contribution.lean
        assert spec.declaration is not None
        helper_oleans = self_oleans[:-1]
        entrypoint_olean = self_oleans[-1]
        sealed_out = sealed_dir / Path(spec.entrypoint).with_suffix(".olean")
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
                size_bytes=sealed_out.stat().st_size,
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


def _make_session(
    *,
    lookup: ContributionLookup,
    session_root: Path,
    deadline: float,
    timeout_override: float | None = None,
) -> _VerificationSession:
    trusted_store_dir = session_root / "trusted_oleans"
    trusted_store_dir.mkdir(parents=True, exist_ok=True)
    return _VerificationSession(
        lookup=lookup,
        session_dir=session_root,
        trusted_store_dir=trusted_store_dir,
        deadline=deadline,
        verified_cache={},
        cert_cache={},
        timeout_override=timeout_override,
    )


def _seed_targets_for(
    reference: ArtifactRef,
    cert: LocalArtifactCertificate,
) -> tuple[ArtifactRef, ...]:
    if cert.role is LeanRole.STATEMENT:
        return (reference, *cert.transitive_assumptions)
    return cert.transitive_assumptions


def _node_to_cert(
    reference: ArtifactRef,
    contribution: Contribution,
    node: VerifiedNode,
) -> LocalArtifactCertificate:
    assert contribution.lean is not None
    spec = contribution.lean
    return LocalArtifactCertificate(
        artifact_ref=reference,
        local_status=LocalStatus.LOCALLY_VALID,
        contribution_kind=contribution.kind,
        role=spec.role,
        declaration=spec.declaration,
        target=spec.target,
        axioms=node.axioms,
        transitive_assumptions=node.transitive_assumptions,
        env_key=node.env_key,
    )


def _missing_or_non_lean_cert(
    reference: ArtifactRef,
    contribution: Contribution | None,
) -> LocalArtifactCertificate:
    reason = (
        f"artifact '{reference}' was not found"
        if contribution is None
        else f"artifact '{reference}' does not declare a LeanSpec"
    )
    return LocalArtifactCertificate(
        artifact_ref=reference,
        local_status=LocalStatus.FAILED,
        reason=reason,
    )


def _error_cert(
    reference: ArtifactRef,
    contribution: Contribution,
    status: LocalStatus,
    reason: str,
    *,
    failure_kind: FailureKind | None = None,
) -> LocalArtifactCertificate:
    assert contribution.lean is not None
    spec = contribution.lean
    return LocalArtifactCertificate(
        artifact_ref=reference,
        local_status=status,
        contribution_kind=contribution.kind,
        role=spec.role,
        declaration=spec.declaration,
        target=spec.target,
        reason=reason,
        failure_kind=failure_kind,
    )


def _non_statement_checker_payload(
    *,
    spec_role: LeanRole,
    declaration: str | None,
    sysroot: Path,
    dep_oleans: tuple[OleanEntry, ...],
    self_oleans: tuple[OleanEntry, ...],
    target_node: VerifiedNode | None,
    allowed_assumptions: frozenset[str],
) -> dict[str, object]:
    if spec_role is LeanRole.CONTEXT:
        return build_context_request(
            sysroot=sysroot,
            dep_oleans=dep_oleans,
            self_oleans=self_oleans,
            allowed_assumptions=allowed_assumptions,
        )
    if declaration is None:
        raise VerificationFailure("proof artifact is missing declaration")
    return build_proof_request(
        sysroot=sysroot,
        role=spec_role,
        declaration=declaration,
        dep_oleans=dep_oleans,
        self_oleans=self_oleans,
        target_node=target_node,
        allowed_assumptions=allowed_assumptions,
    )


def _check_closure_olean_budget(
    dep_oleans: tuple[OleanEntry, ...],
    target_node: VerifiedNode | None,
    max_bytes: int,
) -> None:
    by_module: dict[str, OleanEntry] = {entry.module: entry for entry in dep_oleans}
    if target_node is not None:
        for entry in (*target_node.dep_oleans, *target_node.self_oleans):
            by_module.setdefault(entry.module, entry)
    total = sum(entry.total_bytes() for entry in by_module.values())
    if total > max_bytes:
        raise UnverifiableError(
            f"upstream closure .olean bytes ({total}) exceeded limit ({max_bytes})",
            failure_kind=FailureKind.CLOSURE_LIMIT,
        )


def _cleanup_tempdir_obj(tempdir: tempfile.TemporaryDirectory[str]) -> None:
    set_tree_writable(Path(tempdir.name))
    tempdir.cleanup()


def _require_lean_contribution(reference: ArtifactRef, lookup: ContributionLookup) -> Contribution:
    contribution = lookup.get(reference)
    if contribution is None:
        raise VerificationFailure(f"missing referenced artifact '{reference}'")
    if contribution.lean is None:
        raise VerificationFailure(f"referenced artifact '{reference}' is not a Lean artifact")
    return contribution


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


__all__ = [
    "ContributionLookup",
    "ContributionSource",
    "FailureKind",
    "LeanVerifier",
    "VerificationResult",
    "VerificationStatus",
    "compute_lfp_state",
    "evaluate_certificates",
]
