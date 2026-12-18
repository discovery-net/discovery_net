"""Straight-line Lean verification coordinator and public `LeanVerifier` facade."""

from __future__ import annotations

import tempfile
import time
import weakref
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import final

from discovery_net.knowledge_graph import ArtifactRef
from discovery_net.verification._mathlib import EMPTY_MATHLIB, MathlibInstallation
from discovery_net.verification.artifacts import (
    collect_upstream_oleans,
    set_tree_writable,
    validate_artifact_integrity,
)
from discovery_net.verification.certificates import (
    ArtifactIntegrityError,
    AttemptRecord,
    AttemptStatus,
    CompiledBundle,
    ContributionSource,
    EnvironmentFingerprint,
    EvidenceIdentity,
    ExpectedBundleManifest,
    FailureKind,
    IntegrityCheckedBundle,
    LocalCertificate,
    OleanEntry,
    PipelineCounters,
    ResourcePolicy,
    UnverifiableError,
    VerificationFailure,
    VerificationResult,
)
from discovery_net.verification.checker import CheckerExecutionContext, replay_certificate
from discovery_net.verification.evaluator import EvaluationOutcome, evaluate
from discovery_net.verification.evidence import (
    EvidenceStore,
    ResolvedIdentities,
    SourceBuildRequest,
    build_expected_manifest,
    compile_and_verify,
    resolve_plan_identities,
)
from discovery_net.verification.planner import (
    PlannedNode,
    VerificationPlan,
    VerificationSnapshot,
    normalize_snapshot,
    plan_closure,
)
from discovery_net.verification.process_limits import BUDGET_EXHAUSTED_MARKER, check_deadline
from discovery_net.verification.toolchain import (
    CheckerBuildRequest,
    CheckerRuntime,
    ToolchainPaths,
    build_checker_runtime,
    ensure_sandbox_probed,
    identify_environment,
    identify_lean_version,
    require_matching_toolchain,
    resolve_toolchain_paths,
)
from discovery_net.verification.workspace import SessionStorageLayout

type NodeAcquirer = Callable[[PlannedNode, EvidenceIdentity], LocalCertificate]


@dataclass(frozen=True, slots=True, kw_only=True)
class VerifierRuntime:
    """Optional typed runtime dependencies for testing, reuse stores, and stage counters."""

    store: EvidenceStore | None = None
    counters: PipelineCounters | None = None
    clock: Callable[[], float] = time.monotonic
    identify_env: Callable[[], EnvironmentFingerprint] | None = None
    acquire_node: NodeAcquirer | None = None


@dataclass(slots=True)
class _LazyEnvironment:
    """Lazy Lean discovery, checker runtime, sandbox probe, and session storage state."""

    lean_binary: str
    mathlib_root: Path | None
    identify_env_hook: Callable[[], EnvironmentFingerprint] | None
    lean_version: str | None = None
    env: EnvironmentFingerprint | None = None
    mathlib: MathlibInstallation = EMPTY_MATHLIB
    toolchain: ToolchainPaths | None = None
    checker: CheckerRuntime | None = None
    checker_finalizer: weakref.finalize[[tempfile.TemporaryDirectory[str]], object] | None = None
    sandbox_probed: bool = False
    storage: SessionStorageLayout | None = None
    storage_finalizer: weakref.finalize[[tempfile.TemporaryDirectory[str]], object] | None = None

    def version(self) -> str:
        if self.lean_version is None:
            self.lean_version = (
                self.identify_env_hook().lean_version
                if self.identify_env_hook is not None
                else identify_lean_version(self.lean_binary)
            )
        return self.lean_version

    def fingerprint(self) -> EnvironmentFingerprint:
        if self.identify_env_hook is not None:
            env = self.identify_env_hook()
            self.lean_version = env.lean_version
            return env
        if self.env is None:
            self.env, self.mathlib = identify_environment(self.lean_binary, self.mathlib_root)
            self.lean_version = self.env.lean_version
        return self.env

    def toolchain_paths(self, env: EnvironmentFingerprint) -> ToolchainPaths:
        if self.toolchain is None:
            self.toolchain = resolve_toolchain_paths(
                self.lean_binary, version=env.lean_version, mathlib=self.mathlib
            )
        return self.toolchain

    def ensure_sandbox(
        self, toolchain: ToolchainPaths, policy: ResourcePolicy, deadline: float
    ) -> None:
        if self.sandbox_probed or policy.allow_unsandboxed:
            return
        ensure_sandbox_probed(toolchain=toolchain, policy=policy, deadline=deadline)
        self.sandbox_probed = True

    def checker_runtime(
        self,
        owner: object,
        toolchain: ToolchainPaths,
        policy: ResourcePolicy,
        deadline: float,
        counters: PipelineCounters,
    ) -> CheckerRuntime:
        if self.checker is None:
            self.checker, self.checker_finalizer = build_checker_runtime(
                CheckerBuildRequest(
                    owner=owner,
                    toolchain=toolchain,
                    policy=policy,
                    deadline=deadline,
                    counters=counters,
                )
            )
        return self.checker

    def session_storage(self, owner: object) -> SessionStorageLayout:
        if self.storage is None:
            tempdir = tempfile.TemporaryDirectory(prefix="discovery_net_session_")
            self.storage = SessionStorageLayout(root=Path(tempdir.name))
            self.storage.prepare()
            self.storage_finalizer = weakref.finalize(owner, _cleanup_storage_tempdir, tempdir)
        return self.storage

    def close(self) -> None:
        if self.checker_finalizer is not None:
            self.checker_finalizer()
            self.checker_finalizer = None
        self.checker = None
        if self.storage_finalizer is not None:
            self.storage_finalizer()
            self.storage_finalizer = None
        self.storage = None


@dataclass(slots=True)
class _CallState:
    snapshot: VerificationSnapshot
    plan: VerificationPlan
    env: EnvironmentFingerprint
    policy: ResourcePolicy
    deadline: float
    reproduce_ref: ArtifactRef | None
    identities: dict[ArtifactRef, ResolvedIdentities] = field(default_factory=dict)
    certificates: dict[ArtifactRef, LocalCertificate] = field(default_factory=dict)
    attempts: dict[ArtifactRef, AttemptRecord] = field(default_factory=dict)
    checked_bundles: dict[ArtifactRef, IntegrityCheckedBundle] = field(default_factory=dict)


def _resolve_resource_policy(
    *,
    timeout_seconds: float,
    total_timeout_seconds: float,
    allow_unsandboxed: bool,
    resource_policy: ResourcePolicy | None,
) -> ResourcePolicy:
    if resource_policy is None:
        return ResourcePolicy(
            timeout_seconds=timeout_seconds,
            total_timeout_seconds=total_timeout_seconds,
            allow_unsandboxed=allow_unsandboxed,
        )
    if not isinstance(resource_policy, ResourcePolicy):
        raise TypeError("resource_policy must be a ResourcePolicy")
    if timeout_seconds != 60.0 or total_timeout_seconds != 300.0 or allow_unsandboxed is not False:
        raise ValueError(
            "pass either resource_policy or individual timeout/sandbox kwargs, not both"
        )
    return resource_policy


def _cleanup_storage_tempdir(tempdir: tempfile.TemporaryDirectory[str]) -> None:
    set_tree_writable(Path(tempdir.name))
    tempdir.cleanup()


def _attempt_from_error(error: VerificationFailure | UnverifiableError) -> AttemptRecord:
    if isinstance(error, UnverifiableError):
        return AttemptRecord(
            status=AttemptStatus.UNVERIFIABLE,
            failure_kind=error.failure_kind,
            reason=str(error),
        )
    return AttemptRecord(status=AttemptStatus.FAILED, reason=str(error))


@final
class LeanVerifier:
    """Thin public facade coordinating planning, evidence reuse, execution, and evaluation."""

    def __init__(
        self,
        *,
        lean_binary: str = "lean",
        mathlib_root: Path | None = None,
        timeout_seconds: float = 60.0,
        total_timeout_seconds: float = 300.0,
        allow_unsandboxed: bool = False,
        resource_policy: ResourcePolicy | None = None,
        runtime: VerifierRuntime | None = None,
    ) -> None:
        if not isinstance(lean_binary, str) or not lean_binary.strip():
            raise ValueError("lean_binary must be a non-empty string")
        if mathlib_root is not None and not isinstance(mathlib_root, Path):
            raise TypeError("mathlib_root must be a Path or None")
        if runtime is not None and not isinstance(runtime, VerifierRuntime):
            raise TypeError("runtime must be a VerifierRuntime or None")
        self._policy = _resolve_resource_policy(
            timeout_seconds=timeout_seconds,
            total_timeout_seconds=total_timeout_seconds,
            allow_unsandboxed=allow_unsandboxed,
            resource_policy=resource_policy,
        )
        active = VerifierRuntime() if runtime is None else runtime
        self._store = EvidenceStore() if active.store is None else active.store
        self._counters = PipelineCounters() if active.counters is None else active.counters
        self._clock = active.clock
        self._acquire_node_hook = active.acquire_node
        self._env_state = _LazyEnvironment(
            lean_binary=lean_binary,
            mathlib_root=mathlib_root,
            identify_env_hook=active.identify_env,
        )

    @property
    def counters(self) -> PipelineCounters:
        """Return stage counters accumulated across verification calls on this verifier."""
        return self._counters

    @property
    def store(self) -> EvidenceStore:
        """Return the in-memory positive evidence store used by this verifier."""
        return self._store

    def close(self) -> None:
        """Release temporary checker and session storage directories."""
        self._env_state.close()

    def __enter__(self) -> LeanVerifier:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def local_lean_version(self) -> str:
        """Return the installed local Lean version without loading Mathlib or building checker."""
        return self._env_state.version()

    def verify(
        self,
        reference: ArtifactRef,
        contributions: ContributionSource,
        *,
        resource_policy: ResourcePolicy | None = None,
        reproduce_from_source: bool = False,
    ) -> VerificationResult:
        """Verify `reference` against `contributions` via plan -> reuse/build -> pure evaluate."""
        policy = self._policy if resource_policy is None else resource_policy
        deadline = self._clock() + policy.total_timeout_seconds
        snapshot = normalize_snapshot(contributions)
        contrib = snapshot.get(reference)
        if contrib is None or contrib.lean is None:
            return evaluate(snapshot, {}, {}, reference, counters=self._counters).result
        call_or_result = self._prepare_root_call(
            snapshot=snapshot,
            reference=reference,
            policy=policy,
            deadline=deadline,
            reproduce_from_source=reproduce_from_source,
        )
        if isinstance(call_or_result, VerificationResult):
            return call_or_result
        return self._run_coordinator_loop(call_or_result, reference)

    def _prepare_root_call(
        self,
        *,
        snapshot: VerificationSnapshot,
        reference: ArtifactRef,
        policy: ResourcePolicy,
        deadline: float,
        reproduce_from_source: bool,
    ) -> _CallState | VerificationResult:
        try:
            plan = plan_closure(snapshot, reference, policy=policy, counters=self._counters)
            env = self._env_state.fingerprint()
            require_matching_toolchain(plan.toolchain, env.lean_version)
            plan.check_reserved_roots(env.mathlib_reserved_roots)
        except (VerificationFailure, UnverifiableError) as error:
            attempts = {reference: _attempt_from_error(error)}
            return evaluate(snapshot, {}, attempts, reference, counters=self._counters).result
        call = _CallState(
            snapshot=snapshot,
            plan=plan,
            env=env,
            policy=policy,
            deadline=deadline,
            reproduce_ref=reference if reproduce_from_source else None,
        )
        resolve_plan_identities(plan, refs=plan.topo_order, env=env, resolved=call.identities)
        try:
            self._acquire_refs(call, plan.topo_order)
        except (VerificationFailure, UnverifiableError) as error:
            call.attempts[reference] = _attempt_from_error(error)
            return evaluate(
                snapshot, call.certificates, call.attempts, reference, counters=self._counters
            ).result
        return call

    def _run_coordinator_loop(
        self,
        call: _CallState,
        reference: ArtifactRef,
    ) -> VerificationResult:
        outcome = evaluate(
            call.snapshot, call.certificates, call.attempts, reference, counters=self._counters
        )
        while outcome.demands:
            if self._clock() >= call.deadline:
                return self._finalize_budget_exhausted(call, reference, outcome)
            demand = outcome.demands[0]
            self._acquire_candidate(call, demand.witness_ref)
            outcome = evaluate(
                call.snapshot, call.certificates, call.attempts, reference, counters=self._counters
            )
        return outcome.result

    def _finalize_budget_exhausted(
        self,
        call: _CallState,
        reference: ArtifactRef,
        outcome: EvaluationOutcome,
    ) -> VerificationResult:
        for demand in outcome.demands:
            call.attempts.setdefault(
                demand.witness_ref,
                AttemptRecord(
                    status=AttemptStatus.UNVERIFIABLE,
                    failure_kind=FailureKind.BUDGET_EXHAUSTED,
                    reason=BUDGET_EXHAUSTED_MARKER,
                ),
            )
        return evaluate(
            call.snapshot, call.certificates, call.attempts, reference, counters=self._counters
        ).result

    def _acquire_candidate(self, call: _CallState, witness_ref: ArtifactRef) -> None:
        try:
            check_deadline(call.deadline, clock=self._clock)
            cand = call.snapshot.get(witness_ref)
            if cand is None or cand.lean is None:
                raise VerificationFailure(f"missing candidate Lean contribution '{witness_ref}'")
            require_matching_toolchain(cand.lean.toolchain, call.env.lean_version)
            added = call.plan.extend(
                witness_ref,
                policy=call.policy,
                reserved_roots=call.env.mathlib_reserved_roots,
                counters=self._counters,
            )
            resolve_plan_identities(call.plan, refs=added, env=call.env, resolved=call.identities)
            self._acquire_refs(call, added)
        except (VerificationFailure, UnverifiableError) as error:
            call.attempts[witness_ref] = _attempt_from_error(error)

    def _acquire_refs(self, call: _CallState, refs: Sequence[ArtifactRef]) -> None:
        for ref in refs:
            if ref not in call.certificates:
                self._acquire_single(call, ref)

    def _acquire_single(self, call: _CallState, ref: ArtifactRef) -> None:
        node = call.plan.node(ref)
        resolved = call.identities[ref]
        allow_reuse = call.reproduce_ref != ref
        cached_cert = self._store.lookup_certificate(
            ref, resolved.evidence, call.snapshot, allow_reuse=allow_reuse
        )
        if cached_cert is not None:
            self._counters.certificate_hits += 1
            call.certificates[ref] = cached_cert
            return
        if self._acquire_node_hook is not None:
            cert = self._acquire_node_hook(node, resolved.evidence)
            self._store.store_certificate(cert)
            call.certificates[ref] = cert
            return
        self._execute_or_replay(call, node, resolved, allow_bundle_reuse=allow_reuse)

    def _execute_or_replay(
        self,
        call: _CallState,
        node: PlannedNode,
        resolved: ResolvedIdentities,
        *,
        allow_bundle_reuse: bool,
    ) -> None:
        dep_oleans, target_checked = self._prepare_upstream_inputs(call, node)
        manifest = self._build_manifest(call, node, resolved, dep_oleans)
        if allow_bundle_reuse:
            replayed = self._try_bundle_replay(call, resolved, manifest, target_checked)
            if replayed is not None:
                call.certificates[node.artifact_ref] = replayed
                return
        self._build_from_source(call, node, manifest, dep_oleans, target_checked)

    def _try_bundle_replay(
        self,
        call: _CallState,
        resolved: ResolvedIdentities,
        manifest: ExpectedBundleManifest,
        target_checked: IntegrityCheckedBundle | None,
    ) -> LocalCertificate | None:
        cached = self._store.lookup_bundle(resolved.build_digest)
        if cached is None:
            return None
        unsealed = CompiledBundle(
            build_digest=cached.build_digest,
            dep_oleans=cached.dep_oleans,
            self_oleans=cached.self_oleans,
        )
        try:
            checked = validate_artifact_integrity(
                unsealed, manifest, require_sealed=False, counters=self._counters
            )
        except ArtifactIntegrityError:
            self._store.evict_bundle(resolved.build_digest)
            return None
        self._counters.bundle_hits += 1
        return self._replay_checked_bundle(call, checked, manifest, target_checked)

    def _replay_checked_bundle(
        self,
        call: _CallState,
        checked: IntegrityCheckedBundle,
        manifest: ExpectedBundleManifest,
        target_checked: IntegrityCheckedBundle | None,
    ) -> LocalCertificate:
        toolchain = self._env_state.toolchain_paths(call.env)
        runtime = self._env_state.checker_runtime(
            self, toolchain, call.policy, call.deadline, self._counters
        )
        storage = self._env_state.session_storage(self)
        outcome = replay_certificate(
            checked=checked,
            context=CheckerExecutionContext(
                toolchain=toolchain,
                runtime=runtime,
                env=call.env,
                slot=storage.slot_for_identity(manifest.identity.digest()),
                policy=call.policy,
                deadline=call.deadline,
                checker_parent_dir=storage.checker_runs_dir,
                counters=self._counters,
            ),
            target_checked=target_checked,
        )
        updated = CompiledBundle(
            build_digest=manifest.build_digest,
            dep_oleans=checked.dep_oleans,
            self_oleans=checked.self_oleans,
            sealed_entrypoint=outcome.sealed_entrypoint,
            sealed_checker_digest=(
                call.env.checker_digest if outcome.sealed_entrypoint is not None else None
            ),
        )
        self._record_verified_bundle(call, manifest, updated, outcome.certificate)
        return outcome.certificate

    def _build_from_source(
        self,
        call: _CallState,
        node: PlannedNode,
        manifest: ExpectedBundleManifest,
        dep_oleans: tuple[OleanEntry, ...],
        target_checked: IntegrityCheckedBundle | None,
    ) -> None:
        toolchain = self._env_state.toolchain_paths(call.env)
        self._env_state.ensure_sandbox(toolchain, call.policy, call.deadline)
        runtime = self._env_state.checker_runtime(
            self, toolchain, call.policy, call.deadline, self._counters
        )
        storage = self._env_state.session_storage(self)
        build = compile_and_verify(
            SourceBuildRequest(
                node=node,
                manifest=manifest,
                dep_oleans=dep_oleans,
                target_checked=target_checked,
                slot=storage.slot_for_identity(manifest.identity.digest()),
                toolchain=toolchain,
                runtime=runtime,
                env=call.env,
                policy=call.policy,
                deadline=call.deadline,
                checker_parent_dir=storage.checker_runs_dir,
                counters=self._counters,
            )
        )
        self._record_verified_bundle(call, manifest, build.bundle, build.certificate)

    def _record_verified_bundle(
        self,
        call: _CallState,
        manifest: ExpectedBundleManifest,
        bundle: CompiledBundle,
        certificate: LocalCertificate,
    ) -> None:
        self._store.store_bundle(bundle)
        self._store.store_certificate(certificate)
        call.certificates[manifest.artifact_ref] = certificate
        call.checked_bundles[manifest.artifact_ref] = IntegrityCheckedBundle(
            manifest=manifest,
            dep_oleans=bundle.dep_oleans,
            self_oleans=bundle.self_oleans,
            sealed_entrypoint=bundle.sealed_entrypoint,
        )

    def _prepare_upstream_inputs(
        self,
        call: _CallState,
        node: PlannedNode,
    ) -> tuple[tuple[OleanEntry, ...], IntegrityCheckedBundle | None]:
        self._ensure_checked_bundles_for(call, node)
        dep_bundles = [call.checked_bundles[ref] for ref in node.dependencies]
        assumption_bundles = [call.checked_bundles[ref] for ref in node.assumptions]
        target_checked = call.checked_bundles[node.target] if node.target is not None else None
        return collect_upstream_oleans(dep_bundles, assumption_bundles), target_checked

    def _ensure_checked_bundles_for(self, call: _CallState, root_node: PlannedNode) -> None:
        needed: dict[ArtifactRef, bool] = {}
        stack: list[tuple[ArtifactRef, bool]] = [
            *((ref, False) for ref in root_node.dependencies),
            *((ref, True) for ref in root_node.assumptions),
        ]
        if root_node.target is not None:
            stack.append((root_node.target, False))
        while stack:
            ref, req_sealed = stack.pop()
            existing = call.checked_bundles.get(ref)
            if existing is not None and (not req_sealed or existing.sealed_entrypoint is not None):
                continue
            prev = needed.get(ref)
            if prev is True or (prev is False and not req_sealed):
                continue
            needed[ref] = req_sealed
            upstream = call.plan.node(ref)
            stack.extend((dep, False) for dep in upstream.dependencies)
            stack.extend((assump, True) for assump in upstream.assumptions)
            if upstream.target is not None:
                stack.append((upstream.target, False))
        for ref in call.plan.topo_order:
            if ref in needed:
                self._materialize_single_checked_bundle(call, ref, require_sealed=needed[ref])

    def _materialize_single_checked_bundle(
        self,
        call: _CallState,
        ref: ArtifactRef,
        *,
        require_sealed: bool,
    ) -> None:
        node = call.plan.node(ref)
        resolved = call.identities[ref]
        dep_bundles = [call.checked_bundles[dep] for dep in node.dependencies]
        assumption_bundles = [call.checked_bundles[assump] for assump in node.assumptions]
        target_checked = call.checked_bundles[node.target] if node.target is not None else None
        dep_oleans = collect_upstream_oleans(dep_bundles, assumption_bundles)
        manifest = self._build_manifest(call, node, resolved, dep_oleans)
        cached = self._store.lookup_bundle(resolved.build_digest)
        if cached is not None:
            try:
                checked = validate_artifact_integrity(
                    cached, manifest, require_sealed=require_sealed, counters=self._counters
                )
            except ArtifactIntegrityError:
                self._store.evict_bundle(resolved.build_digest)
            else:
                call.checked_bundles[ref] = checked
                return
        self._build_from_source(call, node, manifest, dep_oleans, target_checked)
        rebuilt = call.checked_bundles[ref]
        if require_sealed and rebuilt.sealed_entrypoint is None:
            raise VerificationFailure(f"rebuilt assumption '{ref}' is missing sealed entrypoint")

    def _build_manifest(
        self,
        call: _CallState,
        node: PlannedNode,
        resolved: ResolvedIdentities,
        dep_oleans: tuple[OleanEntry, ...],
    ) -> ExpectedBundleManifest:
        target_node = call.plan.node(node.target) if node.target is not None else None
        target_ids = call.identities[node.target] if node.target is not None else None
        return build_expected_manifest(
            node=node,
            identities=resolved,
            dep_oleans=dep_oleans,
            target_node=target_node,
            target_identities=target_ids,
        )
