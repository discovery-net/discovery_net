"""Evidence identity resolution, manifest construction, reuse store, and source builds."""

from __future__ import annotations

import hashlib
import json
import shutil
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from discovery_net.knowledge_graph import ArtifactRef
from discovery_net.verification.artifacts import (
    set_tree_writable,
    validate_artifact_integrity,
)
from discovery_net.verification.certificates import (
    EVIDENCE_SCHEMA_VERSION,
    CompiledBundle,
    EnvironmentFingerprint,
    EvidenceIdentity,
    ExpectedBundleManifest,
    IntegrityCheckedBundle,
    LocalCertificate,
    OleanEntry,
    PipelineCounters,
    ResourcePolicy,
    contribution_evidence_digest,
)
from discovery_net.verification.checker import CheckerExecutionContext, replay_certificate
from discovery_net.verification.compiler import CompileContext, compile_artifact_files
from discovery_net.verification.planner import PlannedNode, VerificationPlan, VerificationSnapshot
from discovery_net.verification.toolchain import CheckerRuntime, ToolchainPaths
from discovery_net.verification.workspace import TrustedArtifactSlot


@dataclass(frozen=True, slots=True, kw_only=True)
class ResolvedIdentities:
    """Both checker-sensitive evidence identity and checker-independent build digest."""

    evidence: EvidenceIdentity
    build_digest: str


def resolve_identities(
    node: PlannedNode,
    *,
    upstream: Mapping[ArtifactRef, ResolvedIdentities],
    env: EnvironmentFingerprint,
) -> ResolvedIdentities:
    """Derive both `EvidenceIdentity` and checker-independent `build_digest` from a node."""
    artifact_digest = contribution_evidence_digest(node.contribution)
    dep_digests: list[str] = [f"dep:{upstream[ref].evidence.digest()}" for ref in node.dependencies]
    dep_digests.extend(f"assumption:{upstream[ref].evidence.digest()}" for ref in node.assumptions)
    if node.target is not None:
        dep_digests.append(f"target:{upstream[node.target].evidence.digest()}")
    evidence = EvidenceIdentity(
        artifact_digest=artifact_digest,
        toolchain_digest=env.toolchain_digest,
        mathlib_digest=env.mathlib_digest,
        checker_digest=env.checker_digest,
        compiler_flags=env.compiler_flags,
        dependency_digests=tuple(dep_digests),
    )
    compile_deps = [
        *(f"dep:{upstream[ref].build_digest}" for ref in node.dependencies),
        *(f"assumption:{upstream[ref].build_digest}" for ref in node.assumptions),
    ]
    build_payload = json.dumps(
        {
            "schema_version": EVIDENCE_SCHEMA_VERSION,
            "artifact_digest": artifact_digest,
            "toolchain_digest": env.toolchain_digest,
            "mathlib_digest": env.mathlib_digest,
            "compiler_flags": list(env.compiler_flags),
            "compile_deps": compile_deps,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    build_digest = hashlib.sha256(build_payload.encode("utf-8")).hexdigest()
    return ResolvedIdentities(evidence=evidence, build_digest=build_digest)


def resolve_plan_identities(
    plan: VerificationPlan,
    *,
    refs: Sequence[ArtifactRef],
    env: EnvironmentFingerprint,
    resolved: dict[ArtifactRef, ResolvedIdentities],
) -> None:
    """Resolve evidence and build identities for `refs` in dependency-first topological order."""
    for ref in refs:
        if ref in resolved:
            continue
        resolved[ref] = resolve_identities(plan.node(ref), upstream=resolved, env=env)


def build_expected_manifest(
    *,
    node: PlannedNode,
    identities: ResolvedIdentities,
    dep_oleans: tuple[OleanEntry, ...],
    target_node: PlannedNode | None = None,
    target_identities: ResolvedIdentities | None = None,
) -> ExpectedBundleManifest:
    """Derive the strict manifest a compiled bundle must satisfy before kernel replay."""
    target_ref = node.target
    target_digest = target_identities.evidence.digest() if target_identities is not None else None
    target_decl = target_node.spec.declaration if target_node is not None else None
    return ExpectedBundleManifest(
        artifact_ref=node.artifact_ref,
        identity=identities.evidence,
        build_digest=identities.build_digest,
        role=node.spec.role,
        declaration=node.spec.declaration,
        target_ref=target_ref,
        target_identity_digest=target_digest,
        target_declaration=target_decl,
        expected_dep_entries=tuple((entry.module, entry.sha256) for entry in dep_oleans),
        expected_self_modules=node.self_modules,
        entrypoint_module=node.entrypoint_module,
        transitive_assumptions=node.transitive_assumptions,
        assumption_decl_names=node.assumption_decl_names,
    )


class EvidenceStore:
    """Positive-only in-memory store for `LocalCertificate`s and `CompiledBundle`s.

    Certificates are keyed by `(artifact_ref, identity.digest())` (invalidated by any
    source, dependency, toolchain, Mathlib, compiler flag, or checker change). Compiled
    bundles are keyed by `build_digest` so a checker change can revalidate and replay an
    existing bundle without recompiling. Failures and timeouts are never stored here.
    """

    __slots__ = ("_bundles", "_certificates")

    def __init__(self) -> None:
        self._certificates: dict[tuple[ArtifactRef, str], LocalCertificate] = {}
        self._bundles: dict[str, CompiledBundle] = {}

    def lookup_certificate(
        self,
        artifact_ref: ArtifactRef,
        identity: EvidenceIdentity,
        snapshot: VerificationSnapshot,
        *,
        allow_reuse: bool = True,
    ) -> LocalCertificate | None:
        """Return an eligible cached `LocalCertificate`, checking policy, identity, and snapshot."""
        if not allow_reuse:
            return None
        cert = self._certificates.get((artifact_ref, identity.digest()))
        if cert is None:
            return None
        if cert.artifact_ref != artifact_ref or cert.identity != identity:
            return None
        if snapshot.get(artifact_ref) is None:
            return None
        if any(snapshot.get(ref) is None for ref in cert.transitive_assumptions):
            return None
        return cert

    def store_certificate(self, certificate: LocalCertificate) -> None:
        """Persist one positive `LocalCertificate` keyed by `(artifact_ref, identity.digest())`."""
        self._certificates[(certificate.artifact_ref, certificate.identity.digest())] = certificate

    def lookup_bundle(self, build_digest: str) -> CompiledBundle | None:
        """Return the cached `CompiledBundle` for `build_digest`, if present."""
        return self._bundles.get(build_digest)

    def store_bundle(self, bundle: CompiledBundle) -> None:
        """Persist one `CompiledBundle` keyed by `bundle.build_digest`."""
        self._bundles[bundle.build_digest] = bundle

    def evict_bundle(self, build_digest: str) -> None:
        """Remove a damaged or obsolete `CompiledBundle` from reuse."""
        self._bundles.pop(build_digest, None)


@dataclass(frozen=True, slots=True, kw_only=True)
class SourceBuildRequest:
    """Inputs required to reproduce a Lean artifact from pinned signed source."""

    node: PlannedNode
    manifest: ExpectedBundleManifest
    dep_oleans: tuple[OleanEntry, ...]
    target_checked: IntegrityCheckedBundle | None
    slot: TrustedArtifactSlot
    toolchain: ToolchainPaths
    runtime: CheckerRuntime
    env: EnvironmentFingerprint
    policy: ResourcePolicy
    deadline: float | None
    checker_parent_dir: Path | None = None
    timeout_override: float | None = None
    counters: PipelineCounters | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class VerifiedBuild:
    """Positive certificate and compiled bundle returned by explicit source reproduction."""

    certificate: LocalCertificate
    bundle: CompiledBundle


def compile_and_verify(request: SourceBuildRequest) -> VerifiedBuild:
    """Compile pinned source in isolation, validate manifest integrity, and replay in kernel.

    Always executes the full compile -> integrity -> replay pipeline without consulting
    cached verdicts or compiled bundles. Fresh integrity or replay failures stop
    immediately without retry.
    """
    _reset_slot_compiled_dir(request.slot)
    self_oleans = compile_artifact_files(
        contribution=request.node.contribution,
        dep_oleans=request.dep_oleans,
        trusted_out_dir=request.slot.compiled_dir,
        context=CompileContext(
            toolchain=request.toolchain,
            policy=request.policy,
            deadline=request.deadline,
            timeout_override=request.timeout_override,
            counters=request.counters,
        ),
    )
    raw_bundle = CompiledBundle(
        build_digest=request.manifest.build_digest,
        dep_oleans=request.dep_oleans,
        self_oleans=self_oleans,
    )
    checked = validate_artifact_integrity(
        raw_bundle, request.manifest, require_sealed=False, counters=request.counters
    )
    return _replay_fresh_build(request, raw_bundle, checked)


def _replay_fresh_build(
    request: SourceBuildRequest,
    raw_bundle: CompiledBundle,
    checked: IntegrityCheckedBundle,
) -> VerifiedBuild:
    outcome = replay_certificate(
        checked=checked,
        context=CheckerExecutionContext(
            toolchain=request.toolchain,
            runtime=request.runtime,
            env=request.env,
            slot=request.slot,
            policy=request.policy,
            deadline=request.deadline,
            checker_parent_dir=request.checker_parent_dir,
            timeout_override=request.timeout_override,
            counters=request.counters,
        ),
        target_checked=request.target_checked,
    )
    sealed_checker = request.env.checker_digest if outcome.sealed_entrypoint is not None else None
    final_bundle = CompiledBundle(
        build_digest=raw_bundle.build_digest,
        dep_oleans=raw_bundle.dep_oleans,
        self_oleans=raw_bundle.self_oleans,
        sealed_entrypoint=outcome.sealed_entrypoint,
        sealed_checker_digest=sealed_checker,
    )
    return VerifiedBuild(certificate=outcome.certificate, bundle=final_bundle)


def _reset_slot_compiled_dir(slot: TrustedArtifactSlot) -> None:
    slot.prepare()
    if slot.compiled_dir.exists():
        set_tree_writable(slot.compiled_dir)
        shutil.rmtree(slot.compiled_dir)
    slot.compiled_dir.mkdir(parents=True, exist_ok=True)
