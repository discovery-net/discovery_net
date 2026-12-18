"""Manifest-bound independent Lean kernel replay and statement sealing."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from discovery_net.knowledge_graph import LeanRole
from discovery_net.verification.artifacts import (
    LeanModuleLayout,
    copy_regular_file_nofollow,
    materialize_oleans,
)
from discovery_net.verification.certificates import (
    EnvironmentFingerprint,
    ExpectedBundleManifest,
    FailureKind,
    IntegrityCheckedBundle,
    LocalCertificate,
    OleanEntry,
    PipelineCounters,
    ResourcePolicy,
    UnverifiableError,
    VerificationFailure,
)
from discovery_net.verification.execution import ExecutionPlan, run_planned_process
from discovery_net.verification.toolchain import CheckerRuntime, ToolchainPaths
from discovery_net.verification.workspace import (
    CheckerWorkspace,
    TrustedArtifactSlot,
    checker_workspace,
)


@dataclass(frozen=True, slots=True, kw_only=True)
class CheckerExecutionContext:
    """Execution parameters governing one independent kernel replay."""

    toolchain: ToolchainPaths
    runtime: CheckerRuntime
    env: EnvironmentFingerprint
    slot: TrustedArtifactSlot
    policy: ResourcePolicy
    deadline: float | None
    checker_parent_dir: Path | None = None
    timeout_override: float | None = None
    counters: PipelineCounters | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class ReplayOutcome:
    """Certificate and optional sealed statement output produced by kernel replay."""

    certificate: LocalCertificate
    sealed_entrypoint: OleanEntry | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class _StatementRequestInputs:
    sysroot: Path
    dep_oleans: tuple[OleanEntry, ...]
    helper_oleans: tuple[OleanEntry, ...]
    entrypoint_olean: OleanEntry
    declaration: str
    sealed_out: Path
    verified_deps_dir: Path
    allowed_assumptions: frozenset[str]


def replay_certificate(
    *,
    checked: IntegrityCheckedBundle,
    context: CheckerExecutionContext,
    target_checked: IntegrityCheckedBundle | None = None,
) -> ReplayOutcome:
    """Independently replay an integrity-checked bundle and bind its `LocalCertificate`.

    Requires an `IntegrityCheckedBundle`, verifies exact environment and target-manifest
    alignment, executes inside a fresh ephemeral `checker_workspace()`, and never imports
    or invokes the Lean compiler.
    """
    _verify_environment_binding(checked.manifest, context)
    _verify_target_binding(checked.manifest, target_checked)
    with checker_workspace(parent_dir=context.checker_parent_dir) as checker_ws:
        if checked.manifest.role is LeanRole.STATEMENT:
            return _replay_statement(checked=checked, context=context, checker_ws=checker_ws)
        payload = _build_non_statement_payload(
            checked=checked,
            sysroot=context.toolchain.sysroot,
            target_checked=target_checked,
        )
        response = _invoke_checker(context=context, checker_ws=checker_ws, payload=payload)
        certificate = _certificate_from_response(checked.manifest, response)
        return ReplayOutcome(certificate=certificate, sealed_entrypoint=None)


def _verify_environment_binding(
    manifest: ExpectedBundleManifest,
    context: CheckerExecutionContext,
) -> None:
    identity = manifest.identity
    env = context.env
    if context.runtime.checker_digest != env.checker_digest:
        raise VerificationFailure("checker runtime digest does not match environment fingerprint")
    if identity.toolchain_digest != env.toolchain_digest:
        raise VerificationFailure("manifest toolchain digest does not match active environment")
    if identity.mathlib_digest != env.mathlib_digest:
        raise VerificationFailure("manifest Mathlib digest does not match active environment")
    if identity.checker_digest != env.checker_digest:
        raise VerificationFailure("manifest checker digest does not match active environment")
    if identity.compiler_flags != env.compiler_flags:
        raise VerificationFailure("manifest compiler flags do not match active environment")


def _verify_target_binding(
    manifest: ExpectedBundleManifest,
    target_checked: IntegrityCheckedBundle | None,
) -> None:
    if manifest.target_ref is None:
        if target_checked is not None:
            raise VerificationFailure("unexpected target bundle supplied for untargeted artifact")
        return
    if target_checked is None:
        raise VerificationFailure("missing integrity-checked target bundle for targeted artifact")
    target_manifest = target_checked.manifest
    if target_manifest.artifact_ref != manifest.target_ref:
        raise VerificationFailure("target bundle artifact reference does not match manifest")
    if target_manifest.identity.digest() != manifest.target_identity_digest:
        raise VerificationFailure("target bundle evidence identity does not match manifest")
    if target_manifest.role is not LeanRole.STATEMENT:
        raise VerificationFailure("target bundle must have LeanRole.STATEMENT")
    if (
        not target_manifest.declaration
        or target_manifest.declaration != manifest.target_declaration
    ):
        raise VerificationFailure("target bundle declaration does not match manifest")


def _build_non_statement_payload(
    *,
    checked: IntegrityCheckedBundle,
    sysroot: Path,
    target_checked: IntegrityCheckedBundle | None,
) -> dict[str, object]:
    manifest = checked.manifest
    if manifest.role is LeanRole.CONTEXT:
        return {
            "command": "verify_context",
            "sysroot": str(sysroot),
            "dep_oleans": [entry.to_json() for entry in checked.dep_oleans],
            "self_oleans": [entry.to_json() for entry in checked.self_oleans],
            "allowed_assumptions": sorted(manifest.assumption_decl_names),
        }
    if not manifest.declaration:
        raise VerificationFailure(f"manifest for '{manifest.role.value}' is missing declaration")
    mode = _proof_mode(manifest.role, target_checked is not None)
    payload: dict[str, object] = {
        "command": "verify_proof",
        "sysroot": str(sysroot),
        "dep_oleans": [entry.to_json() for entry in checked.dep_oleans],
        "self_oleans": [entry.to_json() for entry in checked.self_oleans],
        "declaration": manifest.declaration,
        "mode": mode,
        "allowed_assumptions": sorted(manifest.assumption_decl_names),
    }
    if target_checked is not None:
        target_decl = target_checked.manifest.declaration
        if not target_decl:
            raise VerificationFailure("target statement bundle is missing declaration")
        payload["target"] = {
            "dep_oleans": [entry.to_json() for entry in target_checked.dep_oleans],
            "self_oleans": [entry.to_json() for entry in target_checked.self_oleans],
            "declaration": target_decl,
        }
    return payload


def _proof_mode(role: LeanRole, has_target: bool) -> str:
    if role is LeanRole.REFUTATION:
        return "refutes"
    if has_target:
        return "proves"
    return "standalone"


def _replay_statement(
    *,
    checked: IntegrityCheckedBundle,
    context: CheckerExecutionContext,
    checker_ws: CheckerWorkspace,
) -> ReplayOutcome:
    manifest = checked.manifest
    if not manifest.declaration:
        raise VerificationFailure("statement manifest is missing declaration")
    helper_oleans, entrypoint_olean = checked.self_oleans[:-1], checked.self_oleans[-1]
    layout = LeanModuleLayout.from_module_name(manifest.entrypoint_module)
    staged_sealed = layout.olean_path(checker_ws.sealed_staging_dir)
    staged_sealed.parent.mkdir(parents=True, exist_ok=True)
    materialize_oleans(checker_ws.verified_deps_dir, (*checked.dep_oleans, *helper_oleans))
    payload = _build_statement_payload(
        _StatementRequestInputs(
            sysroot=context.toolchain.sysroot,
            dep_oleans=checked.dep_oleans,
            helper_oleans=helper_oleans,
            entrypoint_olean=entrypoint_olean,
            declaration=manifest.declaration,
            sealed_out=staged_sealed,
            verified_deps_dir=checker_ws.verified_deps_dir,
            allowed_assumptions=manifest.assumption_decl_names,
        )
    )
    response = _invoke_checker(context=context, checker_ws=checker_ws, payload=payload)
    _verify_statement_declaration(response, manifest.declaration)
    sealed_entry = _install_sealed_olean(
        staged_sealed=staged_sealed,
        staging_root=checker_ws.sealed_staging_dir,
        slot=context.slot,
        layout=layout,
    )
    certificate = _certificate_from_response(manifest, response)
    return ReplayOutcome(certificate=certificate, sealed_entrypoint=sealed_entry)


def _build_statement_payload(inputs: _StatementRequestInputs) -> dict[str, object]:
    return {
        "command": "verify_and_seal_statement",
        "sysroot": str(inputs.sysroot),
        "dep_oleans": [entry.to_json() for entry in inputs.dep_oleans],
        "helper_oleans": [entry.to_json() for entry in inputs.helper_oleans],
        "entrypoint_olean": inputs.entrypoint_olean.to_json(),
        "declaration": inputs.declaration,
        "sealed_out_path": str(inputs.sealed_out),
        "verified_olean_dirs": [str(inputs.verified_deps_dir)],
        "allowed_assumptions": sorted(inputs.allowed_assumptions),
    }


def _verify_statement_declaration(response: dict[str, object], expected: str) -> None:
    reported = response.get("declaration")
    if not isinstance(reported, str) or reported != expected:
        raise UnverifiableError(
            f"kernel checker returned mismatched statement declaration: {reported!r}",
            failure_kind=FailureKind.CHECKER_MALFORMED,
        )


def _install_sealed_olean(
    *,
    staged_sealed: Path,
    staging_root: Path,
    slot: TrustedArtifactSlot,
    layout: LeanModuleLayout,
) -> OleanEntry:
    if staged_sealed.is_symlink() or not staged_sealed.is_file():
        raise UnverifiableError(
            "kernel checker did not produce expected sealed statement olean",
            failure_kind=FailureKind.CHECKER_MALFORMED,
        )
    slot.prepare()
    trusted_sealed = slot.sealed_olean_path(layout)
    trusted_sealed.parent.mkdir(parents=True, exist_ok=True)
    size_bytes, digest = copy_regular_file_nofollow(
        staged_sealed,
        trusted_sealed,
        root_dir=staging_root,
        rel_path=layout.rel_path,
    )
    return OleanEntry(
        module=layout.module_name,
        path=trusted_sealed,
        sha256=digest,
        size_bytes=size_bytes,
    )


def _invoke_checker(
    *,
    context: CheckerExecutionContext,
    checker_ws: CheckerWorkspace,
    payload: dict[str, object],
) -> dict[str, object]:
    request_path = checker_ws.request_path
    response_path = checker_ws.response_path
    if response_path.exists() or response_path.is_symlink():
        response_path.unlink()
    request_payload = dict(payload)
    request_payload["mathlib"] = context.toolchain.mathlib.is_configured
    request_payload["response_path"] = str(response_path)
    request_path.write_text(json.dumps(request_payload), encoding="utf-8")

    plan = ExecutionPlan.for_checker(
        checker_ws=checker_ws,
        toolchain=context.toolchain,
        runtime=context.runtime,
        policy=context.policy,
        timeout_override=context.timeout_override,
    )
    if context.counters is not None:
        context.counters.kernel_replays += 1
    run_planned_process(
        _checker_command(context.toolchain, context.runtime, request_path),
        plan,
        label="running kernel checker",
        deadline=context.deadline,
    )
    return _read_checker_response(response_path)


def _checker_command(
    toolchain: ToolchainPaths,
    runtime: CheckerRuntime,
    request_path: Path,
) -> tuple[str, ...]:
    if runtime.checker_executable is not None:
        return (str(runtime.checker_executable), str(request_path))
    return (
        toolchain.lean_exe,
        "--run",
        str(runtime.checker_runner),
        str(request_path),
    )


def _read_checker_response(response_path: Path) -> dict[str, object]:
    if response_path.is_symlink() or not response_path.is_file():
        raise UnverifiableError(
            "kernel checker did not write a response file",
            failure_kind=FailureKind.CHECKER_MALFORMED,
        )
    raw_response = response_path.read_text(encoding="utf-8", errors="replace").strip()
    if not raw_response:
        raise UnverifiableError(
            "kernel checker produced an empty response",
            failure_kind=FailureKind.CHECKER_MALFORMED,
        )
    try:
        decoded: object = json.loads(raw_response)
    except json.JSONDecodeError as error:
        raise UnverifiableError(
            f"kernel checker returned malformed output: {raw_response[:200]}",
            failure_kind=FailureKind.CHECKER_MALFORMED,
        ) from error
    if not isinstance(decoded, dict):
        raise UnverifiableError(
            "kernel checker returned non-object JSON",
            failure_kind=FailureKind.CHECKER_MALFORMED,
        )
    if decoded.get("ok") is not True:
        reason = decoded.get("reason")
        raise VerificationFailure(
            str(reason) if isinstance(reason, str) and reason else "kernel check failed"
        )
    return decoded


def _certificate_from_response(
    manifest: ExpectedBundleManifest,
    response: dict[str, object],
) -> LocalCertificate:
    raw_axioms = response.get("axioms")
    if not isinstance(raw_axioms, list) or not all(isinstance(item, str) for item in raw_axioms):
        raise UnverifiableError(
            "kernel checker response is missing a valid 'axioms' string list",
            failure_kind=FailureKind.CHECKER_MALFORMED,
        )
    return LocalCertificate(
        artifact_ref=manifest.artifact_ref,
        identity=manifest.identity,
        role=manifest.role,
        declaration=manifest.declaration,
        target=manifest.target_ref,
        axioms=tuple(raw_axioms),
        transitive_assumptions=manifest.transitive_assumptions,
    )
