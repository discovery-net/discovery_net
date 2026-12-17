"""Typed request/response boundary and independent kernel replay for Lean verification."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from discovery_net.knowledge_graph import ArtifactRef, Contribution, LeanRole
from discovery_net.verification.artifacts import (
    IntegrityCheckedArtifact,
    LeanModuleLayout,
    file_sha256,
    materialize_oleans,
)
from discovery_net.verification.certificates import (
    EvidenceIdentity,
    FailureKind,
    OleanEntry,
    PipelineCounters,
    ResourcePolicy,
    UnverifiableError,
    VerificationFailure,
    VerifiedNode,
)
from discovery_net.verification.execution import ExecutionPlan, run_planned_process
from discovery_net.verification.toolchain import ToolchainInfo
from discovery_net.verification.workspace import TrustedArtifactSlot


@dataclass(frozen=True, slots=True, kw_only=True)
class CheckerExecutionContext:
    """Execution parameters for one kernel checker invocation."""

    toolchain: ToolchainInfo
    slot: TrustedArtifactSlot
    policy: ResourcePolicy
    deadline: float | None
    timeout_override: float | None = None
    counters: PipelineCounters | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class ReplaySpec:
    """Mathematical target metadata supplied to independent kernel replay."""

    contribution: Contribution
    transitive_assumptions: tuple[ArtifactRef, ...]
    assumption_decl_names: frozenset[str]
    evidence_identity: EvidenceIdentity | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class StatementCheckInputs:
    """Inputs required to build a statement verify-and-seal checker request."""

    sysroot: Path
    dep_oleans: tuple[OleanEntry, ...]
    helper_oleans: tuple[OleanEntry, ...]
    entrypoint_olean: OleanEntry
    declaration: str
    sealed_out: Path
    verified_deps_dir: Path
    allowed_assumptions: frozenset[str]


@dataclass(frozen=True, slots=True, kw_only=True)
class ProofCheckInputs:
    """Inputs required to build a proof or refutation checker request."""

    sysroot: Path
    role: LeanRole
    declaration: str
    dep_oleans: tuple[OleanEntry, ...]
    self_oleans: tuple[OleanEntry, ...]
    target_node: VerifiedNode | None
    allowed_assumptions: frozenset[str]


def build_context_request(
    *,
    sysroot: Path,
    dep_oleans: tuple[OleanEntry, ...],
    self_oleans: tuple[OleanEntry, ...],
    allowed_assumptions: frozenset[str],
) -> dict[str, object]:
    """Build the kernel checker payload for a `CONTEXT` artifact."""
    return {
        "command": "verify_context",
        "sysroot": str(sysroot),
        "dep_oleans": [entry.to_json() for entry in dep_oleans],
        "self_oleans": [entry.to_json() for entry in self_oleans],
        "allowed_assumptions": sorted(allowed_assumptions),
    }


def build_statement_request(inputs: StatementCheckInputs) -> dict[str, object]:
    """Build the kernel checker payload for verifying and sealing a `STATEMENT`."""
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


def build_proof_request(inputs: ProofCheckInputs) -> dict[str, object]:
    """Build the kernel checker payload for a `PROOF` or `REFUTATION`."""
    mode = _proof_mode(inputs.role, inputs.target_node is not None)
    request: dict[str, object] = {
        "command": "verify_proof",
        "sysroot": str(inputs.sysroot),
        "dep_oleans": [entry.to_json() for entry in inputs.dep_oleans],
        "self_oleans": [entry.to_json() for entry in inputs.self_oleans],
        "declaration": inputs.declaration,
        "mode": mode,
        "allowed_assumptions": sorted(inputs.allowed_assumptions),
    }
    if inputs.target_node is not None:
        if inputs.target_node.declaration is None:
            raise VerificationFailure("target statement node has no declaration")
        request["target"] = {
            "dep_oleans": [entry.to_json() for entry in inputs.target_node.dep_oleans],
            "self_oleans": [entry.to_json() for entry in inputs.target_node.self_oleans],
            "declaration": inputs.target_node.declaration,
        }
    return request


def _proof_mode(role: LeanRole, has_target: bool) -> str:
    if role is LeanRole.REFUTATION:
        return "refutes"
    if has_target:
        return "proves"
    return "standalone"


def replay_artifact(
    *,
    checked: IntegrityCheckedArtifact,
    spec: ReplaySpec,
    context: CheckerExecutionContext,
) -> VerifiedNode:
    """Independently replay integrity-checked `.olean` artifacts through the kernel checker.

    Requires an `IntegrityCheckedArtifact` and never invokes the Lean compiler.
    """
    lean_spec = spec.contribution.lean
    if lean_spec is None:
        raise VerificationFailure("contribution has no LeanSpec")
    context.slot.prepare_checker_dirs()
    if lean_spec.role is LeanRole.STATEMENT:
        return _replay_statement(checked=checked, spec=spec, context=context)
    payload, declaration = _build_non_statement_payload(checked, spec, context)
    response = run_checker(context=context, payload=payload)
    return VerifiedNode(
        role=lean_spec.role,
        declaration=declaration,
        self_oleans=checked.self_oleans,
        dep_oleans=checked.dep_oleans,
        sealed_entrypoint_olean=None,
        axioms=extract_axioms(response),
        transitive_assumptions=spec.transitive_assumptions,
        assumption_decl_names=spec.assumption_decl_names,
        evidence_identity=spec.evidence_identity,
    )


def _build_non_statement_payload(
    checked: IntegrityCheckedArtifact,
    spec: ReplaySpec,
    context: CheckerExecutionContext,
) -> tuple[dict[str, object], str | None]:
    assert spec.contribution.lean is not None
    lean_spec = spec.contribution.lean
    if lean_spec.role is LeanRole.CONTEXT:
        payload = build_context_request(
            sysroot=context.toolchain.sysroot,
            dep_oleans=checked.dep_oleans,
            self_oleans=checked.self_oleans,
            allowed_assumptions=spec.assumption_decl_names,
        )
        return payload, None
    assert lean_spec.declaration is not None
    payload = build_proof_request(
        ProofCheckInputs(
            sysroot=context.toolchain.sysroot,
            role=lean_spec.role,
            declaration=lean_spec.declaration,
            dep_oleans=checked.dep_oleans,
            self_oleans=checked.self_oleans,
            target_node=checked.target_node,
            allowed_assumptions=spec.assumption_decl_names,
        )
    )
    return payload, lean_spec.declaration


def _replay_statement(
    *,
    checked: IntegrityCheckedArtifact,
    spec: ReplaySpec,
    context: CheckerExecutionContext,
) -> VerifiedNode:
    assert spec.contribution.lean is not None
    lean_spec = spec.contribution.lean
    assert lean_spec.declaration is not None
    helper_oleans, entrypoint_olean = checked.self_oleans[:-1], checked.self_oleans[-1]
    sealed_out = context.slot.sealed_olean_path(
        LeanModuleLayout.from_source_path(lean_spec.entrypoint)
    )
    sealed_out.parent.mkdir(parents=True, exist_ok=True)
    materialize_oleans(context.slot.verified_deps_dir, (*checked.dep_oleans, *helper_oleans))
    payload = build_statement_request(
        StatementCheckInputs(
            sysroot=context.toolchain.sysroot,
            dep_oleans=checked.dep_oleans,
            helper_oleans=helper_oleans,
            entrypoint_olean=entrypoint_olean,
            declaration=lean_spec.declaration,
            sealed_out=sealed_out,
            verified_deps_dir=context.slot.verified_deps_dir,
            allowed_assumptions=spec.assumption_decl_names,
        )
    )
    response = run_checker(context=context, payload=payload)
    sealed = _build_sealed_olean_entry(sealed_out, entrypoint_olean.module)
    return VerifiedNode(
        role=lean_spec.role,
        declaration=lean_spec.declaration,
        self_oleans=checked.self_oleans,
        dep_oleans=checked.dep_oleans,
        sealed_entrypoint_olean=sealed,
        axioms=extract_axioms(response),
        transitive_assumptions=spec.transitive_assumptions,
        assumption_decl_names=spec.assumption_decl_names,
        evidence_identity=spec.evidence_identity,
    )


def _build_sealed_olean_entry(sealed_out: Path, module: str) -> OleanEntry:
    if sealed_out.is_symlink() or not sealed_out.is_file():
        raise UnverifiableError(
            "kernel checker did not produce expected sealed statement olean",
            failure_kind=FailureKind.CHECKER_MALFORMED,
        )
    return OleanEntry(
        module=module,
        path=sealed_out,
        sha256=file_sha256(sealed_out),
        size_bytes=sealed_out.stat().st_size,
    )


def run_checker(
    *,
    context: CheckerExecutionContext,
    payload: dict[str, object],
) -> dict[str, object]:
    """Invoke the trusted Lean kernel checker and parse its structured JSON response."""
    context.slot.prepare_checker_dirs()
    request_path = context.slot.checker_request_path
    response_path = context.slot.checker_response_path
    request_payload = dict(payload)
    request_payload["mathlib"] = context.toolchain.mathlib.is_configured
    request_payload["response_path"] = str(response_path)
    request_path.write_text(json.dumps(request_payload), encoding="utf-8")

    plan = ExecutionPlan.for_checker(
        slot=context.slot,
        toolchain=context.toolchain,
        policy=context.policy,
        timeout_override=context.timeout_override,
    )
    if context.counters is not None:
        context.counters.kernel_replays += 1
    run_planned_process(
        _checker_command(context.toolchain, request_path),
        plan,
        label="running kernel checker",
        deadline=context.deadline,
    )
    return _read_checker_response(response_path)


def _checker_command(toolchain: ToolchainInfo, request_path: Path) -> tuple[str, ...]:
    if toolchain.checker_executable is not None:
        return (str(toolchain.checker_executable), str(request_path))
    return (
        toolchain.lean_exe,
        "--run",
        str(toolchain.checker_runner),
        str(request_path),
    )


def _read_checker_response(response_path: Path) -> dict[str, object]:
    if not response_path.is_file():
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


def extract_axioms(response: dict[str, object]) -> tuple[str, ...]:
    """Extract declared axiom names from a successful kernel checker response."""
    raw = response.get("axioms")
    if not isinstance(raw, list):
        return ()
    return tuple(str(item) for item in raw if isinstance(item, str))
