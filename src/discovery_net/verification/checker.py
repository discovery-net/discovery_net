"""Typed request/response boundary for executing the trusted Lean kernel checker."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path

from discovery_net.knowledge_graph import LeanRole
from discovery_net.verification.certificates import (
    FailureKind,
    OleanEntry,
    UnverifiableError,
    VerificationFailure,
    VerifiedNode,
)
from discovery_net.verification.process_limits import (
    ProcessRunRequest,
    clean_subprocess_env,
    run_lean_process,
)
from discovery_net.verification.toolchain import ToolchainInfo


@dataclass(frozen=True, slots=True, kw_only=True)
class CheckerExecutionContext:
    """Execution parameters for one kernel checker invocation."""

    toolchain: ToolchainInfo
    work_dir: Path
    timeout_seconds: float
    deadline: float | None
    mathlib_configured: bool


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


def run_checker(
    *,
    context: CheckerExecutionContext,
    payload: dict[str, object],
) -> dict[str, object]:
    """Invoke the trusted Lean kernel checker and parse its structured JSON response."""
    request_path = context.work_dir / "checker_request.json"
    response_path = context.work_dir / "checker_response.json"
    request_payload = dict(payload)
    request_payload["mathlib"] = context.toolchain.mathlib.is_configured
    request_payload["response_path"] = str(response_path)
    request_path.write_text(json.dumps(request_payload), encoding="utf-8")

    home_dir = context.work_dir / "checker_home"
    home_dir.mkdir(parents=True, exist_ok=True)
    search_dirs = (
        context.toolchain.libdir,
        context.toolchain.checker_dir,
        *context.toolchain.library_paths,
    )
    clean_env = clean_subprocess_env(
        lean_path=os.pathsep.join(map(str, search_dirs)),
        home_dir=home_dir,
        shared_lib_dir=context.toolchain.libdir,
    )
    run_lean_process(
        ProcessRunRequest(
            args=_checker_command(context.toolchain, request_path),
            cwd=context.toolchain.checker_dir,
            env=clean_env,
            label="running kernel checker",
            timeout_seconds=context.timeout_seconds,
            deadline=context.deadline,
            failure_is_unverifiable=True,
            mathlib_configured=context.mathlib_configured,
        )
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
