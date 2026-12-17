"""Typed request/response boundary for executing the sandboxed trusted Lean kernel checker."""

from __future__ import annotations

import json
import os
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from discovery_net.knowledge_graph import LeanRole
from discovery_net.verification.certificates import (
    FailureKind,
    OleanEntry,
    ResourcePolicy,
    UnverifiableError,
    VerificationFailure,
    VerifiedNode,
)
from discovery_net.verification.process_limits import (
    ProcessRunRequest,
    clean_subprocess_env,
    run_lean_process,
)
from discovery_net.verification.sandbox import SandboxPaths
from discovery_net.verification.toolchain import ToolchainInfo

type SandboxWrapper = Callable[[tuple[str, ...], SandboxPaths], tuple[str, ...]]

_OUTCOME_FAILURE_KINDS: Final[dict[str, FailureKind]] = {
    "heartbeat_limit": FailureKind.HEARTBEAT_LIMIT,
    "recursion_limit": FailureKind.RECURSION_LIMIT,
    "memory_limit": FailureKind.OOM_KILL,
    "timeout": FailureKind.TIMEOUT,
    "error": FailureKind.OPERATIONAL_ERROR,
}


@dataclass(frozen=True, slots=True, kw_only=True)
class CheckerExecutionContext:
    """Execution parameters for one sandboxed kernel checker invocation."""

    toolchain: ToolchainInfo
    work_dir: Path
    policy: ResourcePolicy
    deadline: float | None
    wrap_sandbox: SandboxWrapper
    mathlib_configured: bool
    ro_input_dirs: tuple[Path, ...] = ()
    rw_output_dirs: tuple[Path, ...] = ()
    timeout_override: float | None = None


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


def build_statement_request(
    *,
    sysroot: Path,
    dep_oleans: tuple[OleanEntry, ...],
    helper_oleans: tuple[OleanEntry, ...],
    entrypoint_olean: OleanEntry,
    declaration: str,
    sealed_out: Path,
    verified_deps_dir: Path,
    allowed_assumptions: frozenset[str],
) -> dict[str, object]:
    """Build the kernel checker payload for verifying and sealing a `STATEMENT`."""
    return {
        "command": "verify_and_seal_statement",
        "sysroot": str(sysroot),
        "dep_oleans": [entry.to_json() for entry in dep_oleans],
        "helper_oleans": [entry.to_json() for entry in helper_oleans],
        "entrypoint_olean": entrypoint_olean.to_json(),
        "declaration": declaration,
        "sealed_out_path": str(sealed_out),
        "verified_olean_dirs": [str(verified_deps_dir)],
        "allowed_assumptions": sorted(allowed_assumptions),
    }


def build_proof_request(
    *,
    sysroot: Path,
    role: LeanRole,
    declaration: str,
    dep_oleans: tuple[OleanEntry, ...],
    self_oleans: tuple[OleanEntry, ...],
    target_node: VerifiedNode | None,
    allowed_assumptions: frozenset[str],
) -> dict[str, object]:
    """Build the kernel checker payload for a `PROOF` or `REFUTATION`."""
    mode = _proof_mode(role, target_node is not None)
    request: dict[str, object] = {
        "command": "verify_proof",
        "sysroot": str(sysroot),
        "dep_oleans": [entry.to_json() for entry in dep_oleans],
        "self_oleans": [entry.to_json() for entry in self_oleans],
        "declaration": declaration,
        "mode": mode,
        "allowed_assumptions": sorted(allowed_assumptions),
    }
    if target_node is not None:
        if target_node.declaration is None:
            raise VerificationFailure("target statement node has no declaration")
        request["target"] = {
            "dep_oleans": [entry.to_json() for entry in target_node.dep_oleans],
            "self_oleans": [entry.to_json() for entry in target_node.self_oleans],
            "declaration": target_node.declaration,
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
    """Invoke the trusted Lean kernel checker inside the OS sandbox and decode its response."""
    request_path = context.work_dir / "checker_request.json"
    response_path = context.work_dir / "checker_response.json"
    request_payload = dict(payload)
    request_payload["mathlib"] = context.toolchain.mathlib is not None
    request_payload["response_path"] = str(response_path)
    request_payload["max_heartbeats"] = context.policy.checker_max_heartbeats
    request_payload["max_rec_depth"] = context.policy.checker_max_rec_depth
    request_path.write_text(json.dumps(request_payload), encoding="utf-8")

    home_dir = context.work_dir / "checker_home"
    tmp_dir = context.work_dir / "checker_tmp"
    home_dir.mkdir(parents=True, exist_ok=True)
    tmp_dir.mkdir(parents=True, exist_ok=True)
    clean_env = _checker_env(context.toolchain, home_dir=home_dir, tmp_dir=tmp_dir)
    sandbox_paths = SandboxPaths(
        writable_dir=context.work_dir,
        ro_deps_dir=context.toolchain.checker_dir,
        sysroot=context.toolchain.sysroot,
        library_paths=context.toolchain.library_paths,
        extra_ro_paths=context.ro_input_dirs,
        extra_rw_paths=context.rw_output_dirs,
        max_tmpfs_bytes=context.policy.max_tmpfs_bytes,
    )
    timeout = (
        context.timeout_override
        if context.timeout_override is not None
        else context.policy.timeout_seconds
    )
    run_lean_process(
        ProcessRunRequest(
            args=context.wrap_sandbox(
                _checker_command(context.toolchain, request_path), sandbox_paths
            ),
            cwd=context.work_dir,
            env=clean_env,
            label="running kernel checker",
            timeout_seconds=timeout,
            deadline=context.deadline,
            failure_is_unverifiable=True,
            mathlib_configured=context.mathlib_configured,
            max_output_bytes=context.policy.max_output_bytes,
            memory_max_bytes=context.policy.memory_max_bytes,
            max_tmpfs_bytes=context.policy.max_tmpfs_bytes,
            max_pids=context.policy.max_pids,
            cgroup_root=context.policy.cgroup_root,
            redact_paths=(context.work_dir,),
        )
    )
    return parse_checker_response_file(
        response_path,
        max_bytes=context.policy.max_checker_response_bytes,
    )


def _checker_env(toolchain: ToolchainInfo, *, home_dir: Path, tmp_dir: Path) -> dict[str, str]:
    search_dirs = (toolchain.libdir, toolchain.checker_dir, *toolchain.library_paths)
    return clean_subprocess_env(
        lean_path=os.pathsep.join(map(str, search_dirs)),
        home_dir=home_dir,
        shared_lib_dir=toolchain.libdir,
        tmp_dir=tmp_dir,
    )


def _checker_command(toolchain: ToolchainInfo, request_path: Path) -> tuple[str, ...]:
    if toolchain.checker_executable is not None:
        return (str(toolchain.checker_executable), str(request_path))
    return (
        toolchain.lean_exe,
        "--run",
        str(toolchain.checker_runner),
        str(request_path),
    )


def parse_checker_response_file(response_path: Path, *, max_bytes: int) -> dict[str, object]:
    """Read, bound, and decode a typed JSON response written by the kernel checker."""
    if not response_path.is_file() or response_path.is_symlink():
        raise UnverifiableError(
            "kernel checker did not write a regular response file",
            failure_kind=FailureKind.CHECKER_MALFORMED,
        )
    raw_bytes = _read_bounded_bytes(response_path, max_bytes=max_bytes)
    raw_text = raw_bytes.decode("utf-8", errors="replace").strip()
    if not raw_text:
        raise UnverifiableError(
            "kernel checker produced an empty response",
            failure_kind=FailureKind.CHECKER_MALFORMED,
        )
    return parse_checker_response_text(raw_text)


def _read_bounded_bytes(path: Path, *, max_bytes: int) -> bytes:
    with path.open("rb") as handle:
        data = handle.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise UnverifiableError(
            f"kernel checker response exceeded {max_bytes} byte limit",
            failure_kind=FailureKind.OUTPUT_LIMIT,
        )
    return data


def parse_checker_response_text(raw_text: str) -> dict[str, object]:
    """Decode and dispatch a typed JSON payload from `_discovery_verify.lean`."""
    try:
        decoded: object = json.loads(raw_text)
    except json.JSONDecodeError as error:
        raise UnverifiableError(
            f"kernel checker returned malformed output: {raw_text[:200]}",
            failure_kind=FailureKind.CHECKER_MALFORMED,
        ) from error
    if not isinstance(decoded, dict):
        raise UnverifiableError(
            "kernel checker returned non-object JSON",
            failure_kind=FailureKind.CHECKER_MALFORMED,
        )
    return _dispatch_typed_outcome(decoded)


def _dispatch_typed_outcome(decoded: dict[str, object]) -> dict[str, object]:
    outcome = decoded.get("outcome")
    if decoded.get("ok") is True and outcome in {None, "ok"}:
        return decoded
    raw_reason = decoded.get("reason")
    reason = (
        str(raw_reason) if isinstance(raw_reason, str) and raw_reason else "kernel check failed"
    )
    if outcome == "rejected":
        raise VerificationFailure(reason)
    if isinstance(outcome, str) and outcome in _OUTCOME_FAILURE_KINDS:
        raise UnverifiableError(reason, failure_kind=_OUTCOME_FAILURE_KINDS[outcome])
    raise UnverifiableError(
        f"kernel checker returned unrecognized outcome '{outcome}': {reason}",
        failure_kind=FailureKind.CHECKER_MALFORMED,
    )


def extract_axioms(response: dict[str, object]) -> tuple[str, ...]:
    """Extract declared axiom names from a successful kernel checker response."""
    raw = response.get("axioms")
    if not isinstance(raw, list):
        return ()
    return tuple(str(item) for item in raw if isinstance(item, str))
