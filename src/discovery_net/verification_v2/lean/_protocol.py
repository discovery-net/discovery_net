"""Typed JSON request/response codec for ``_discovery_verify.lean``.

Encodes the three discriminated kernel-checker commands (``verify_context``,
``verify_and_seal_statement``, ``verify_proof``) without nullable bag fields
and strictly parses checker JSON responses against the closed set of canonical
rejection codes.
"""

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Literal, assert_never

from ..budget import Budget
from ..models import Incomplete, Rejected
from ._mathlib import MathlibInstallation, missing_cached_mathlib_in_reason
from ._paths import ProofMode, parse_bounded_json_int
from ._workspace import _UntrustedFileError, read_untrusted_file_nofollow

_MAX_CHECKER_RESPONSE_BYTES: Final[int] = 1 * 1024 * 1024

_REJECTED_CODES: Final[frozenset[str]] = frozenset(
    {
        "invalid_module",
        "forbidden_extension",
        "disallowed_import",
        "unsafe_constant",
        "partial_constant",
        "opaque_or_quot",
        "duplicate_constant",
        "conflicting_module",
        "kernel_replay_failed",
        "unknown_constant",
        "sorry_detected",
        "disallowed_axiom",
        "unexpected_axiom_declaration",
        "declaration_not_found",
        "invalid_declaration_kind",
        "unresolved_metavariables",
        "not_a_prop",
        "universe_mismatch",
        "type_mismatch",
        "kernel_check_failed",
    }
)


@dataclass(frozen=True, slots=True)
class _CheckerAccepted:
    """Marker indicating the trusted Lean kernel checker returned ``ok: true``."""


@dataclass(frozen=True, slots=True)
class _CheckerIO:
    """Common sysroot, output paths, and kernel limits for one checker invocation."""

    sysroot: Path
    response_path: Path
    type_repr_path: Path
    max_heartbeats: int
    max_rec_depth: int
    mathlib: bool = False


@dataclass(frozen=True, slots=True)
class _ProofTargetPayload:
    """Target statement modules and declaration for ``proves`` / ``refutes`` checks."""

    dep_oleans: tuple[tuple[str, Path], ...]
    self_oleans: tuple[tuple[str, Path], ...]
    declaration: str


@dataclass(frozen=True, slots=True)
class _ContextRequest:
    """Wire payload for ``verify_context`` (``Definition`` artifacts)."""

    io: _CheckerIO
    dep_oleans: tuple[tuple[str, Path], ...]
    self_oleans: tuple[tuple[str, Path], ...]
    allowed_assumptions: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class _StatementRequest:
    """Wire payload for ``verify_and_seal_statement`` (``Claim`` / ``Axiom`` artifacts)."""

    io: _CheckerIO
    dep_oleans: tuple[tuple[str, Path], ...]
    self_oleans: tuple[tuple[str, Path], ...]
    entrypoint_module: str
    declaration: str
    statement_kind: Literal["claim", "axiom"]
    sealed_out_path: Path
    verified_olean_dirs: tuple[Path, ...]
    allowed_assumptions: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class _ProofRequest:
    """Wire payload for ``verify_proof`` (``Proof`` / ``Refutation`` artifacts)."""

    io: _CheckerIO
    dep_oleans: tuple[tuple[str, Path], ...]
    self_oleans: tuple[tuple[str, Path], ...]
    entrypoint_module: str
    declaration: str
    mode: ProofMode
    allowed_assumptions: tuple[str, ...]
    target: _ProofTargetPayload | None


type _CheckerCommand = _ContextRequest | _StatementRequest | _ProofRequest


def _olean_json(entries: tuple[tuple[str, Path], ...]) -> list[dict[str, str]]:
    return [{"module": mod, "path": str(path)} for mod, path in entries]


def _base_payload(
    io: _CheckerIO,
    dep_oleans: tuple[tuple[str, Path], ...],
    self_oleans: tuple[tuple[str, Path], ...],
    allowed_assumptions: tuple[str, ...],
) -> dict[str, object]:
    return {
        "sysroot": str(io.sysroot),
        "dep_oleans": _olean_json(dep_oleans),
        "self_oleans": _olean_json(self_oleans),
        "allowed_assumptions": list(allowed_assumptions),
        "response_path": str(io.response_path),
        "type_repr_out_path": str(io.type_repr_path),
        "max_heartbeats": io.max_heartbeats,
        "max_rec_depth": io.max_rec_depth,
        "mathlib": io.mathlib,
    }


def build_checker_request(command: _CheckerCommand) -> dict[str, object]:
    """Serializes a discriminated ``_CheckerCommand`` into ``_discovery_verify.lean`` JSON."""
    payload = _base_payload(
        command.io, command.dep_oleans, command.self_oleans, command.allowed_assumptions
    )
    match command:
        case _ContextRequest():
            payload["command"] = "verify_context"
            return payload
        case _StatementRequest():
            payload.update(
                {
                    "command": "verify_and_seal_statement",
                    "statement_kind": command.statement_kind,
                    "entrypoint_module": command.entrypoint_module,
                    "declaration": command.declaration,
                    "sealed_out_path": str(command.sealed_out_path),
                    "verified_olean_dirs": [str(p) for p in command.verified_olean_dirs],
                }
            )
            return payload
        case _ProofRequest():
            payload.update(
                {
                    "command": "verify_proof",
                    "entrypoint_module": command.entrypoint_module,
                    "declaration": command.declaration,
                    "mode": command.mode,
                }
            )
            if command.target is not None:
                payload["target"] = {
                    "dep_oleans": _olean_json(command.target.dep_oleans),
                    "self_oleans": _olean_json(command.target.self_oleans),
                    "declaration": command.target.declaration,
                }
            return payload
        case _:
            assert_never(command)


def parse_checker_response(
    response_path: Path,
    *,
    root_dir: Path,
    budget: Budget,
    mathlib: MathlibInstallation | None = None,
) -> _CheckerAccepted | Rejected | Incomplete:
    """Reads and strictly validates the Lean kernel checker response JSON file."""
    try:
        raw_bytes = read_untrusted_file_nofollow(
            response_path, root_dir=root_dir, max_bytes=_MAX_CHECKER_RESPONSE_BYTES, budget=budget
        )
    except _UntrustedFileError as err:
        return Incomplete("output_limit" if err.is_limit else "malformed_checker_response")
    try:
        parsed: object = json.loads(raw_bytes.decode("utf-8"), parse_int=parse_bounded_json_int)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError):
        return Incomplete("malformed_checker_response")
    if not isinstance(parsed, dict) or not isinstance(parsed.get("ok"), bool):
        return Incomplete("malformed_checker_response")
    if parsed["ok"]:
        return _CheckerAccepted()
    code = parsed.get("code")
    if code == "invalid_request":
        return Incomplete("checker_protocol_error")
    reason = parsed.get("reason")
    if (
        code == "invalid_module"
        and isinstance(reason, str)
        and missing_cached_mathlib_in_reason(reason, mathlib)
    ):
        return Incomplete("mathlib_unavailable")
    if isinstance(code, str) and code in _REJECTED_CODES:
        return Rejected(code)
    return Incomplete("malformed_checker_response")
