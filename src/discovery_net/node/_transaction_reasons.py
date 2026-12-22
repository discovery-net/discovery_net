"""Sanitization and safe diagnostic formatting for TransactionValidator rejections."""

from __future__ import annotations

import re
from typing import Final

from discovery_net.knowledge_graph import (
    ArtifactRef,
    Contribution,
    ContributionKind,
    LeanRole,
)
from discovery_net.wire import CodecError

MAX_TRANSACTION_REASON_LENGTH: Final[int] = 256

_SAFE_CODEC_REASONS: Final[frozenset[str]] = frozenset(
    {
        "payload type is not supported",
        "payload fields are invalid",
        "payload is not canonical",
        "transaction fields are invalid",
        "transaction is not canonical",
        "value cannot be represented as canonical JSON",
    }
)
_SAFE_MODEL_ERRORS: Final[frozenset[str]] = frozenset(
    {
        "title must not be blank",
        "created_at must be timezone-aware",
        "from_contribution must not be blank",
        "to_contribution must not be blank",
        "a relation must connect two distinct contributions",
        "path must not be empty",
        "path must be a relative POSIX path without leading or trailing slash",
        "path must use POSIX forward slashes",
        "path must not contain control characters",
        "path must not contain empty, '.', or '..' segments",
        "Lean module path must end with '.lean'",
        "toolchain must not be blank",
        "toolchain must be a valid ASCII Lean toolchain pin",
        "declaration must not be blank",
        "declaration must be a valid dot-separated Lean identifier",
        "dependencies must not contain duplicate references",
        "dependencies must be strictly sorted",
        "assumptions must not contain duplicate references",
        "assumptions must be strictly sorted",
        "target must not be blank",
        "context LeanSpec must not set declaration",
        "context LeanSpec must not set target",
        "context LeanSpec must not set assumptions",
        "statement LeanSpec requires declaration",
        "statement LeanSpec must not set target",
        "statement LeanSpec must not set assumptions",
        "proof LeanSpec requires declaration",
        "refutation LeanSpec requires declaration",
        "refutation LeanSpec requires target",
        "dependencies and assumptions must be disjoint",
        "target must not appear in dependencies or assumptions",
        "files must not contain duplicate paths",
        "files must be strictly sorted by path",
        "lean entrypoint must match a file path in files",
        "Lean file paths must be unique case-insensitively",
        "artifact reference must be a valid CID",
        "artifact reference must be canonical CIDv1 raw sha2-256 base32",
    }
)
_SAFE_MODEL_PATTERNS: Final[tuple[re.Pattern[str], ...]] = (
    re.compile(
        r"^contribution kind '[a-z_]+' "
        r"(?:\([a-z_]+ plane\) cannot carry a LeanSpec"
        r"|requires LeanRole '[a-z_]+', got '[a-z_]+')$"
    ),
    re.compile(r"^path must not exceed [0-9]+ UTF-8 bytes$"),
    re.compile(r"^path segment must not exceed [0-9]+ UTF-8 bytes$"),
    re.compile(r"^Lean filename must not exceed [0-9]+ UTF-8 bytes$"),
    re.compile(r"^dependencies must not exceed [0-9]+ references$"),
    re.compile(r"^assumptions must not exceed [0-9]+ references$"),
    re.compile(r"^files must not exceed [0-9]+ files$"),
    re.compile(r"^files total content must not exceed [0-9]+ UTF-8 bytes$"),
    re.compile(
        r"^Lean module path uses a reserved top-level module: "
        r"(?i:Init|Lean|Lake|Std|DiscoveryVerify)$"
    ),
)
_PREFIX_SCRUBBED_MODEL_ERRORS: Final[tuple[tuple[str, str], ...]] = (
    (
        "Lean module path contains an invalid module segment:",
        "Lean module path contains an invalid module segment",
    ),
    (
        "file path '",
        "file path collides with directory prefix",
    ),
)
_CONTEXT_OR_PROOF_ROLES: Final[frozenset[LeanRole]] = frozenset({LeanRole.CONTEXT, LeanRole.PROOF})


def bound_reason(reason: str) -> str:
    """Normalize a rejection reason to bounded single-line printable text."""
    cleaned = "".join(ch if ch.isprintable() else " " for ch in reason)
    collapsed = " ".join(cleaned.split())
    if not collapsed:
        return "validation failed"
    if len(collapsed) <= MAX_TRANSACTION_REASON_LENGTH:
        return collapsed
    return f"{collapsed[: MAX_TRANSACTION_REASON_LENGTH - 3].rstrip()}..."


def codec_failure_reason(error: CodecError) -> str:
    """Extract an allowlisted static reason from a decode_transaction CodecError."""
    cause = error.__cause__
    if not isinstance(cause, CodecError):
        message = str(error)
        return message if message in _SAFE_CODEC_REASONS else "transaction fields are invalid"
    cause_message = str(cause)
    if cause_message == "payload fields are invalid":
        safe_model = _safe_model_error(cause.__cause__)
        if safe_model is not None:
            return safe_model
    if cause_message in _SAFE_CODEC_REASONS:
        return cause_message
    message = str(error)
    return message if message in _SAFE_CODEC_REASONS else "transaction fields are invalid"


def _safe_model_error(inner_cause: BaseException | None) -> str | None:
    if not isinstance(inner_cause, ValueError):
        return None
    message = str(inner_cause)
    if message in _SAFE_MODEL_ERRORS:
        return message
    if any(pattern.fullmatch(message) is not None for pattern in _SAFE_MODEL_PATTERNS):
        return message
    for prefix, scrubbed in _PREFIX_SCRUBBED_MODEL_ERRORS:
        if message.startswith(prefix):
            return scrubbed
    return None


def describe_lean_endpoint_error(
    source: Contribution,
    *,
    dependencies: tuple[tuple[ArtifactRef, Contribution], ...],
    assumptions: tuple[tuple[ArtifactRef, Contribution], ...],
    target: tuple[ArtifactRef, Contribution] | None,
    fallback: str,
) -> str:
    """Format a deterministic Lean endpoint error naming the offending ref and mismatch."""
    spec = source.lean
    if spec is None:
        return fallback
    allowed_deps = (
        frozenset({LeanRole.CONTEXT})
        if spec.role in (LeanRole.CONTEXT, LeanRole.STATEMENT)
        else _CONTEXT_OR_PROOF_ROLES
    )
    for ref, dep in dependencies:
        if dep.lean is None:
            return (
                f"Lean '{spec.role.value}' dependency {ref} must be a Lean contribution "
                f"(got '{dep.kind.value}')"
            )
        if dep.lean.role not in allowed_deps:
            roles = sorted(role.value for role in allowed_deps)
            return (
                f"Lean '{spec.role.value}' dependency {ref} requires role in {roles}, "
                f"got '{dep.lean.role.value}'"
            )
        if dep.lean.toolchain != spec.toolchain:
            return (
                f"Lean dependency {ref} toolchain '{dep.lean.toolchain}' "
                f"does not match '{spec.toolchain}'"
            )
    return _describe_assumption_or_target_error(source, assumptions, target, fallback)


def _describe_assumption_or_target_error(
    source: Contribution,
    assumptions: tuple[tuple[ArtifactRef, Contribution], ...],
    target: tuple[ArtifactRef, Contribution] | None,
    fallback: str,
) -> str:
    spec = source.lean
    if spec is None:
        return fallback
    for ref, assumption in assumptions:
        error = _check_statement_ref("assumption", ref, assumption, spec.toolchain)
        if error is not None:
            return error
    if target is not None:
        target_ref, target_contrib = target
        error = _check_statement_ref("target", target_ref, target_contrib, spec.toolchain)
        if error is not None:
            return error
        if spec.role is LeanRole.PROOF and target_contrib.kind is not ContributionKind.CLAIM:
            return f"Lean proof target {target_ref} must be a claim, not an axiom"
    return fallback


def _check_statement_ref(
    label: str,
    ref: ArtifactRef,
    contribution: Contribution,
    expected_toolchain: str,
) -> str | None:
    if contribution.lean is None:
        return f"Lean {label} {ref} must be a Lean statement (got '{contribution.kind.value}')"
    if contribution.lean.role is not LeanRole.STATEMENT:
        return f"Lean {label} {ref} must be a Lean statement, got '{contribution.lean.role.value}'"
    if contribution.lean.toolchain != expected_toolchain:
        return (
            f"Lean {label} {ref} toolchain '{contribution.lean.toolchain}' "
            f"does not match '{expected_toolchain}'"
        )
    return None
