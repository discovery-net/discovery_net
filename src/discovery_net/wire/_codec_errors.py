"""Fail-closed wire codec errors and non-reflecting Pydantic diagnostics."""

from __future__ import annotations

from pydantic import ValidationError

from discovery_net.knowledge_graph.errors import ValidationFailure

_KNOWN_WIRE_FIELDS = frozenset(
    {
        "assumptions",
        "body",
        "chain_id",
        "content",
        "created_at",
        "declaration",
        "dependencies",
        "entrypoint",
        "envelopes",
        "files",
        "from_contribution",
        "kind",
        "lean",
        "path",
        "payload",
        "payload_type",
        "role",
        "signature",
        "signer_public_key",
        "target",
        "title",
        "to_contribution",
        "toolchain",
    }
)


class CodecError(ValueError):
    """Raised when application bytes do not follow the canonical wire format."""

    def __init__(self, message: str, *, public_reason: str | None = None) -> None:
        super().__init__(message)
        self.public_reason: str | None = public_reason


def _safe_field_path(loc: tuple[int | str, ...], *, scope: str) -> str | None:
    # Artifact encoding historically validated the Lean spec separately, with local field names.
    if scope == "artifact" and loc[:1] == ("lean",):
        loc = loc[1:]
    if not loc:
        return None
    parts: list[str] = []
    for segment in loc:
        if isinstance(segment, int) and not isinstance(segment, bool) and segment >= 0:
            parts.append(str(segment))
        elif isinstance(segment, str) and segment in _KNOWN_WIRE_FIELDS:
            parts.append(segment)
        else:
            return None
    return ".".join(parts)


def pydantic_public_reason(error: ValidationError, fallback: str, *, scope: str) -> str:
    """Derive a fail-closed, non-reflecting public reason from a Pydantic ``ValidationError``."""
    errors = error.errors()
    for item in errors:
        ctx = item.get("ctx")
        ctx_err = ctx.get("error") if isinstance(ctx, dict) else None
        if not isinstance(ctx_err, ValidationFailure):
            continue
        field_path = _safe_field_path(item.get("loc", ()), scope=scope)
        return (
            f"{ctx_err.public_reason} (field '{field_path}')"
            if field_path is not None
            else ctx_err.public_reason
        )
    if not errors:
        return fallback
    first = errors[0]
    err_type = first.get("type", "")
    if err_type == "json_invalid":
        return f"{scope} must be valid UTF-8 JSON"
    if err_type == "extra_forbidden":
        return f"{fallback}: unexpected field"
    field_path = _safe_field_path(first.get("loc", ()), scope=scope)
    if field_path is None:
        return fallback
    if err_type == "missing":
        return f"{fallback}: missing required field '{field_path}'"
    if err_type == "timezone_aware":
        return f"{fallback}: field '{field_path}' must be timezone-aware"
    return f"{fallback}: invalid field '{field_path}'"


def prefix_envelope_error(error: CodecError, *, index: int, total: int) -> CodecError:
    """Attach the failing envelope index when decoding a multi-envelope transaction."""
    if total <= 1:
        return error
    detail = error.public_reason or "envelope fields are invalid"
    return CodecError(str(error), public_reason=f"envelope {index}: {detail}")


def translate_decode_error(
    error: ValidationError | ValidationFailure | TypeError | ValueError,
    *,
    label: str,
    scope: str,
) -> CodecError:
    """Translate a decode validation exception into a ``CodecError`` with a safe public reason."""
    if isinstance(error, ValidationError):
        return CodecError(
            label,
            public_reason=pydantic_public_reason(error, label, scope=scope),
        )
    if isinstance(error, ValidationFailure):
        return CodecError(label, public_reason=error.public_reason)
    return CodecError(label, public_reason=label)
