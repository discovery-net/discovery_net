"""Pure leaf constants, path/module hygiene, JSON integer guards, and SHA-256 helpers."""

import hashlib
import struct
from pathlib import Path
from typing import Final, Literal
from unicodedata import normalize

from .._lean_syntax import (
    RESERVED_ROOTS,
    is_valid_lean_filename,
    is_valid_module_segment,
)
from .._lean_syntax import (
    is_valid_utf8 as is_valid_utf8,
)
from ..budget import Budget

type ArtifactRole = Literal["definition", "claim", "axiom", "proof", "refutation"]
type BundleFileKind = Literal[
    "self_olean",
    "self_server",
    "self_private",
    "sealed_olean",
    "sealed_server",
    "sealed_private",
]
type ProofMode = Literal["standalone", "proves", "refutes"]

BUNDLE_MAGIC: Final[bytes] = b"DNLEAN\x01\x00"
OLEAN_MAGIC: Final[bytes] = b"olean"
MIN_OLEAN_BYTES: Final[int] = 16
MAX_MANIFEST_BYTES: Final[int] = 4 * 1024 * 1024
HASH_CHUNK_BYTES: Final[int] = 64 * 1024
MAX_JSON_INT_DIGITS: Final[int] = 20

SELF_SIDECAR_SPECS: Final[tuple[tuple[BundleFileKind, str], ...]] = (
    ("self_server", ".olean.server"),
    ("self_private", ".olean.private"),
)
SEALED_SIDECAR_SPECS: Final[tuple[tuple[BundleFileKind, str], ...]] = (
    ("sealed_server", ".olean.server"),
    ("sealed_private", ".olean.private"),
)

_KIND_SUFFIX: Final[dict[BundleFileKind, str]] = {
    "self_olean": ".olean",
    "self_server": ".olean.server",
    "self_private": ".olean.private",
    "sealed_olean": ".olean",
    "sealed_server": ".olean.server",
    "sealed_private": ".olean.private",
}


class BundleError(Exception):
    """Raised when a serialized Lean bundle violates framing, schema, or digest rules."""

    __slots__ = ("cause",)

    def __init__(self, cause: str) -> None:
        self.cause = cause
        super().__init__(cause)


def folded_module_name(module: str) -> str:
    """Returns canonical NFC case-folded identity matching APFS collision rules."""
    return module.lower() if module.isascii() else normalize("NFC", module.casefold())


def is_clean_text(text: str) -> bool:
    """Returns whether ``text`` is non-blank, NUL-free, and valid UTF-8."""
    return bool(text.strip()) and "\x00" not in text and is_valid_utf8(text)


def sanitize_log_detail(detail: str, *, max_len: int = 256) -> str:
    """Strips control/non-printable chars, collapses whitespace, and truncates."""
    cleaned = [
        " " if ch.isspace() else ch
        for ch in detail
        if ch.isspace() or (ch.isprintable() and not (0x7F <= ord(ch) <= 0x9F))
    ]
    collapsed = " ".join("".join(cleaned).split())
    if len(collapsed) <= max_len:
        return collapsed
    return collapsed[: max(0, max_len - 3)] + "..."


def is_valid_olean_header(raw: bytes | bytearray | memoryview) -> bool:
    """Returns whether ``raw`` meets the minimum size and ``b'olean'`` magic header."""
    return len(raw) >= MIN_OLEAN_BYTES and raw[:5] == OLEAN_MAGIC


def parse_bounded_json_int(token: str) -> int:
    """Parses a JSON integer token while rejecting >20-digit integer bombs."""
    if len(token) > MAX_JSON_INT_DIGITS:
        raise ValueError("JSON integer exceeds maximum digit length")
    return int(token)


def has_valid_module_segments(module: str) -> bool:
    """Returns whether ``module`` consists of valid dot-separated Lean segments."""
    if (
        not module
        or "\x00" in module
        or "/" in module
        or "\\" in module
        or not is_valid_utf8(module)
    ):
        return False
    return all(is_valid_module_segment(seg) for seg in module.split("."))


def has_reserved_root(module: str, extra_reserved: frozenset[str] = frozenset()) -> bool:
    """Returns whether ``module``'s top-level segment falls in a reserved root namespace."""
    root = folded_module_name(module.partition(".")[0])
    return root in RESERVED_ROOTS or root in extra_reserved


def is_valid_module_name(module: str) -> bool:
    """Returns whether ``module`` is a valid, non-reserved, filename-bounded Lean module name."""
    if not has_valid_module_segments(module) or has_reserved_root(module):
        return False
    return is_valid_lean_filename(f"{module.rsplit('.', 1)[-1]}.lean")


def normalize_toolchain_version(toolchain: str) -> str:
    """Normalizes toolchain pins like ``leanprover/lean4:v4.36.0`` to ``4.36.0``."""
    value = toolchain.strip()
    if ":" in value:
        _, _, value = value.rpartition(":")
    if value.startswith("v"):
        value = value[1:]
    return value


def path_to_module(path: str) -> str:
    """Validates a relative ``.lean`` POSIX path and returns its Lean module name."""
    if "\x00" in path or "\\" in path or not path.endswith(".lean") or not is_valid_utf8(path):
        raise BundleError("invalid_artifact")
    if not is_valid_lean_filename(path):
        raise BundleError("invalid_artifact")
    stem = path[:-5]
    if not stem or "." in stem:
        raise BundleError("invalid_artifact")
    module = ".".join(stem.split("/"))
    if not is_valid_module_name(module):
        raise BundleError("invalid_artifact")
    return module


def module_to_rel_path(module: str, suffix: str = ".olean") -> Path:
    """Returns the canonical relative filesystem path for ``module`` with ``suffix``."""
    parts = module.split(".")
    return Path(*parts[:-1], f"{parts[-1]}{suffix}")


def expected_bundle_rel_path(kind: BundleFileKind, module: str) -> str:
    """Returns the canonical POSIX path string stored in bundle manifests."""
    return f"{module.replace('.', '/')}{_KIND_SUFFIX[kind]}"


def stream_sha256(view: memoryview, budget: Budget) -> str:
    """Computes chunked SHA-256 hex digest over ``view``, charging ``budget`` per chunk."""
    hasher = hashlib.sha256()
    if len(view) == 0:
        budget.charge(1)
        return hasher.hexdigest()
    for pos in range(0, len(view), HASH_CHUNK_BYTES):
        budget.charge(1)
        hasher.update(view[pos : pos + HASH_CHUNK_BYTES])
    return hasher.hexdigest()


def compute_instance_digest(
    policy_fingerprint: bytes, bundle_bytes: bytes, *, budget: Budget
) -> bytes:
    """Computes the canonical 32-byte ``Checked.instance`` digest for a bundle."""
    budget.charge(1)
    hasher = hashlib.sha256(b"dn-lean-instance-v1\x00")
    hasher.update(policy_fingerprint)
    hasher.update(struct.pack("!Q", len(bundle_bytes)))
    view = memoryview(bundle_bytes)
    for pos in range(0, len(view), HASH_CHUNK_BYTES):
        budget.charge(1)
        hasher.update(view[pos : pos + HASH_CHUNK_BYTES])
    return hasher.digest()


def type_digest_prefix(role: ArtifactRole, mode: ProofMode | None) -> bytes:
    """Returns the domain-separation prefix for ``Checked.checked_type`` digests."""
    return f"dn-lean-type-v1\x00{role}\x00{'' if mode is None else mode}\x00".encode("ascii")
