"""Pure Lean module path, folding, and digest helpers shared by bundle and checker code."""

import hashlib
import re
import struct
from pathlib import Path
from typing import Final, Literal
from unicodedata import normalize

from ..budget import Budget

type ArtifactRole = Literal["definition", "claim", "axiom", "proof", "refutation"]
type BundleFileKind = Literal["self_olean", "self_server", "self_private", "sealed_olean"]
type ProofMode = Literal["standalone", "proves", "refutes"]

HASH_CHUNK_BYTES: Final[int] = 64 * 1024
_RESERVED_ROOTS: Final[frozenset[str]] = frozenset({"init", "std", "lean", "lake", "mathlib"})
_SEGMENT_RE: Final = re.compile(r"[^\W\d][\w']*\Z")
_KIND_SUFFIX: Final[dict[BundleFileKind, str]] = {
    "self_olean": ".olean",
    "self_server": ".olean.server",
    "self_private": ".olean.private",
    "sealed_olean": ".olean",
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


def is_valid_utf8(text: str) -> bool:
    """Returns whether ``text`` encodes cleanly as UTF-8."""
    if text.isascii():
        return True
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def is_valid_module_name(module: str) -> bool:
    """Returns whether ``module`` is a valid, non-reserved Lean module name."""
    if (
        not module
        or "\x00" in module
        or "/" in module
        or "\\" in module
        or not is_valid_utf8(module)
    ):
        return False
    segments = module.split(".")
    for seg in segments:
        if not seg or seg == "_" or _SEGMENT_RE.match(seg) is None:
            return False
    return segments[0].casefold() not in _RESERVED_ROOTS


def path_to_module(path: str) -> str:
    """Validates a relative ``.lean`` POSIX path and returns its Lean module name."""
    if "\x00" in path or "\\" in path or not path.endswith(".lean") or not is_valid_utf8(path):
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
