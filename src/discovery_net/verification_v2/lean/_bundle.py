"""Pure binary bundle codec and integrity validator for ``verification_v2.lean``.

Implements the versioned binary bundle format (``DNLEAN\\x01\\x00``) with
canonical JSON manifests, strict pre-allocation invariant validation, and
chunked streaming SHA-256 verification over zero-copy ``memoryview`` slices.
Performs zero filesystem I/O and spawns zero subprocesses.
"""

import json
import struct
from dataclasses import dataclass
from typing import Final, NoReturn

from ..budget import Budget
from ..checking.backends import Bundle
from ._paths import (
    HASH_CHUNK_BYTES as _HASH_CHUNK_BYTES,
)
from ._paths import (
    ArtifactRole as ArtifactRole,
)
from ._paths import (
    BundleError as BundleError,
)
from ._paths import (
    BundleFileKind as BundleFileKind,
)
from ._paths import (
    ProofMode as ProofMode,
)
from ._paths import (
    compute_instance_digest as compute_instance_digest,
)
from ._paths import (
    expected_bundle_rel_path as expected_bundle_rel_path,
)
from ._paths import (
    folded_module_name as folded_module_name,
)
from ._paths import (
    is_valid_module_name as is_valid_module_name,
)
from ._paths import (
    is_valid_utf8 as is_valid_utf8,
)
from ._paths import (
    module_to_rel_path as module_to_rel_path,
)
from ._paths import (
    path_to_module as path_to_module,
)
from ._paths import (
    stream_sha256 as _stream_sha256,
)
from ._paths import (
    type_digest_prefix as type_digest_prefix,
)

BUNDLE_MAGIC: Final[bytes] = b"DNLEAN\x01\x00"
OLEAN_MAGIC: Final[bytes] = b"olean"
MIN_OLEAN_BYTES: Final[int] = 16
MAX_MANIFEST_BYTES: Final[int] = 4 * 1024 * 1024
_HEADER_BYTES: Final[int] = 12
_HEX_DIGEST_LEN: Final[int] = 64
_MAX_INT_DIGITS: Final[int] = 20
_HEX_CHARS: Final[frozenset[str]] = frozenset("0123456789abcdef")

_ROLE_MAP: Final[dict[str, ArtifactRole]] = {
    "definition": "definition",
    "claim": "claim",
    "axiom": "axiom",
    "proof": "proof",
    "refutation": "refutation",
}
_KIND_MAP: Final[dict[str, BundleFileKind]] = {
    "self_olean": "self_olean",
    "self_server": "self_server",
    "self_private": "self_private",
    "sealed_olean": "sealed_olean",
}
_MANIFEST_KEYS: Final[frozenset[str]] = frozenset(
    {
        "policy_fingerprint_hex",
        "role",
        "declaration",
        "has_target",
        "toolchain",
        "entrypoint_module",
        "self_order",
        "dep_instances",
        "assumption_instances",
        "files",
    }
)
_FILE_KEYS: Final[frozenset[str]] = frozenset({"kind", "module", "path", "size", "sha256"})


@dataclass(frozen=True, slots=True)
class BundleFileInput:
    kind: BundleFileKind
    module: str
    data: bytes


@dataclass(frozen=True, slots=True)
class BundleFileEntry:
    kind: BundleFileKind
    module: str
    path: str
    size: int
    sha256: str
    offset: int


@dataclass(frozen=True, slots=True)
class BundleManifest:
    policy_fingerprint_hex: str
    role: ArtifactRole
    declaration: str | None
    has_target: bool
    toolchain: str
    entrypoint_module: str
    self_order: tuple[str, ...]
    dep_instances: tuple[str, ...]
    assumption_instances: tuple[str, ...]
    files: tuple[BundleFileEntry, ...]


@dataclass(frozen=True, slots=True)
class BundleEncodeRequest:
    policy_fingerprint_hex: str
    role: ArtifactRole
    declaration: str | None
    has_target: bool
    toolchain: str
    entrypoint_module: str
    self_order: tuple[str, ...]
    dep_instances: tuple[str, ...]
    assumption_instances: tuple[str, ...]
    files: tuple[BundleFileInput, ...]
    max_bundle_bytes: int
    max_olean_bytes: int


@dataclass(frozen=True, slots=True)
class DecodedBundle:
    """Zero-copy validated view over a serialized Lean ``Bundle``."""

    manifest: BundleManifest
    _raw: bytes

    def payload_view(self, entry: BundleFileEntry) -> memoryview:
        return memoryview(self._raw)[entry.offset : entry.offset + entry.size]

    def entry_for(self, kind: BundleFileKind, module: str) -> BundleFileEntry | None:
        for entry in self.manifest.files:
            if entry.kind == kind and entry.module == module:
                return entry
        return None

    def sealed_entry(self) -> BundleFileEntry | None:
        for entry in self.manifest.files:
            if entry.kind == "sealed_olean":
                return entry
        return None


def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for key, val in pairs:
        if key in out:
            raise BundleError("corrupt_bundle")
        out[key] = val
    return out


def _reject_json_num(_token: str) -> NoReturn:
    raise BundleError("corrupt_bundle")


def _parse_bounded_int(token: str) -> int:
    if len(token) > _MAX_INT_DIGITS:
        raise BundleError("corrupt_bundle")
    return int(token)


def _parse_manifest_json(manifest_bytes: bytes) -> dict[str, object]:
    try:
        parsed: object = json.loads(
            manifest_bytes.decode("utf-8"),
            object_pairs_hook=_reject_duplicate_keys,
            parse_int=_parse_bounded_int,
            parse_float=_reject_json_num,
            parse_constant=_reject_json_num,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError) as err:
        raise BundleError("corrupt_bundle") from err
    if not isinstance(parsed, dict):
        raise BundleError("corrupt_bundle")
    canonical = json.dumps(
        parsed, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode("ascii")
    if canonical != manifest_bytes:
        raise BundleError("corrupt_bundle")
    return parsed


class _ManifestValidator:
    """Pure schema and invariant validator for untrusted bundle manifest objects."""

    __slots__ = ("_body_offset", "_max_olean_bytes", "_total_len")

    def __init__(self, *, body_offset: int, total_len: int, max_olean_bytes: int) -> None:
        self._body_offset = body_offset
        self._total_len = total_len
        self._max_olean_bytes = max_olean_bytes

    def validate(self, raw: dict[str, object]) -> BundleManifest:
        if set(raw.keys()) != _MANIFEST_KEYS:
            raise BundleError("corrupt_bundle")
        fp_hex = self._req_hex(raw["policy_fingerprint_hex"])
        role = _ROLE_MAP.get(self._req_str(raw["role"]))
        if role is None:
            raise BundleError("corrupt_bundle")
        declaration = self._req_declaration(raw["declaration"], role)
        has_target = self._req_has_target(raw["has_target"], role)
        toolchain = self._req_clean_str(raw["toolchain"])
        entrypoint = self._req_module(raw["entrypoint_module"])
        self_order = self._req_module_order(raw["self_order"])
        dep_instances = self._req_sorted_hex_list(raw["dep_instances"])
        assumption_instances = self._req_sorted_hex_list(raw["assumption_instances"])
        if role in {"definition", "claim", "axiom"} and assumption_instances:
            raise BundleError("corrupt_bundle")
        files = self._parse_files(raw["files"])
        self._check_file_invariants(role, entrypoint, self_order, files)
        return BundleManifest(
            fp_hex,
            role,
            declaration,
            has_target,
            toolchain,
            entrypoint,
            self_order,
            dep_instances,
            assumption_instances,
            files,
        )

    # lint-reason: untrusted bundle JSON boundary
    def _req_str(self, value: object) -> str:
        if not isinstance(value, str):
            raise BundleError("corrupt_bundle")
        return value

    # lint-reason: untrusted bundle JSON boundary
    def _req_hex(self, value: object) -> str:
        text = self._req_str(value)
        if len(text) != _HEX_DIGEST_LEN or not all(ch in _HEX_CHARS for ch in text):
            raise BundleError("corrupt_bundle")
        return text

    # lint-reason: untrusted bundle JSON boundary
    def _req_clean_str(self, value: object) -> str:
        text = self._req_str(value)
        if not text.strip() or "\x00" in text or not is_valid_utf8(text):
            raise BundleError("corrupt_bundle")
        return text

    # lint-reason: untrusted bundle JSON boundary
    def _req_module(self, value: object) -> str:
        mod = self._req_str(value)
        if not is_valid_module_name(mod):
            raise BundleError("corrupt_bundle")
        return mod

    # lint-reason: untrusted bundle JSON boundary
    def _req_declaration(self, value: object, role: ArtifactRole) -> str | None:
        if role == "definition":
            if value is not None:
                raise BundleError("corrupt_bundle")
            return None
        return self._req_clean_str(value)

    # lint-reason: untrusted bundle JSON boundary
    def _req_has_target(self, value: object, role: ArtifactRole) -> bool:
        if not isinstance(value, bool):
            raise BundleError("corrupt_bundle")
        if (role in {"definition", "claim", "axiom"} and value) or (
            role == "refutation" and not value
        ):
            raise BundleError("corrupt_bundle")
        return value

    # lint-reason: untrusted bundle JSON boundary
    def _req_module_order(self, value: object) -> tuple[str, ...]:
        if not isinstance(value, list) or not value:
            raise BundleError("corrupt_bundle")
        mods: list[str] = []
        seen: set[str] = set()
        for item in value:
            mod = self._req_module(item)
            if mod in seen:
                raise BundleError("corrupt_bundle")
            seen.add(mod)
            mods.append(mod)
        return tuple(mods)

    # lint-reason: untrusted bundle JSON boundary
    def _req_sorted_hex_list(self, value: object) -> tuple[str, ...]:
        if not isinstance(value, list):
            raise BundleError("corrupt_bundle")
        items: list[str] = []
        prev: str | None = None
        for item in value:
            digest = self._req_hex(item)
            if prev is not None and digest <= prev:
                raise BundleError("corrupt_bundle")
            prev = digest
            items.append(digest)
        return tuple(items)

    # lint-reason: untrusted bundle JSON boundary
    def _parse_one_file(self, item: object, offset: int) -> BundleFileEntry:
        if not isinstance(item, dict) or set(item.keys()) != _FILE_KEYS:
            raise BundleError("corrupt_bundle")
        kind = _KIND_MAP.get(self._req_str(item["kind"]))
        if kind is None:
            raise BundleError("corrupt_bundle")
        module = self._req_module(item["module"])
        size = item["size"]
        rel_path = expected_bundle_rel_path(kind, module)
        if (
            self._req_str(item["path"]) != rel_path
            or isinstance(size, bool)
            or not isinstance(size, int)
            or size < 0
        ):
            raise BundleError("corrupt_bundle")
        if size > self._max_olean_bytes:
            raise BundleError("olean_size_limit")
        if kind in {"self_olean", "sealed_olean"} and size < MIN_OLEAN_BYTES:
            raise BundleError("corrupt_bundle")
        return BundleFileEntry(kind, module, rel_path, size, self._req_hex(item["sha256"]), offset)

    # lint-reason: untrusted bundle JSON boundary
    def _parse_files(self, value: object) -> tuple[BundleFileEntry, ...]:
        if not isinstance(value, list) or not value:
            raise BundleError("corrupt_bundle")
        entries: list[BundleFileEntry] = []
        offset = self._body_offset
        prev_key: tuple[str, str] | None = None
        for item in value:
            entry = self._parse_one_file(item, offset)
            key = (entry.kind, entry.module)
            if prev_key is not None and key <= prev_key:
                raise BundleError("corrupt_bundle")
            prev_key = key
            offset += entry.size
            if offset > self._total_len:
                raise BundleError("corrupt_bundle")
            entries.append(entry)
        if offset != self._total_len:
            raise BundleError("corrupt_bundle")
        return tuple(entries)

    def _check_file_invariants(
        self,
        role: ArtifactRole,
        entrypoint: str,
        self_order: tuple[str, ...],
        files: tuple[BundleFileEntry, ...],
    ) -> None:
        by_kind: dict[BundleFileKind, set[str]] = {
            "self_olean": set(),
            "self_server": set(),
            "self_private": set(),
            "sealed_olean": set(),
        }
        for entry in files:
            by_kind[entry.kind].add(entry.module)
        self_mods = by_kind["self_olean"]
        if (
            len(self_mods) != len(self_order)
            or self_mods != set(self_order)
            or entrypoint not in self_mods
        ):
            raise BundleError("corrupt_bundle")
        if len({folded_module_name(mod) for mod in self_mods}) != len(self_mods):
            raise BundleError("corrupt_bundle")
        if by_kind["self_server"] != by_kind["self_private"] or not (
            by_kind["self_server"] <= self_mods
        ):
            raise BundleError("corrupt_bundle")
        expected_sealed = {entrypoint} if role in {"claim", "axiom"} else set()
        if by_kind["sealed_olean"] != expected_sealed:
            raise BundleError("corrupt_bundle")


def decode_bundle(
    raw: bytes, *, max_bundle_bytes: int, max_olean_bytes: int, budget: Budget
) -> DecodedBundle:
    """Validates framing, manifest, invariants, and streaming SHA-256 of ``raw``."""
    budget.check()
    if len(raw) > max_bundle_bytes:
        raise BundleError("bundle_size_limit")
    if len(raw) < _HEADER_BYTES or raw[:8] != BUNDLE_MAGIC:
        raise BundleError("corrupt_bundle")
    manifest_len: int = struct.unpack_from("!I", raw, 8)[0]
    body_offset = _HEADER_BYTES + manifest_len
    if manifest_len == 0 or manifest_len > MAX_MANIFEST_BYTES or body_offset > len(raw):
        raise BundleError("corrupt_bundle")
    budget.charge(1 + manifest_len // _HASH_CHUNK_BYTES)
    with budget.reserve(manifest_len * 5):
        manifest_obj = _parse_manifest_json(raw[_HEADER_BYTES:body_offset])
        manifest = _ManifestValidator(
            body_offset=body_offset, total_len=len(raw), max_olean_bytes=max_olean_bytes
        ).validate(manifest_obj)
    view = memoryview(raw)
    for entry in manifest.files:
        chunk = view[entry.offset : entry.offset + entry.size]
        if entry.kind in {"self_olean", "sealed_olean"} and chunk[:5] != OLEAN_MAGIC:
            raise BundleError("corrupt_bundle")
        if _stream_sha256(chunk, budget) != entry.sha256:
            raise BundleError("corrupt_bundle")
    return DecodedBundle(manifest=manifest, _raw=raw)


def _prepare_encode_files(
    req: BundleEncodeRequest, budget: Budget
) -> tuple[list[dict[str, object]], list[bytes], int]:
    meta_list: list[dict[str, object]] = []
    blobs: list[bytes] = []
    total_payload = 0
    for item in sorted(req.files, key=lambda x: (x.kind, x.module)):
        size = len(item.data)
        if size > req.max_olean_bytes:
            raise BundleError("olean_size_limit")
        if item.kind in {"self_olean", "sealed_olean"} and (
            size < MIN_OLEAN_BYTES or item.data[:5] != OLEAN_MAGIC
        ):
            raise BundleError("corrupt_bundle")
        meta_list.append(
            {
                "kind": item.kind,
                "module": item.module,
                "path": expected_bundle_rel_path(item.kind, item.module),
                "size": size,
                "sha256": _stream_sha256(memoryview(item.data), budget),
            }
        )
        blobs.append(item.data)
        total_payload += size
    return meta_list, blobs, total_payload


def _assemble_bundle(manifest_bytes: bytes, blobs: list[bytes], total_size: int) -> Bundle:
    out = bytearray(total_size)
    out[0:8] = BUNDLE_MAGIC
    struct.pack_into("!I", out, 8, len(manifest_bytes))
    pos = _HEADER_BYTES
    out[pos : pos + len(manifest_bytes)] = manifest_bytes
    pos += len(manifest_bytes)
    for blob in blobs:
        out[pos : pos + len(blob)] = blob
        pos += len(blob)
    return Bundle(bytes(out))


def encode_bundle(req: BundleEncodeRequest, *, budget: Budget) -> Bundle:
    """Encodes validated artifact outputs into a canonical binary ``Bundle``."""
    budget.check()
    meta_list, blobs, total_payload = _prepare_encode_files(req, budget)
    manifest_obj: dict[str, object] = {
        "policy_fingerprint_hex": req.policy_fingerprint_hex,
        "role": req.role,
        "declaration": req.declaration,
        "has_target": req.has_target,
        "toolchain": req.toolchain,
        "entrypoint_module": req.entrypoint_module,
        "self_order": list(req.self_order),
        "dep_instances": sorted(set(req.dep_instances)),
        "assumption_instances": sorted(set(req.assumption_instances)),
        "files": meta_list,
    }
    manifest_bytes = json.dumps(
        manifest_obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode("ascii")
    total_size = _HEADER_BYTES + len(manifest_bytes) + total_payload
    if len(manifest_bytes) > MAX_MANIFEST_BYTES or total_size > req.max_bundle_bytes:
        raise BundleError("bundle_size_limit")
    _ManifestValidator(
        body_offset=_HEADER_BYTES + len(manifest_bytes),
        total_len=total_size,
        max_olean_bytes=req.max_olean_bytes,
    ).validate(manifest_obj)
    with budget.reserve(total_size * 2):
        return _assemble_bundle(manifest_bytes, blobs, total_size)
