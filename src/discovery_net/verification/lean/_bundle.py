"""Pure binary bundle codec and integrity validator for ``verification.lean``.

Implements the versioned binary bundle format (``DNLEAN\\x01\\x00``) with
canonical JSON manifests, strict pre-allocation invariant validation, and
chunked streaming SHA-256 verification over zero-copy ``memoryview`` slices.
Performs zero filesystem I/O and spawns zero subprocesses.
"""

import json
import struct
from collections.abc import Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Final, NoReturn

from ..budget import Budget
from ..checking.backends import Bundle
from ._paths import (
    BUNDLE_MAGIC,
    HASH_CHUNK_BYTES,
    MAX_MANIFEST_BYTES,
    MIN_OLEAN_BYTES,
    ArtifactRole,
    BundleError,
    BundleFileKind,
    expected_bundle_rel_path,
    folded_module_name,
    is_clean_text,
    is_valid_module_name,
    is_valid_olean_header,
    parse_bounded_json_int,
    stream_sha256,
)

_HEADER_BYTES: Final[int] = 12
_HEX_DIGEST_LEN: Final[int] = 64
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
    "sealed_server": "sealed_server",
    "sealed_private": "sealed_private",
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
    """In-memory file entry supplied to ``encode_bundle``."""

    kind: BundleFileKind
    module: str
    data: bytes


@dataclass(frozen=True, slots=True)
class BundleFileEntry:
    """Validated file index entry inside a ``BundleManifest``."""

    kind: BundleFileKind
    module: str
    path: str
    size: int
    sha256: str
    offset: int


@dataclass(frozen=True, slots=True, kw_only=True)
class BundleMetadata:
    """Canonical semantic metadata shared between ``BundleManifest`` and ``encode_bundle``."""

    policy_fingerprint_hex: str
    role: ArtifactRole
    declaration: str | None
    has_target: bool
    toolchain: str
    entrypoint_module: str
    self_order: tuple[str, ...]
    dep_instances: tuple[str, ...]
    assumption_instances: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class BundleManifest:
    """Validated manifest pairing semantic metadata with ordered payload entries."""

    meta: BundleMetadata
    files: tuple[BundleFileEntry, ...]


@dataclass(frozen=True, slots=True)
class DecodedBundle:
    """Zero-copy validated view over a serialized Lean ``Bundle``."""

    manifest: BundleManifest
    _raw: bytes
    _by_kind_and_module: Mapping[tuple[BundleFileKind, str], BundleFileEntry] = field(
        default_factory=lambda: MappingProxyType({}), repr=False, compare=False, hash=False
    )

    def __post_init__(self) -> None:
        if not self._by_kind_and_module and self.manifest.files:
            index = {(entry.kind, entry.module): entry for entry in self.manifest.files}
            object.__setattr__(self, "_by_kind_and_module", MappingProxyType(index))

    def payload_view(self, entry: BundleFileEntry) -> memoryview:
        return memoryview(self._raw)[entry.offset : entry.offset + entry.size]

    def entry_for(self, kind: BundleFileKind, module: str) -> BundleFileEntry | None:
        return self._by_kind_and_module.get((kind, module))


def _is_hex_digest(text: str) -> bool:
    return len(text) == _HEX_DIGEST_LEN and all(ch in _HEX_CHARS for ch in text)


def _canonical_manifest_bytes(payload: dict[str, object]) -> bytes:
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode("ascii")


def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for key, val in pairs:
        if key in out:
            raise BundleError("corrupt_bundle")
        out[key] = val
    return out


def _reject_json_num(_token: str) -> NoReturn:
    raise BundleError("corrupt_bundle")


def _parse_manifest_json(manifest_bytes: bytes) -> dict[str, object]:
    try:
        parsed: object = json.loads(
            manifest_bytes.decode("utf-8"),
            object_pairs_hook=_reject_duplicate_keys,
            parse_int=parse_bounded_json_int,
            parse_float=_reject_json_num,
            parse_constant=_reject_json_num,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError) as err:
        raise BundleError("corrupt_bundle") from err
    if not isinstance(parsed, dict) or _canonical_manifest_bytes(parsed) != manifest_bytes:
        raise BundleError("corrupt_bundle")
    return parsed


def _check_sorted_hex_tuple(values: tuple[str, ...]) -> None:
    prev: str | None = None
    for digest in values:
        if not _is_hex_digest(digest) or (prev is not None and digest <= prev):
            raise BundleError("corrupt_bundle")
        prev = digest


def _check_metadata_invariants(meta: BundleMetadata) -> None:
    if (
        not _is_hex_digest(meta.policy_fingerprint_hex)
        or not is_clean_text(meta.toolchain)
        or not is_valid_module_name(meta.entrypoint_module)
        or not meta.self_order
    ):
        raise BundleError("corrupt_bundle")
    if meta.role == "definition":
        if meta.declaration is not None:
            raise BundleError("corrupt_bundle")
    elif meta.declaration is None or not is_clean_text(meta.declaration):
        raise BundleError("corrupt_bundle")
    if (meta.role in {"definition", "claim", "axiom"} and meta.has_target) or (
        meta.role == "refutation" and not meta.has_target
    ):
        raise BundleError("corrupt_bundle")
    if meta.role in {"definition", "claim", "axiom"} and meta.assumption_instances:
        raise BundleError("corrupt_bundle")
    if len(set(meta.self_order)) != len(meta.self_order) or any(
        not is_valid_module_name(mod) for mod in meta.self_order
    ):
        raise BundleError("corrupt_bundle")
    _check_sorted_hex_tuple(meta.dep_instances)
    _check_sorted_hex_tuple(meta.assumption_instances)


def _check_file_invariants(meta: BundleMetadata, files: tuple[BundleFileEntry, ...]) -> None:
    by_kind: dict[BundleFileKind, set[str]] = {k: set() for k in _KIND_MAP.values()}
    for entry in files:
        by_kind[entry.kind].add(entry.module)
    self_mods = by_kind["self_olean"]
    if (
        len(self_mods) != len(meta.self_order)
        or self_mods != set(meta.self_order)
        or meta.entrypoint_module not in self_mods
        or len({folded_module_name(mod) for mod in self_mods}) != len(self_mods)
    ):
        raise BundleError("corrupt_bundle")
    if by_kind["self_server"] != by_kind["self_private"] or not (
        by_kind["self_server"] <= self_mods
    ):
        raise BundleError("corrupt_bundle")
    expected_sealed = {meta.entrypoint_module} if meta.role in {"claim", "axiom"} else set()
    if by_kind["sealed_olean"] != expected_sealed:
        raise BundleError("corrupt_bundle")
    if by_kind["sealed_server"] != by_kind["sealed_private"] or not (
        by_kind["sealed_server"] <= expected_sealed
    ):
        raise BundleError("corrupt_bundle")


class _ManifestValidator:
    """Pure schema validator turning untrusted JSON dicts into ``BundleManifest``."""

    __slots__ = ("_body_offset", "_max_olean_bytes", "_total_len")

    def __init__(self, *, body_offset: int, total_len: int, max_olean_bytes: int) -> None:
        self._body_offset = body_offset
        self._total_len = total_len
        self._max_olean_bytes = max_olean_bytes

    def validate(self, raw: dict[str, object]) -> BundleManifest:
        if set(raw.keys()) != _MANIFEST_KEYS:
            raise BundleError("corrupt_bundle")
        role = _ROLE_MAP.get(self._req_str(raw["role"]))
        if role is None:
            raise BundleError("corrupt_bundle")
        decl_val = raw["declaration"]
        if decl_val is not None and not isinstance(decl_val, str):
            raise BundleError("corrupt_bundle")
        has_target = raw["has_target"]
        if not isinstance(has_target, bool):
            raise BundleError("corrupt_bundle")
        meta = BundleMetadata(
            policy_fingerprint_hex=self._req_str(raw["policy_fingerprint_hex"]),
            role=role,
            declaration=decl_val,
            has_target=has_target,
            toolchain=self._req_str(raw["toolchain"]),
            entrypoint_module=self._req_str(raw["entrypoint_module"]),
            self_order=self._req_str_tuple(raw["self_order"]),
            dep_instances=self._req_str_tuple(raw["dep_instances"]),
            assumption_instances=self._req_str_tuple(raw["assumption_instances"]),
        )
        _check_metadata_invariants(meta)
        files = self._parse_files(raw["files"])
        _check_file_invariants(meta, files)
        return BundleManifest(meta=meta, files=files)

    # lint-reason: untrusted bundle JSON boundary
    def _req_str(self, value: object) -> str:
        if not isinstance(value, str):
            raise BundleError("corrupt_bundle")
        return value

    # lint-reason: untrusted bundle JSON boundary
    def _req_str_tuple(self, value: object) -> tuple[str, ...]:
        if not isinstance(value, list):
            raise BundleError("corrupt_bundle")
        return tuple(self._req_str(item) for item in value)

    # lint-reason: untrusted bundle JSON boundary
    def _parse_one_file(self, item: object, offset: int) -> BundleFileEntry:
        if not isinstance(item, dict) or set(item.keys()) != _FILE_KEYS:
            raise BundleError("corrupt_bundle")
        kind = _KIND_MAP.get(self._req_str(item["kind"]))
        if kind is None:
            raise BundleError("corrupt_bundle")
        module = self._req_str(item["module"])
        if not is_valid_module_name(module):
            raise BundleError("corrupt_bundle")
        size = item["size"]
        rel_path = expected_bundle_rel_path(kind, module)
        sha_hex = self._req_str(item["sha256"])
        if (
            self._req_str(item["path"]) != rel_path
            or not _is_hex_digest(sha_hex)
            or isinstance(size, bool)
            or not isinstance(size, int)
            or size < 0
        ):
            raise BundleError("corrupt_bundle")
        if size > self._max_olean_bytes:
            raise BundleError("olean_size_limit")
        if size < MIN_OLEAN_BYTES:
            raise BundleError("corrupt_bundle")
        return BundleFileEntry(kind, module, rel_path, size, sha_hex, offset)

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
    budget.charge(1 + manifest_len // HASH_CHUNK_BYTES)
    with budget.reserve(manifest_len * 5):
        manifest_obj = _parse_manifest_json(raw[_HEADER_BYTES:body_offset])
        manifest = _ManifestValidator(
            body_offset=body_offset, total_len=len(raw), max_olean_bytes=max_olean_bytes
        ).validate(manifest_obj)
    view = memoryview(raw)
    index: dict[tuple[BundleFileKind, str], BundleFileEntry] = {}
    for entry in manifest.files:
        chunk = view[entry.offset : entry.offset + entry.size]
        if not is_valid_olean_header(chunk):
            raise BundleError("corrupt_bundle")
        if stream_sha256(chunk, budget) != entry.sha256:
            raise BundleError("corrupt_bundle")
        index[(entry.kind, entry.module)] = entry
    return DecodedBundle(manifest=manifest, _raw=raw, _by_kind_and_module=MappingProxyType(index))


def _prepare_encode_entries(
    files: tuple[BundleFileInput, ...], max_olean_bytes: int, budget: Budget
) -> tuple[tuple[BundleFileEntry, ...], list[bytes], int]:
    entries: list[BundleFileEntry] = []
    blobs: list[bytes] = []
    prev_key: tuple[str, str] | None = None
    total_payload = 0
    for item in sorted(files, key=lambda x: (x.kind, x.module)):
        key = (item.kind, item.module)
        if not is_valid_module_name(item.module) or (prev_key is not None and key <= prev_key):
            raise BundleError("corrupt_bundle")
        prev_key = key
        size = len(item.data)
        if size > max_olean_bytes:
            raise BundleError("olean_size_limit")
        if not is_valid_olean_header(item.data):
            raise BundleError("corrupt_bundle")
        sha_hex = stream_sha256(memoryview(item.data), budget)
        entries.append(
            BundleFileEntry(
                item.kind,
                item.module,
                expected_bundle_rel_path(item.kind, item.module),
                size,
                sha_hex,
                total_payload,
            )
        )
        blobs.append(item.data)
        total_payload += size
    return tuple(entries), blobs, total_payload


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


def _manifest_dict(meta: BundleMetadata, entries: tuple[BundleFileEntry, ...]) -> dict[str, object]:
    return {
        "policy_fingerprint_hex": meta.policy_fingerprint_hex,
        "role": meta.role,
        "declaration": meta.declaration,
        "has_target": meta.has_target,
        "toolchain": meta.toolchain,
        "entrypoint_module": meta.entrypoint_module,
        "self_order": list(meta.self_order),
        "dep_instances": list(meta.dep_instances),
        "assumption_instances": list(meta.assumption_instances),
        "files": [
            {
                "kind": e.kind,
                "module": e.module,
                "path": e.path,
                "size": e.size,
                "sha256": e.sha256,
            }
            for e in entries
        ],
    }


def encode_bundle(
    meta: BundleMetadata,
    files: tuple[BundleFileInput, ...],
    *,
    max_bundle_bytes: int,
    max_olean_bytes: int,
    budget: Budget,
) -> Bundle:
    """Encodes validated artifact outputs into a canonical binary ``Bundle``."""
    budget.check()
    normalized = BundleMetadata(
        policy_fingerprint_hex=meta.policy_fingerprint_hex,
        role=meta.role,
        declaration=meta.declaration,
        has_target=meta.has_target,
        toolchain=meta.toolchain,
        entrypoint_module=meta.entrypoint_module,
        self_order=meta.self_order,
        dep_instances=tuple(sorted(set(meta.dep_instances))),
        assumption_instances=tuple(sorted(set(meta.assumption_instances))),
    )
    _check_metadata_invariants(normalized)
    entries, blobs, total_payload = _prepare_encode_entries(files, max_olean_bytes, budget)
    _check_file_invariants(normalized, entries)
    manifest_bytes = _canonical_manifest_bytes(_manifest_dict(normalized, entries))
    total_size = _HEADER_BYTES + len(manifest_bytes) + total_payload
    if len(manifest_bytes) > MAX_MANIFEST_BYTES or total_size > max_bundle_bytes:
        raise BundleError("bundle_size_limit")
    with budget.reserve(total_size * 2):
        return _assemble_bundle(manifest_bytes, blobs, total_size)
