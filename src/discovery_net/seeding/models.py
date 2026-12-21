"""Immutable seed-pack records and chain submission outcomes.

Provides a minimal, protocol-agnostic representation for opt-in taxonomy,
context-definition, statement, and mapping seed packs (Issue #71). Models use
strict, frozen Pydantic validation matching ``inspector/models.py`` and carry no
imports from ledger, wire, graph-model, or verification layers.
"""

import re
from collections.abc import Mapping
from datetime import date
from itertools import pairwise
from types import MappingProxyType
from typing import Annotated, Final, Literal, NewType, Self

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    model_validator,
)

LogicalId = NewType("LogicalId", str)
"""Stable pack-scoped identifier formatted as ``<scheme>:<code>`` (e.g. ``msc2020:05Cxx``)."""

Ref = NewType("Ref", str)
"""Opaque committed-artifact reference returned by a target chain."""

type SeedNodeKind = Literal["mathematical_area", "definition", "claim"]
type SeedEdgeKind = Literal["subarea_of", "about"]
type SeedLeanRole = Literal["context", "statement"]

MAX_SEED_FILES: Final[int] = 32
MAX_SEED_FILES_TOTAL_BYTES: Final[int] = 64 * 1024
MAX_SEED_FILE_SEGMENT_BYTES: Final[int] = 255
MAX_SEED_FILE_PATH_BYTES: Final[int] = 512
MAX_SEED_LEAN_FILENAME_BYTES: Final[int] = 232
MAX_SEED_LEAN_DEPENDENCIES: Final[int] = 64
RESERVED_SEED_LEAN_ROOTS: Final[frozenset[str]] = frozenset(
    {"init", "std", "lean", "lake", "mathlib", "discoveryverify"}
)

_DISALLOWED_LEAN_SEGMENTS: Final[frozenset[str]] = frozenset({"_", "_root_"})
_LEAN_MODULE_SEGMENT_RE: Final = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_LEAN_DECL_SEGMENT_RE: Final = re.compile(r"[A-Za-z_][A-Za-z0-9_']*")
_LEAN_TOOLCHAIN_RE: Final = re.compile(r"[A-Za-z0-9._/:+-]+")


def _validate_iso_date(value: str) -> str:
    date.fromisoformat(value)
    return value


def _validate_source_file_path(value: str) -> str:
    if value.startswith("/") or value.endswith("/"):
        raise ValueError("path must be a relative POSIX path without leading or trailing slash")
    if "\\" in value:
        raise ValueError("path must use POSIX forward slashes")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise ValueError("path must not contain control characters")
    if len(value.encode("utf-8")) > MAX_SEED_FILE_PATH_BYTES:
        raise ValueError(f"path must not exceed {MAX_SEED_FILE_PATH_BYTES} UTF-8 bytes")
    for segment in value.split("/"):
        if not segment or segment in {".", ".."}:
            raise ValueError("path must not contain empty, '.', or '..' segments")
        if len(segment.encode("utf-8")) > MAX_SEED_FILE_SEGMENT_BYTES:
            raise ValueError(
                f"path segment must not exceed {MAX_SEED_FILE_SEGMENT_BYTES} UTF-8 bytes"
            )
    return value


def _validate_lean_module_path(value: str) -> str:
    _validate_source_file_path(value)
    if not value.endswith(".lean"):
        raise ValueError("Lean module path must end with '.lean'")
    filename = value.rsplit("/", maxsplit=1)[-1]
    if len(filename.encode("utf-8")) > MAX_SEED_LEAN_FILENAME_BYTES:
        raise ValueError(
            f"Lean filename must not exceed {MAX_SEED_LEAN_FILENAME_BYTES} UTF-8 bytes"
        )
    segments = value[: -len(".lean")].split("/")
    for segment in segments:
        if (
            segment in _DISALLOWED_LEAN_SEGMENTS
            or _LEAN_MODULE_SEGMENT_RE.fullmatch(segment) is None
        ):
            raise ValueError(f"Lean module path contains an invalid module segment: {value}")
    if segments[0].casefold() in RESERVED_SEED_LEAN_ROOTS:
        raise ValueError(f"Lean module path uses a reserved top-level module: {segments[0]}")
    return value


def _validate_lean_toolchain(value: str) -> str:
    if (
        _LEAN_TOOLCHAIN_RE.fullmatch(value) is None
        or ".." in value
        or value.startswith("/")
        or value.endswith("/")
    ):
        raise ValueError("toolchain must be a valid ASCII Lean toolchain pin")
    return value


def _validate_lean_declaration(value: str) -> str:
    for segment in value.split("."):
        if segment in _DISALLOWED_LEAN_SEGMENTS or _LEAN_DECL_SEGMENT_RE.fullmatch(segment) is None:
            raise ValueError("declaration must be a valid dot-separated Lean identifier")
    return value


type NonBlankStr = Annotated[str, StringConstraints(pattern=r"\S")]
type LogicalIdStr = Annotated[LogicalId, StringConstraints(pattern=r"^\S+:\S+$")]
type CommitShaStr = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{40}$")]
type IsoDateStr = Annotated[
    str,
    StringConstraints(pattern=r"^\d{4}-\d{2}-\d{2}$"),
    AfterValidator(_validate_iso_date),
]
type SourcePathStr = Annotated[NonBlankStr, AfterValidator(_validate_source_file_path)]
type LeanEntrypointStr = Annotated[NonBlankStr, AfterValidator(_validate_lean_module_path)]
type LeanToolchainStr = Annotated[NonBlankStr, AfterValidator(_validate_lean_toolchain)]
type LeanDeclarationStr = Annotated[NonBlankStr, AfterValidator(_validate_lean_declaration)]
type FrozenRefMap = Annotated[
    Mapping[LogicalId, Ref],
    AfterValidator(lambda value: MappingProxyType(dict(value))),
]


class _SeedModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)


class SeedSource(_SeedModel):
    """Pinned upstream repository provenance shared across one seed pack."""

    repo_url: NonBlankStr
    commit_sha: CommitShaStr
    retrieved_at: IsoDateStr


class SeedSourceFile(_SeedModel):
    """One inline UTF-8 source file embedded directly inside a seed node."""

    path: SourcePathStr
    content: str


class SeedLeanSpec(_SeedModel):
    """Lean 4 verification contract bound to a context or statement seed node."""

    toolchain: LeanToolchainStr
    role: SeedLeanRole
    entrypoint: LeanEntrypointStr
    declaration: LeanDeclarationStr | None = None
    dependencies: tuple[LogicalIdStr, ...] = ()

    @model_validator(mode="after")
    def _validate_role_fields(self) -> Self:
        if len(self.dependencies) > MAX_SEED_LEAN_DEPENDENCIES:
            raise ValueError(
                f"dependencies must not exceed {MAX_SEED_LEAN_DEPENDENCIES} references"
            )
        for previous, current in pairwise(self.dependencies):
            if previous == current:
                raise ValueError("dependencies must not contain duplicate references")
            if previous > current:
                raise ValueError("dependencies must be strictly sorted")
        if self.role == "context" and self.declaration is not None:
            raise ValueError("context SeedLeanSpec must not set declaration")
        if self.role == "statement" and self.declaration is None:
            raise ValueError("statement SeedLeanSpec requires declaration")
        return self


class SeedManifest(_SeedModel):
    """Versioned header describing an opt-in seed pack and its dependencies."""

    schema_version: Literal[1]
    pack_id: NonBlankStr
    license: NonBlankStr
    """SPDX ID or flat uppercase `` AND `` conjunction (e.g. ``Apache-2.0 AND CC-BY-4.0``)."""

    depends_on: tuple[NonBlankStr, ...] = ()
    source: SeedSource | None = None

    @model_validator(mode="after")
    def _validate_dependencies(self) -> Self:
        if self.pack_id in self.depends_on:
            raise ValueError("pack cannot depend on itself")
        if len(set(self.depends_on)) != len(self.depends_on):
            raise ValueError("depends_on must not contain duplicate entries")
        return self


def _validate_node_files(files: tuple[SeedSourceFile, ...]) -> set[str]:
    if len(files) > MAX_SEED_FILES:
        raise ValueError(f"files must not exceed {MAX_SEED_FILES} files")
    total_bytes = sum(len(source_file.content.encode("utf-8")) for source_file in files)
    if total_bytes > MAX_SEED_FILES_TOTAL_BYTES:
        raise ValueError(f"files total content must not exceed {MAX_SEED_FILES_TOTAL_BYTES} bytes")
    for previous, current in pairwise(files):
        if previous.path == current.path:
            raise ValueError("files must not contain duplicate paths")
        if previous.path > current.path:
            raise ValueError("files must be strictly sorted by path")
    file_paths = {source_file.path for source_file in files}
    for path in file_paths:
        segments = path.split("/")
        for depth in range(1, len(segments)):
            prefix = "/".join(segments[:depth])
            if prefix in file_paths:
                raise ValueError(f"file path {path!r} collides with directory prefix {prefix!r}")
    return file_paths


class SeedNode(_SeedModel):
    """One taxonomy, context-definition, or statement contribution inside a seed pack."""

    logical_id: LogicalIdStr
    title: NonBlankStr
    body: NonBlankStr
    kind: SeedNodeKind = "mathematical_area"
    files: tuple[SeedSourceFile, ...] = ()
    lean: SeedLeanSpec | None = None

    @model_validator(mode="after")
    def _validate_lean_coherence(self) -> Self:
        file_paths = _validate_node_files(self.files)
        if self.kind == "mathematical_area":
            if self.lean is not None or self.files:
                raise ValueError("mathematical_area nodes must not carry files or lean")
            return self
        if self.lean is None:
            raise ValueError(f"{self.kind} nodes require a SeedLeanSpec")
        expected_role: SeedLeanRole = "context" if self.kind == "definition" else "statement"
        if self.lean.role != expected_role:
            raise ValueError(f"{self.kind} nodes require lean.role={expected_role!r}")
        if self.lean.entrypoint not in file_paths:
            raise ValueError("lean entrypoint must match a file path in files")
        folded_lean_paths: set[str] = set()
        for path in file_paths:
            if not path.endswith(".lean"):
                continue
            _validate_lean_module_path(path)
            folded = path.casefold()
            if folded in folded_lean_paths:
                raise ValueError("Lean file paths must be unique case-insensitively")
            folded_lean_paths.add(folded)
        if self.logical_id in self.lean.dependencies:
            raise ValueError("node must not list itself in lean.dependencies")
        return self


class SeedEdge(_SeedModel):
    """One directed organizational edge between two logical node identifiers."""

    from_id: LogicalIdStr
    to_id: LogicalIdStr
    kind: SeedEdgeKind = "subarea_of"

    @model_validator(mode="after")
    def _validate_distinct_endpoints(self) -> Self:
        if self.from_id == self.to_id:
            raise ValueError("seed edge must connect two distinct nodes")
        return self


class SeedPack(_SeedModel):
    """Complete in-memory contents of one versioned seed pack."""

    manifest: SeedManifest
    nodes: tuple[SeedNode, ...]
    edges: tuple[SeedEdge, ...]


class ExistingArtifacts(_SeedModel):
    """Already-committed nodes and edges resolved on a target chain."""

    nodes: FrozenRefMap
    edges: frozenset[tuple[Ref, Ref, SeedEdgeKind]]


class SubmitCommitted(_SeedModel):
    """Confirmation that submitted nodes and edges were committed on chain."""

    tx_hash: NonBlankStr
    node_refs: FrozenRefMap


class SubmitRejected(_SeedModel):
    """Rejection returned by the target chain for a submission."""

    code: Annotated[int, Field(strict=True)]
    reason: NonBlankStr


type SubmitResult = SubmitCommitted | SubmitRejected
