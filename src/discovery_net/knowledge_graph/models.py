# Immutable models representing knowledge-graph entities.

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime
from itertools import pairwise
from typing import Final

from discovery_net.knowledge_graph.enums import ContributionKind, LeanRole, RelationKind
from discovery_net.knowledge_graph.errors import ValidationFailure
from discovery_net.knowledge_graph.grammar import validate_contribution_lean_coherence
from discovery_net.knowledge_graph.identifiers import ArtifactRef

RESERVED_LEAN_ROOT_MODULES: Final[frozenset[str]] = frozenset(
    {"Init", "Lean", "Lake", "Std", "DiscoveryVerify"}
)
MAX_CONTRIBUTION_FILES: Final[int] = 32
MAX_CONTRIBUTION_FILES_TOTAL_BYTES: Final[int] = 64 * 1024
MAX_SOURCE_FILE_SEGMENT_BYTES: Final[int] = 255
MAX_SOURCE_FILE_PATH_BYTES: Final[int] = 512
MAX_LEAN_FILENAME_BYTES: Final[int] = 232
MAX_LEAN_DEPENDENCIES: Final[int] = 64
MAX_LEAN_ASSUMPTIONS: Final[int] = 64

_RESERVED_LEAN_ROOTS_FOLDED: Final[frozenset[str]] = frozenset(
    name.casefold() for name in RESERVED_LEAN_ROOT_MODULES
)
_DISALLOWED_LEAN_SEGMENTS: Final[frozenset[str]] = frozenset({"_", "_root_"})
_LEAN_MODULE_SEGMENT_RE: Final = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_LEAN_DECL_SEGMENT_RE: Final = re.compile(r"[A-Za-z_][A-Za-z0-9_']*")
_LEAN_TOOLCHAIN_RE: Final = re.compile(r"[A-Za-z0-9._/:+-]+")


def _require_non_blank(value: str, field_name: str) -> None:
    if not isinstance(value, str):
        raise TypeError(f"{field_name} must be a string")
    if not value.strip():
        raise ValidationFailure(f"{field_name} must not be blank")


def _require_aware(value: datetime, field_name: str) -> None:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValidationFailure(f"{field_name} must be timezone-aware")


def validate_source_file_path(path: str) -> None:
    """Validate that a source file path is a canonical relative POSIX path."""
    if not isinstance(path, str):
        raise TypeError("path must be a string")
    if not path:
        raise ValidationFailure("path must not be empty")
    if path.startswith("/") or path.endswith("/"):
        raise ValidationFailure(
            "path must be a relative POSIX path without leading or trailing slash"
        )
    if "\\" in path:
        raise ValidationFailure("path must use POSIX forward slashes")
    if any(ord(character) < 32 or ord(character) == 127 for character in path):
        raise ValidationFailure("path must not contain control characters")
    if len(path.encode("utf-8")) > MAX_SOURCE_FILE_PATH_BYTES:
        raise ValidationFailure(f"path must not exceed {MAX_SOURCE_FILE_PATH_BYTES} UTF-8 bytes")
    segments = path.split("/")
    for segment in segments:
        if not segment or segment in {".", ".."}:
            raise ValidationFailure("path must not contain empty, '.', or '..' segments")
        if len(segment.encode("utf-8")) > MAX_SOURCE_FILE_SEGMENT_BYTES:
            raise ValidationFailure(
                f"path segment must not exceed {MAX_SOURCE_FILE_SEGMENT_BYTES} UTF-8 bytes"
            )


def validate_lean_module_path(path: str) -> None:
    """Validate that a `.lean` path maps to a safe, non-reserved Lean module name."""
    validate_source_file_path(path)
    if not path.endswith(".lean"):
        raise ValidationFailure("Lean module path must end with '.lean'")
    filename = path.rsplit("/", maxsplit=1)[-1]
    if len(filename.encode("utf-8")) > MAX_LEAN_FILENAME_BYTES:
        raise ValidationFailure(
            f"Lean filename must not exceed {MAX_LEAN_FILENAME_BYTES} UTF-8 bytes"
        )
    stem = path[: -len(".lean")]
    segments = stem.split("/")
    if any(
        segment in _DISALLOWED_LEAN_SEGMENTS or _LEAN_MODULE_SEGMENT_RE.fullmatch(segment) is None
        for segment in segments
    ):
        raise ValidationFailure(
            f"Lean module path contains an invalid module segment: {path}",
            public_reason=(
                "Lean module path contains an invalid module segment "
                "(segments must match [A-Za-z_][A-Za-z0-9_]* and must not be '_' or '_root_')"
            ),
        )
    if segments[0].casefold() in _RESERVED_LEAN_ROOTS_FOLDED:
        reserved = ", ".join(sorted(RESERVED_LEAN_ROOT_MODULES))
        raise ValidationFailure(
            f"Lean module path uses a reserved top-level module: {segments[0]}",
            public_reason=(
                f"Lean module path uses a reserved top-level module ({reserved}; case-insensitive)"
            ),
        )


def _validate_lean_toolchain(value: str) -> None:
    _require_non_blank(value, "toolchain")
    if (
        _LEAN_TOOLCHAIN_RE.fullmatch(value) is None
        or ".." in value
        or value.startswith("/")
        or value.endswith("/")
    ):
        raise ValidationFailure("toolchain must be a valid ASCII Lean toolchain pin")


def _validate_lean_declaration(value: str) -> None:
    _require_non_blank(value, "declaration")
    segments = value.split(".")
    if any(
        segment in _DISALLOWED_LEAN_SEGMENTS or _LEAN_DECL_SEGMENT_RE.fullmatch(segment) is None
        for segment in segments
    ):
        raise ValidationFailure("declaration must be a valid dot-separated Lean identifier")


def _validate_sorted_unique_refs(refs: tuple[ArtifactRef, ...], field_name: str) -> None:
    if not isinstance(refs, tuple):
        raise TypeError(f"{field_name} must be a tuple")
    for ref in refs:
        _require_non_blank(ref, f"{field_name} entries")
    for previous, current in pairwise(refs):
        if previous == current:
            raise ValidationFailure(f"{field_name} must not contain duplicate references")
        if previous > current:
            raise ValidationFailure(f"{field_name} must be strictly sorted")


@dataclass(frozen=True, slots=True, kw_only=True)
class SourceFile:
    """An immutable UTF-8 source file embedded in a contribution."""

    path: str
    content: str

    def __post_init__(self) -> None:
        validate_source_file_path(self.path)
        if not isinstance(self.content, str):
            raise TypeError("content must be a string")


@dataclass(frozen=True, slots=True, kw_only=True)
class LeanSpec:
    """A signed Lean 4 verification contract bound to a contribution."""

    toolchain: str
    role: LeanRole
    entrypoint: str
    declaration: str | None = None
    target: ArtifactRef | None = None
    dependencies: tuple[ArtifactRef, ...] = ()
    assumptions: tuple[ArtifactRef, ...] = ()

    def __post_init__(self) -> None:
        _validate_lean_toolchain(self.toolchain)
        if not isinstance(self.role, LeanRole):
            raise TypeError("role must be a LeanRole")
        validate_lean_module_path(self.entrypoint)

        if self.declaration is not None:
            _validate_lean_declaration(self.declaration)
        if self.target is not None:
            _require_non_blank(self.target, "target")
        _validate_sorted_unique_refs(self.dependencies, "dependencies")
        _validate_sorted_unique_refs(self.assumptions, "assumptions")
        if len(self.dependencies) > MAX_LEAN_DEPENDENCIES:
            raise ValidationFailure(
                f"dependencies must not exceed {MAX_LEAN_DEPENDENCIES} references"
            )
        if len(self.assumptions) > MAX_LEAN_ASSUMPTIONS:
            raise ValidationFailure(
                f"assumptions must not exceed {MAX_LEAN_ASSUMPTIONS} references"
            )

        if self.role is LeanRole.CONTEXT:
            if self.declaration is not None:
                raise ValidationFailure("context LeanSpec must not set declaration")
            if self.target is not None:
                raise ValidationFailure("context LeanSpec must not set target")
            if self.assumptions:
                raise ValidationFailure("context LeanSpec must not set assumptions")
        elif self.role is LeanRole.STATEMENT:
            if self.declaration is None:
                raise ValidationFailure("statement LeanSpec requires declaration")
            if self.target is not None:
                raise ValidationFailure("statement LeanSpec must not set target")
            if self.assumptions:
                raise ValidationFailure("statement LeanSpec must not set assumptions")
        elif self.role is LeanRole.PROOF:
            if self.declaration is None:
                raise ValidationFailure("proof LeanSpec requires declaration")
        elif self.role is LeanRole.REFUTATION:
            if self.declaration is None:
                raise ValidationFailure("refutation LeanSpec requires declaration")
            if self.target is None:
                raise ValidationFailure("refutation LeanSpec requires target")

        dep_set = set(self.dependencies)
        assumption_set = set(self.assumptions)
        if dep_set & assumption_set:
            raise ValidationFailure("dependencies and assumptions must be disjoint")
        if self.target is not None and (self.target in dep_set or self.target in assumption_set):
            raise ValidationFailure("target must not appear in dependencies or assumptions")


@dataclass(frozen=True, slots=True, kw_only=True)
class Contribution:
    """A mathematical, conversational, or organizational artifact."""

    kind: ContributionKind
    title: str
    body: str
    created_at: datetime
    files: tuple[SourceFile, ...] = ()
    lean: LeanSpec | None = None

    def __post_init__(self) -> None:
        _require_non_blank(self.title, "title")
        if not isinstance(self.body, str):
            raise TypeError("body must be a string")
        _require_aware(self.created_at, "created_at")

        if not isinstance(self.files, tuple):
            raise TypeError("files must be a tuple")
        if len(self.files) > MAX_CONTRIBUTION_FILES:
            raise ValidationFailure(f"files must not exceed {MAX_CONTRIBUTION_FILES} files")
        total_bytes = 0
        for source_file in self.files:
            if not isinstance(source_file, SourceFile):
                raise TypeError("files must contain SourceFile values")
            total_bytes += len(source_file.content.encode("utf-8"))
        if total_bytes > MAX_CONTRIBUTION_FILES_TOTAL_BYTES:
            raise ValidationFailure(
                f"files total content must not exceed "
                f"{MAX_CONTRIBUTION_FILES_TOTAL_BYTES} UTF-8 bytes"
            )
        for previous, current in pairwise(self.files):
            if previous.path == current.path:
                raise ValidationFailure("files must not contain duplicate paths")
            if previous.path > current.path:
                raise ValidationFailure("files must be strictly sorted by path")
        file_paths = {source_file.path for source_file in self.files}
        for source_file in self.files:
            segments = source_file.path.split("/")
            for depth in range(1, len(segments)):
                prefix = "/".join(segments[:depth])
                if prefix in file_paths:
                    raise ValidationFailure(
                        f"file path '{source_file.path}' collides with directory prefix '{prefix}'",
                        public_reason=(
                            "file path collides with another file acting as a directory prefix"
                        ),
                    )

        if self.lean is not None:
            if not isinstance(self.lean, LeanSpec):
                raise TypeError("lean must be a LeanSpec or None")
            validate_contribution_lean_coherence(self.kind, self.lean)
            if self.lean.entrypoint not in file_paths:
                raise ValidationFailure("lean entrypoint must match a file path in files")
            folded_lean_paths: set[str] = set()
            for source_file in self.files:
                if source_file.path.endswith(".lean"):
                    validate_lean_module_path(source_file.path)
                    folded = source_file.path.casefold()
                    if folded in folded_lean_paths:
                        raise ValidationFailure("Lean file paths must be unique case-insensitively")
                    folded_lean_paths.add(folded)


@dataclass(frozen=True, slots=True, kw_only=True)
class ContributionRelation:
    """An attributable edge connecting two contributions."""

    from_contribution: ArtifactRef
    to_contribution: ArtifactRef
    kind: RelationKind
    created_at: datetime

    def __post_init__(self) -> None:
        _require_non_blank(self.from_contribution, "from_contribution")
        _require_non_blank(self.to_contribution, "to_contribution")
        _require_aware(self.created_at, "created_at")
        if self.from_contribution == self.to_contribution:
            raise ValidationFailure("a relation must connect two distinct contributions")


type Artifact = Contribution | ContributionRelation
