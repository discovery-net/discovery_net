"""Immutable seed-pack records, batch plans, and submission outcomes.

Provides a minimal, stdlib-only intermediate representation for opt-in
taxonomy seed packs (Issue #71). Records carry no imports from the ledger,
wire, or graph-model layers so pack definitions remain decoupled from
protocol changes.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from types import MappingProxyType
from typing import Final, Literal, NewType

LogicalId = NewType("LogicalId", str)
"""Stable pack-scoped identifier formatted as ``<scheme>:<code>`` (e.g. ``msc2020:05Cxx``)."""

Ref = NewType("Ref", str)
"""Opaque committed-artifact reference returned by a target chain."""

type NodeKind = Literal["mathematical_area"]
type EdgeKind = Literal["subarea_of"]
type PlanProblemKind = Literal[
    "duplicate_logical_id",
    "missing_edge_endpoint",
    "cycle_detected",
    "batch_limit_exceeded",
]

_SHA256_HEX_LENGTH: Final[int] = 64
_LOWER_HEX_DIGITS: Final[frozenset[str]] = frozenset("0123456789abcdef")


def _require_non_blank(value: str, field_name: str) -> None:
    if not value.strip():
        raise ValueError(f"{field_name} must not be blank")


def _require_logical_id(value: LogicalId, field_name: str) -> None:
    scheme, separator, code = value.partition(":")
    if not separator or not scheme.strip() or not code.strip():
        raise ValueError(f"{field_name} must be formatted as '<scheme>:<code>'")


def _require_int_at_least(value: int, *, minimum: int, field_name: str) -> None:
    if isinstance(value, bool) or value < minimum:
        raise ValueError(f"{field_name} must be an integer >= {minimum}")


@dataclass(frozen=True, slots=True, kw_only=True)
class PackLicense:
    """License metadata governing one seed pack's source content."""

    spdx_id: str
    url: str

    def __post_init__(self) -> None:
        _require_non_blank(self.spdx_id, "spdx_id")
        _require_non_blank(self.url, "url")


@dataclass(frozen=True, slots=True, kw_only=True)
class PackSource:
    """Upstream provenance and raw-input digest for one seed pack."""

    name: str
    url: str
    attribution: str
    sha256: str
    """Lowercase 64-character SHA-256 hex digest of the raw upstream source bytes."""

    def __post_init__(self) -> None:
        _require_non_blank(self.name, "name")
        _require_non_blank(self.url, "url")
        _require_non_blank(self.attribution, "attribution")
        if len(self.sha256) != _SHA256_HEX_LENGTH or any(
            ch not in _LOWER_HEX_DIGITS for ch in self.sha256
        ):
            raise ValueError("sha256 must be a 64-character lowercase hexadecimal digest")


@dataclass(frozen=True, slots=True, kw_only=True)
class PackManifest:
    """Versioned header describing an opt-in seed pack and its dependencies."""

    schema_version: Literal[1]
    pack_id: str
    version: str
    created_at: datetime
    license: PackLicense
    source: PackSource
    depends_on: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.schema_version != 1:
            raise ValueError(f"unsupported seed schema_version: {self.schema_version!r}")
        _require_non_blank(self.pack_id, "pack_id")
        _require_non_blank(self.version, "version")
        if self.created_at.tzinfo is None or self.created_at.utcoffset() is None:
            raise ValueError("created_at must be timezone-aware")
        seen: set[str] = set()
        for dependency in self.depends_on:
            _require_non_blank(dependency, "depends_on entry")
            if dependency == self.pack_id:
                raise ValueError("pack cannot depend on itself")
            if dependency in seen:
                raise ValueError(f"duplicate dependency: {dependency!r}")
            seen.add(dependency)


@dataclass(frozen=True, slots=True, kw_only=True)
class SeedNode:
    """One taxonomy area contribution defined inside a seed pack."""

    logical_id: LogicalId
    kind: NodeKind
    title: str
    body: str

    def __post_init__(self) -> None:
        _require_logical_id(self.logical_id, "logical_id")
        _require_non_blank(self.title, "title")
        _require_non_blank(self.body, "body")


@dataclass(frozen=True, slots=True, kw_only=True)
class SeedEdge:
    """One directed hierarchy edge between two logical node identifiers."""

    from_id: LogicalId
    to_id: LogicalId
    kind: EdgeKind

    def __post_init__(self) -> None:
        _require_logical_id(self.from_id, "from_id")
        _require_logical_id(self.to_id, "to_id")
        if self.from_id == self.to_id:
            raise ValueError("seed edge must connect two distinct nodes")


@dataclass(frozen=True, slots=True, kw_only=True)
class SeedPack:
    """Complete in-memory contents of one versioned seed pack."""

    manifest: PackManifest
    nodes: tuple[SeedNode, ...]
    edges: tuple[SeedEdge, ...]


@dataclass(frozen=True, slots=True, kw_only=True)
class BatchLimits:
    """Per-transaction artifact and encoded-byte ceilings for batch planning."""

    max_artifacts: int
    max_bytes: int

    def __post_init__(self) -> None:
        _require_int_at_least(self.max_artifacts, minimum=1, field_name="max_artifacts")
        _require_int_at_least(self.max_bytes, minimum=1, field_name="max_bytes")


@dataclass(frozen=True, slots=True, kw_only=True)
class SeedBatch:
    """One non-empty atomic batch of net-new nodes and edges to submit together."""

    nodes: tuple[SeedNode, ...] = ()
    edges: tuple[SeedEdge, ...] = ()

    def __post_init__(self) -> None:
        if not self.nodes and not self.edges:
            raise ValueError("seed batch must contain at least one node or edge")


@dataclass(frozen=True, slots=True, kw_only=True)
class SeedPlan:
    """Ordered net-new batches and counts of already-present records skipped."""

    batches: tuple[SeedBatch, ...]
    skipped_nodes: int = 0
    skipped_edges: int = 0

    def __post_init__(self) -> None:
        _require_int_at_least(self.skipped_nodes, minimum=0, field_name="skipped_nodes")
        _require_int_at_least(self.skipped_edges, minimum=0, field_name="skipped_edges")


@dataclass(frozen=True, slots=True, kw_only=True)
class PlanError:
    """Structured reason why a seed pack could not be planned safely."""

    kind: PlanProblemKind
    detail: str

    def __post_init__(self) -> None:
        _require_non_blank(self.detail, "detail")


type PlanResult = SeedPlan | PlanError


@dataclass(frozen=True, slots=True, kw_only=True)
class ExistingArtifacts:
    """Already-committed nodes and edges resolved on a target chain before batching."""

    nodes: Mapping[LogicalId, Ref]
    edges: frozenset[tuple[Ref, Ref, EdgeKind]]

    def __post_init__(self) -> None:
        object.__setattr__(self, "nodes", MappingProxyType(dict(self.nodes)))


@dataclass(frozen=True, slots=True, kw_only=True)
class BatchCommitted:
    """Confirmation that a submitted batch was committed on the target chain."""

    tx_hash: str
    height: int
    node_refs: Mapping[LogicalId, Ref]

    def __post_init__(self) -> None:
        _require_non_blank(self.tx_hash, "tx_hash")
        _require_int_at_least(self.height, minimum=1, field_name="height")
        object.__setattr__(self, "node_refs", MappingProxyType(dict(self.node_refs)))


@dataclass(frozen=True, slots=True, kw_only=True)
class BatchRejected:
    """Rejection returned by the target chain for a submitted batch."""

    code: int
    reason: str

    def __post_init__(self) -> None:
        if isinstance(self.code, bool):
            raise ValueError("code must be an integer, not bool")
        _require_non_blank(self.reason, "reason")


type BatchOutcome = BatchCommitted | BatchRejected
