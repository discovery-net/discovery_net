"""Immutable seed-pack records and chain submission outcomes.

Provides a minimal, protocol-agnostic representation for opt-in taxonomy seed
packs (Issue #71). Models use strict, frozen Pydantic validation matching
``inspector/models.py`` and carry no imports from ledger, wire, or graph-model
layers.
"""

from collections.abc import Mapping
from types import MappingProxyType
from typing import Annotated, Literal, NewType, Self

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

type NonBlankStr = Annotated[str, StringConstraints(pattern=r"\S")]
type LogicalIdStr = Annotated[LogicalId, StringConstraints(pattern=r"^\S+:\S+$")]
type FrozenRefMap = Annotated[
    Mapping[LogicalId, Ref],
    AfterValidator(lambda value: MappingProxyType(dict(value))),
]


class _SeedModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)


class SeedManifest(_SeedModel):
    """Versioned header describing an opt-in seed pack and its dependencies."""

    schema_version: Literal[1]
    pack_id: NonBlankStr
    license: NonBlankStr
    """Standard license identifier, e.g. ``CC0-1.0`` or ``CC-BY-NC-SA-4.0`` (SPDX format)."""

    depends_on: tuple[NonBlankStr, ...] = ()

    @model_validator(mode="after")
    def _validate_dependencies(self) -> Self:
        if self.pack_id in self.depends_on:
            raise ValueError("pack cannot depend on itself")
        if len(set(self.depends_on)) != len(self.depends_on):
            raise ValueError("depends_on must not contain duplicate entries")
        return self


class SeedNode(_SeedModel):
    """One taxonomy area contribution defined inside a seed pack."""

    logical_id: LogicalIdStr
    title: NonBlankStr
    body: NonBlankStr


class SeedEdge(_SeedModel):
    """One directed hierarchy edge between two logical node identifiers."""

    from_id: LogicalIdStr
    to_id: LogicalIdStr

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
    edges: frozenset[tuple[Ref, Ref]]


class SubmitCommitted(_SeedModel):
    """Confirmation that submitted nodes and edges were committed on chain."""

    tx_hash: NonBlankStr
    node_refs: FrozenRefMap


class SubmitRejected(_SeedModel):
    """Rejection returned by the target chain for a submission."""

    code: Annotated[int, Field(strict=True)]
    reason: NonBlankStr


type SubmitResult = SubmitCommitted | SubmitRejected
