"""Adapt existing SDK snapshots to read-only contribution lookups."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Protocol

from discovery_net.indexing import KnowledgeGraphIndex
from discovery_net.knowledge_graph import (
    ArtifactRef,
    Contribution,
)
from discovery_net.node.store.artifact_ledger_store import ArtifactLedgerSnapshot


class ContributionLookup(Protocol):
    """Read-only view over committed contributions for verification."""

    def get(self, reference: ArtifactRef) -> Contribution | None:
        """Return the contribution identified by reference, if present."""

    def all_contributions(self) -> tuple[tuple[ArtifactRef, Contribution], ...]:
        """Return all known contributions in deterministic order."""


type ContributionSource = (
    ContributionLookup
    | Mapping[ArtifactRef, Contribution]
    | KnowledgeGraphIndex
    | ArtifactLedgerSnapshot
)


@dataclass(frozen=True, slots=True)
class _MappingLookup:
    contributions: Mapping[ArtifactRef, Contribution]

    def get(self, reference: ArtifactRef) -> Contribution | None:
        return self.contributions.get(reference)

    def all_contributions(self) -> tuple[tuple[ArtifactRef, Contribution], ...]:
        return tuple(self.contributions.items())


@dataclass(frozen=True, slots=True)
class _IndexLookup:
    index: KnowledgeGraphIndex

    def signer(self, reference: ArtifactRef) -> bytes:
        row = self.index.get(reference)
        return row.envelope.signer_public_key if row else b""

    def get(self, reference: ArtifactRef) -> Contribution | None:
        indexed = self.index.get(reference)
        if indexed is None or not isinstance(indexed.artifact, Contribution):
            return None
        return indexed.artifact

    def all_contributions(self) -> tuple[tuple[ArtifactRef, Contribution], ...]:
        items: list[tuple[ArtifactRef, Contribution]] = []
        for indexed in self.index.contributions():
            if isinstance(indexed.artifact, Contribution):
                items.append((indexed.artifact_ref, indexed.artifact))
        return tuple(items)


def _as_lookup(source: ContributionSource) -> ContributionLookup:
    if isinstance(source, KnowledgeGraphIndex):
        return _IndexLookup(index=source)
    if isinstance(source, ArtifactLedgerSnapshot):
        index = KnowledgeGraphIndex()
        index.refresh(source)
        return _IndexLookup(index=index)
    if isinstance(source, Mapping):
        return _MappingLookup(contributions=source)
    return source
