"""In-memory graph queries over committed ledger artifacts.

The index reads committed artifacts in ledger order. A failed refresh or
append leaves the previous view available to queries.

Typical usage example:
    index = KnowledgeGraphIndex()
    index.refresh(snapshot)
    index.append(entries=later_entries, height=height)
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field, replace
from typing import assert_never, final

from discovery_net.knowledge_graph import (
    Artifact,
    ArtifactRef,
    Contribution,
    ContributionKind,
    ContributionRelation,
    RelationKind,
)
from discovery_net.node.local_artifact_ledger import ArtifactLedgerEntry
from discovery_net.node.store.artifact_ledger_store import ArtifactLedgerSnapshot
from discovery_net.wire import SignedEnvelope, decode_payload
from discovery_net.wire import artifact_ref as envelope_artifact_ref


@dataclass(frozen=True, slots=True, kw_only=True)
class IndexedArtifact:
    """A decoded artifact and its position within a committed transaction."""

    ledger_entry: ArtifactLedgerEntry
    artifact_index: int
    artifact: Artifact = field(init=False)
    _artifact_ref: ArtifactRef = field(init=False, repr=False)

    def __post_init__(self) -> None:
        if not isinstance(self.ledger_entry, ArtifactLedgerEntry):
            raise TypeError("ledger_entry must be an ArtifactLedgerEntry")
        if not isinstance(self.artifact_index, int) or isinstance(self.artifact_index, bool):
            raise TypeError("artifact_index must be an integer")
        if not 0 <= self.artifact_index < len(self.ledger_entry.transaction.envelopes):
            raise ValueError("artifact_index must identify a transaction envelope")
        object.__setattr__(
            self,
            "artifact",
            decode_payload(
                self.envelope.payload_type,
                self.envelope.payload,
            ),
        )
        object.__setattr__(self, "_artifact_ref", envelope_artifact_ref(self.envelope))

    @property
    def envelope(self) -> SignedEnvelope:
        """Return the signed envelope containing this artifact."""
        return self.ledger_entry.transaction.envelopes[self.artifact_index]

    @property
    def artifact_ref(self) -> ArtifactRef:
        """Return the artifact reference derived from the signed envelope."""
        return self._artifact_ref

    @property
    def contribution_detail(self) -> Contribution:
        """Expose the decoded signed payload without inferring links from graph relations."""
        if not isinstance(self.artifact, Contribution):
            raise TypeError("indexed artifact must be a Contribution")
        return self.artifact


@dataclass(frozen=True, slots=True)
class _ContributionKindNode:
    kind: ContributionKind


@dataclass(frozen=True, slots=True)
class _RelationKindNode:
    kind: RelationKind


type _AdjacencyKey = ArtifactRef | _ContributionKindNode | _RelationKindNode


@dataclass(frozen=True, slots=True)
class _GraphState:
    """A graph projection at one committed ledger height."""

    height: int
    nodes: dict[ArtifactRef, IndexedArtifact]
    adjacency: dict[_AdjacencyKey, tuple[ArtifactRef, ...]]

    @classmethod
    def empty(cls) -> _GraphState:
        """Returns the graph before the first commit."""
        return cls(height=0, nodes={}, adjacency={})

    def with_entries(
        self,
        entries: tuple[ArtifactLedgerEntry, ...],
        *,
        height: int,
        duplicate_message: str = "entries must not contain duplicate artifacts",
    ) -> _GraphState:
        """Returns a new state, rejecting duplicate artifact references."""
        if not entries:
            return replace(self, height=height)

        nodes = self.nodes.copy()
        adjacency = defaultdict(list, {key: list(refs) for key, refs in self.adjacency.items()})
        artifacts = (
            IndexedArtifact(ledger_entry=entry, artifact_index=i)
            for entry in entries
            for i in range(len(entry.transaction.envelopes))
        )
        for indexed in artifacts:
            reference = indexed.artifact_ref
            if reference in nodes:
                raise ValueError(duplicate_message)
            nodes[reference] = indexed
            match indexed.artifact:
                case Contribution(kind=kind):
                    adjacency[_ContributionKindNode(kind)].append(reference)
                case ContributionRelation() as relation:
                    adjacency[_RelationKindNode(relation.kind)].append(reference)
                    adjacency[relation.from_contribution].append(reference)
                    adjacency[relation.to_contribution].append(reference)
                case unexpected:
                    assert_never(unexpected)

        return _GraphState(
            height=height,
            nodes=nodes,
            adjacency={key: tuple(refs) for key, refs in adjacency.items()},
        )


@final
class KnowledgeGraphIndex:
    """An in-memory view of committed artifacts in ledger order."""

    __slots__ = ("_state",)

    def __init__(self) -> None:
        self._state = _GraphState.empty()

    @property
    def indexed_height(self) -> int:
        """Return the committed height represented by this index."""
        return self._state.height

    def refresh(self, snapshot: ArtifactLedgerSnapshot) -> None:
        """Replaces the index atomically, clearing it for an empty snapshot."""
        if not isinstance(snapshot, ArtifactLedgerSnapshot):
            raise TypeError("snapshot must be an ArtifactLedgerSnapshot")
        self._state = _GraphState.empty().with_entries(
            snapshot.entries,
            height=snapshot.height,
            duplicate_message="snapshot must not contain duplicate artifacts",
        )

    def append(
        self,
        *,
        entries: tuple[ArtifactLedgerEntry, ...],
        height: int,
    ) -> None:
        """Adds entries after the current height through ``height`` in ledger order.

        An empty batch can advance the height without rebuilding the graph.
        """
        if not isinstance(entries, tuple):
            raise TypeError("entries must be a tuple")
        if any(not isinstance(entry, ArtifactLedgerEntry) for entry in entries):
            raise TypeError("entries must contain ArtifactLedgerEntry values")
        if not isinstance(height, int) or isinstance(height, bool):
            raise TypeError("height must be an integer")
        if height < self._state.height:
            raise ValueError("height must not precede the indexed height")
        if any(entry.height <= self._state.height for entry in entries):
            raise ValueError("entries must follow the indexed height")
        if any(entry.height > height for entry in entries):
            raise ValueError("entry height must not exceed the indexed height")
        if height == self._state.height and entries:
            raise ValueError("entries cannot change an already indexed height")
        self._state = self._state.with_entries(entries, height=height)

    def artifacts(self) -> tuple[IndexedArtifact, ...]:
        """Return all artifacts in canonical ledger order."""
        return tuple(self._state.nodes.values())

    def get(self, artifact_ref: ArtifactRef) -> IndexedArtifact | None:
        """Return an indexed artifact by reference, if present."""
        return self._state.nodes.get(artifact_ref)

    def contributions(
        self,
        kind: ContributionKind | None = None,
    ) -> tuple[IndexedArtifact, ...]:
        """Return contributions in canonical ledger order."""
        state = self._state
        if kind is None:
            return tuple(
                indexed
                for indexed in state.nodes.values()
                if isinstance(indexed.artifact, Contribution)
            )
        if not isinstance(kind, ContributionKind):
            raise TypeError("kind must be a ContributionKind")
        return _indexed_neighbors(state, _ContributionKindNode(kind))

    def relations(
        self,
        kind: RelationKind | None = None,
    ) -> tuple[IndexedArtifact, ...]:
        """Return contribution relations in canonical ledger order."""
        state = self._state
        if kind is None:
            return tuple(
                indexed
                for indexed in state.nodes.values()
                if isinstance(indexed.artifact, ContributionRelation)
            )
        if not isinstance(kind, RelationKind):
            raise TypeError("kind must be a RelationKind")
        return _indexed_neighbors(state, _RelationKindNode(kind))

    def incoming_relations(
        self,
        artifact_ref: ArtifactRef,
        kind: RelationKind | None = None,
    ) -> tuple[IndexedArtifact, ...]:
        """Return relations whose destination is the referenced artifact."""
        _require_relation_kind(kind)
        return tuple(
            indexed
            for indexed in _indexed_neighbors(self._state, artifact_ref)
            if isinstance(indexed.artifact, ContributionRelation)
            and indexed.artifact.to_contribution == artifact_ref
            and (kind is None or indexed.artifact.kind is kind)
        )

    def outgoing_relations(
        self,
        artifact_ref: ArtifactRef,
        kind: RelationKind | None = None,
    ) -> tuple[IndexedArtifact, ...]:
        """Return relations whose source is the referenced artifact."""
        _require_relation_kind(kind)
        return tuple(
            indexed
            for indexed in _indexed_neighbors(self._state, artifact_ref)
            if isinstance(indexed.artifact, ContributionRelation)
            and indexed.artifact.from_contribution == artifact_ref
            and (kind is None or indexed.artifact.kind is kind)
        )


def _indexed_neighbors(
    state: _GraphState,
    key: _AdjacencyKey,
) -> tuple[IndexedArtifact, ...]:
    return tuple(state.nodes[reference] for reference in state.adjacency.get(key, ()))


def _require_relation_kind(kind: RelationKind | None) -> None:
    if kind is not None and not isinstance(kind, RelationKind):
        raise TypeError("kind must be a RelationKind")
