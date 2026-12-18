"""Project committed artifacts into an in-memory knowledge graph."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from typing import final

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
    height: int
    nodes: dict[ArtifactRef, IndexedArtifact]
    adjacency: dict[_AdjacencyKey, tuple[ArtifactRef, ...]]


@final
class KnowledgeGraphIndex:
    """Provides in-memory graph queries over a committed ledger snapshot."""

    __slots__ = ("_state",)

    def __init__(self) -> None:
        self._state = _GraphState(height=0, nodes={}, adjacency={})

    @property
    def indexed_height(self) -> int:
        """Return the committed height represented by this index."""
        return self._state.height

    def refresh(self, snapshot: ArtifactLedgerSnapshot) -> None:
        """Atomically rebuild the index from a committed ledger snapshot."""
        if not isinstance(snapshot, ArtifactLedgerSnapshot):
            raise TypeError("snapshot must be an ArtifactLedgerSnapshot")
        self._state = _build_state(snapshot)

    def append(
        self,
        *,
        entries: tuple[ArtifactLedgerEntry, ...],
        height: int,
    ) -> None:
        """Atomically append newly committed entries and advance the indexed height."""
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
        self._state = _append_state(self._state, entries=entries, height=height)

    def artifacts(self) -> tuple[IndexedArtifact, ...]:
        """Return all artifacts in canonical ledger order."""
        return tuple(self._state.nodes.values())

    def get(self, artifact_ref: ArtifactRef) -> IndexedArtifact | None:
        """Return an indexed artifact by reference, if present."""
        return self._state.nodes.get(artifact_ref)

    def all_contributions(self) -> tuple[tuple[ArtifactRef, Contribution], ...]:
        """Read references and signed contents from the same index revision."""
        return tuple((item.artifact_ref, item.contribution_detail) for item in self.contributions())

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


def _build_state(snapshot: ArtifactLedgerSnapshot) -> _GraphState:
    nodes: dict[ArtifactRef, IndexedArtifact] = {}
    adjacency: defaultdict[_AdjacencyKey, list[ArtifactRef]] = defaultdict(list)

    for ledger_entry in snapshot.entries:
        for artifact_index in range(len(ledger_entry.transaction.envelopes)):
            indexed = IndexedArtifact(
                ledger_entry=ledger_entry,
                artifact_index=artifact_index,
            )
            reference = indexed.artifact_ref
            if reference in nodes:
                raise ValueError("snapshot must not contain duplicate artifacts")
            nodes[reference] = indexed
            _connect(indexed, reference, adjacency)

    return _GraphState(
        height=snapshot.height,
        nodes=nodes,
        adjacency={key: tuple(references) for key, references in adjacency.items()},
    )


def _append_state(
    state: _GraphState,
    *,
    entries: tuple[ArtifactLedgerEntry, ...],
    height: int,
) -> _GraphState:
    nodes = dict(state.nodes)
    adjacency = defaultdict(list, {key: list(refs) for key, refs in state.adjacency.items()})

    for ledger_entry in entries:
        for artifact_index in range(len(ledger_entry.transaction.envelopes)):
            indexed = IndexedArtifact(
                ledger_entry=ledger_entry,
                artifact_index=artifact_index,
            )
            reference = indexed.artifact_ref
            if reference in nodes:
                raise ValueError("entries must not contain duplicate artifacts")
            nodes[reference] = indexed
            _connect(indexed, reference, adjacency)

    return _GraphState(
        height=height,
        nodes=nodes,
        adjacency={key: tuple(references) for key, references in adjacency.items()},
    )


def _connect(
    indexed: IndexedArtifact,
    reference: ArtifactRef,
    adjacency: defaultdict[_AdjacencyKey, list[ArtifactRef]],
) -> None:
    artifact = indexed.artifact
    if isinstance(artifact, Contribution):
        adjacency[_ContributionKindNode(artifact.kind)].append(reference)
        return

    adjacency[_RelationKindNode(artifact.kind)].append(reference)
    adjacency[artifact.from_contribution].append(reference)
    adjacency[artifact.to_contribution].append(reference)


def _indexed_neighbors(
    state: _GraphState,
    key: _AdjacencyKey,
) -> tuple[IndexedArtifact, ...]:
    return tuple(state.nodes[reference] for reference in state.adjacency.get(key, ()))


def _require_relation_kind(kind: RelationKind | None) -> None:
    if kind is not None and not isinstance(kind, RelationKind):
        raise TypeError("kind must be a RelationKind")
