"""In-memory graph queries over committed ledger artifacts.

The index reads committed artifacts in ledger order. Link queries follow both
signed relations and references declared in Lean contributions. Verification
status is independent of these links. A failed refresh or append leaves the
previous view available to queries.

Typical usage example:
    index = KnowledgeGraphIndex()
    index.refresh(snapshot)
    index.append(entries=later_entries, height=height)
    links = index.incoming_links(claim_ref)
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterator
from dataclasses import dataclass, field, replace
from typing import Literal, assert_never, final

from discovery_net.knowledge_graph import (
    Artifact,
    ArtifactRef,
    Contribution,
    ContributionKind,
    ContributionRelation,
    LeanRole,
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


type LinkKind = RelationKind | Literal["depends_on"]


@dataclass(frozen=True, slots=True)
class IndexedLink:
    """A directed connection backed by a signed artifact.

    Attributes:
        origin_ref: Reference to the signed relation or Lean contribution declaring
            the link. Several links can share one origin.
        kind: The relation label, or ``depends_on`` for a Lean proof dependency.
    """

    origin_ref: ArtifactRef
    kind: LinkKind
    from_contribution: ArtifactRef
    to_contribution: ArtifactRef


# TODO(#106): Keep link projection independent of ledger storage when unifying
# graph reads. Consumers should resolve provenance through the origin reference.
def _links(
    indexed: IndexedArtifact, nodes: dict[ArtifactRef, IndexedArtifact]
) -> Iterator[IndexedLink]:
    """Yields the connections declared by a single committed artifact."""
    match indexed.artifact:
        case ContributionRelation() as relation:
            yield IndexedLink(
                indexed.artifact_ref,
                relation.kind,
                relation.from_contribution,
                relation.to_contribution,
            )
            return
        case Contribution(lean=spec):
            if spec is None:
                return
            source = indexed.artifact_ref
        case unexpected:
            assert_never(unexpected)

    if spec.target is not None:
        kind = RelationKind.REFUTES if spec.role is LeanRole.REFUTATION else RelationKind.PROVES
        yield IndexedLink(source, kind, source, spec.target)
    for dependency in spec.dependencies:
        match nodes.get(dependency):
            case IndexedArtifact(artifact=Contribution(kind=ContributionKind.DEFINITION)):
                yield IndexedLink(source, RelationKind.USES_CONTEXT, source, dependency)
            case IndexedArtifact(artifact=Contribution(kind=ContributionKind.PROOF)):
                yield IndexedLink(source, "depends_on", source, dependency)
    for assumption in spec.assumptions:
        yield IndexedLink(source, RelationKind.ASSUMES, source, assumption)


@dataclass(frozen=True, slots=True)
class _ContributionKindNode:
    kind: ContributionKind


@dataclass(frozen=True, slots=True)
class _RelationKindNode:
    kind: RelationKind


type _KindNode = _ContributionKindNode | _RelationKindNode


@dataclass(frozen=True, slots=True)
class _GraphState:
    """A graph projection at one committed ledger height."""

    height: int
    nodes: dict[ArtifactRef, IndexedArtifact]
    by_kind: dict[_KindNode, tuple[IndexedArtifact, ...]]
    incident: dict[ArtifactRef, tuple[IndexedLink, ...]]

    @classmethod
    def empty(cls) -> _GraphState:
        """Returns the graph before the first commit."""
        return cls(height=0, nodes={}, by_kind={}, incident={})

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
        by_kind = defaultdict(list, {key: list(items) for key, items in self.by_kind.items()})
        artifacts = tuple(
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
                    by_kind[_ContributionKindNode(kind)].append(indexed)
                case ContributionRelation() as relation:
                    by_kind[_RelationKindNode(relation.kind)].append(indexed)
                case unexpected:
                    assert_never(unexpected)

        return _GraphState(
            height=height,
            nodes=nodes,
            by_kind={key: tuple(items) for key, items in by_kind.items()},
            incident=self._extend_links(artifacts, nodes),
        )

    def _extend_links(
        self,
        artifacts: tuple[IndexedArtifact, ...],
        nodes: dict[ArtifactRef, IndexedArtifact],
    ) -> dict[ArtifactRef, tuple[IndexedLink, ...]]:
        """Resolves new links against all endpoints, including later transaction siblings."""
        additions: defaultdict[ArtifactRef, list[IndexedLink]] = defaultdict(list)
        for indexed in artifacts:
            for link in _links(indexed, nodes):
                additions[link.from_contribution].append(link)
                additions[link.to_contribution].append(link)

        incident = self.incident.copy()
        for ref, links in additions.items():
            incident[ref] = incident.get(ref, ()) + tuple(links)
        return incident

    def incoming_links(self, ref: ArtifactRef) -> tuple[IndexedLink, ...]:
        return tuple(link for link in self.incident.get(ref, ()) if link.to_contribution == ref)

    def outgoing_links(self, ref: ArtifactRef) -> tuple[IndexedLink, ...]:
        return tuple(link for link in self.incident.get(ref, ()) if link.from_contribution == ref)

    def signed_relations(
        self, links: tuple[IndexedLink, ...], kind: RelationKind | None
    ) -> tuple[IndexedArtifact, ...]:
        """Resolves signed origins in the same snapshot as the links."""
        _require_relation_kind(kind)
        origins = (
            self.nodes[link.origin_ref] for link in links if kind is None or link.kind is kind
        )
        return tuple(
            origin for origin in origins if isinstance(origin.artifact, ContributionRelation)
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
        return state.by_kind.get(_ContributionKindNode(kind), ())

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
        _require_relation_kind(kind)
        return state.by_kind.get(_RelationKindNode(kind), ())

    def incoming_links(self, artifact_ref: ArtifactRef) -> tuple[IndexedLink, ...]:
        """Returns signed and Lean links pointing to the contribution in ledger order."""
        return self._state.incoming_links(artifact_ref)

    def outgoing_links(self, artifact_ref: ArtifactRef) -> tuple[IndexedLink, ...]:
        """Returns links from the contribution in ledger order.

        A Lean contribution lists its target, dependencies and assumptions in
        that order. Dependencies require an indexed endpoint to determine their kind.
        """
        return self._state.outgoing_links(artifact_ref)

    def incoming_relations(
        self,
        artifact_ref: ArtifactRef,
        kind: RelationKind | None = None,
    ) -> tuple[IndexedArtifact, ...]:
        """Returns signed relations pointing to the referenced contribution."""
        state = self._state
        return state.signed_relations(state.incoming_links(artifact_ref), kind)

    def outgoing_relations(
        self,
        artifact_ref: ArtifactRef,
        kind: RelationKind | None = None,
    ) -> tuple[IndexedArtifact, ...]:
        """Returns signed relations originating from the referenced contribution."""
        state = self._state
        return state.signed_relations(state.outgoing_links(artifact_ref), kind)


def _require_relation_kind(kind: RelationKind | None) -> None:
    if kind is not None and not isinstance(kind, RelationKind):
        raise TypeError("kind must be a RelationKind")
