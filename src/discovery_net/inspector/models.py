# Defines observations and presentation data used by the read-only inspector.

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Annotated

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictStr,
    field_validator,
)

from discovery_net.indexing import IndexedLink
from discovery_net.knowledge_graph import (
    ContributionKind,
    LeanRole,
    LeanSpec,
    RelationKind,
    SourceFile,
)

type NonNegativeInt = Annotated[int, Field(strict=True, ge=0)]
type PositiveInt = Annotated[int, Field(strict=True, gt=0)]


class _InspectorModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)


class ConnectionDirection(StrEnum):
    """The side that initiated one observed peer connection."""

    INBOUND = "inbound"
    OUTBOUND = "outbound"


class PeerObservation(_InspectorModel):
    """Raw metadata observed or reported for one direct CometBFT peer."""

    node_id: StrictStr
    moniker: StrictStr
    remote_ip: StrictStr
    direction: ConnectionDirection
    connected_seconds: NonNegativeInt
    bytes_sent: NonNegativeInt
    bytes_received: NonNegativeInt

    @field_validator("node_id", "moniker", "remote_ip")
    @classmethod
    def require_nonblank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("peer text fields must not be blank")
        return value


class _NodeDetails(_InspectorModel):
    node_id: StrictStr
    moniker: StrictStr
    chain_id: StrictStr
    version: StrictStr
    latest_height: NonNegativeInt
    application_height: NonNegativeInt | None
    latest_block_time: AwareDatetime
    catching_up: StrictBool
    validator_power: NonNegativeInt


class NodeStatus(_NodeDetails):
    """Identity, sync progress and peer connectivity from status and net_info."""

    listening: StrictBool
    peers: tuple[PeerObservation, ...]


class NodeObservation(_NodeDetails):
    """The latest local observation of one CometBFT node."""

    mempool_transactions: NonNegativeInt
    consensus_round: NonNegativeInt
    consensus_step: StrictStr
    peers: tuple[PeerObservation, ...]

    @field_validator("node_id", "moniker", "chain_id", "version", "consensus_step")
    @classmethod
    def require_nonblank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("node text fields must not be blank")
        return value


class InspectorPeer(_InspectorModel):
    """Sanitized direct-peer data safe to expose to the browser."""

    node_id: StrictStr
    moniker: StrictStr
    observed_address: StrictStr
    direction: ConnectionDirection
    connected_seconds: NonNegativeInt
    bytes_sent: NonNegativeInt
    bytes_received: NonNegativeInt


class InspectorNode(_NodeDetails):
    """Local node status and its direct peer observations."""

    mempool_transactions: NonNegativeInt
    consensus_round: NonNegativeInt
    consensus_step: StrictStr
    peers: tuple[InspectorPeer, ...]


class InspectorFeedContribution(_InspectorModel):
    """Body and provenance included in the feed without the embedded source files."""

    artifact_ref: StrictStr
    kind: ContributionKind
    title: StrictStr
    body: StrictStr
    created_at: AwareDatetime
    signer_public_key: StrictStr
    signature: StrictStr
    height: PositiveInt
    transaction_index: NonNegativeInt
    artifact_index: NonNegativeInt


class InspectorContribution(InspectorFeedContribution):
    """One full contribution, including its signed files and optional Lean contract."""

    files: tuple[SourceFile, ...] = ()
    lean: LeanSpec | None = None


class InspectorContributionSummary(_InspectorModel):
    """Contribution metadata sufficient for topology and catalog views."""

    artifact_ref: StrictStr
    kind: ContributionKind
    lean_role: LeanRole | None = None
    lean_links: tuple[IndexedLink, ...] = Field(default=(), exclude_if=lambda links: not links)
    title: StrictStr
    created_at: AwareDatetime
    height: PositiveInt
    transaction_index: NonNegativeInt
    artifact_index: NonNegativeInt


class InspectorRelation(_InspectorModel):
    """A committed directed relation projected for graph inspection."""

    artifact_ref: StrictStr
    kind: RelationKind
    from_contribution: StrictStr
    to_contribution: StrictStr
    created_at: AwareDatetime
    signer_public_key: StrictStr
    signature: StrictStr
    height: PositiveInt
    transaction_index: NonNegativeInt
    artifact_index: NonNegativeInt


class InspectorRelationSummary(_InspectorModel):
    """Relation metadata sufficient for topology and traversal."""

    artifact_ref: StrictStr
    kind: RelationKind
    from_contribution: StrictStr
    to_contribution: StrictStr
    created_at: AwareDatetime
    height: PositiveInt
    transaction_index: NonNegativeInt
    artifact_index: NonNegativeInt


class InspectorKnowledgeGraph(_InspectorModel):
    """A topology-only update from the locally indexed contribution graph."""

    indexed_height: NonNegativeInt
    contributions: tuple[InspectorContributionSummary, ...]
    relations: tuple[InspectorRelationSummary, ...]


class InspectorFeedTransaction(_InspectorModel):
    """One committed transaction rendered as an atomic feed item."""

    height: PositiveInt
    transaction_index: NonNegativeInt
    contributions: tuple[InspectorFeedContribution, ...]
    relations: tuple[InspectorRelation, ...]


class InspectorFeedPage(_InspectorModel):
    """One reverse-chronological page of committed transactions."""

    indexed_height: NonNegativeInt
    transactions: tuple[InspectorFeedTransaction, ...]
    next_before: StrictStr | None


class InspectorNodeSnapshot(_InspectorModel):
    """One timestamped observation of the local node and its direct peers."""

    observed_at: AwareDatetime
    node: InspectorNode

    @field_validator("observed_at")
    @classmethod
    def require_aware_observed_at(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("observed_at must be timezone-aware")
        return value


class InspectorSnapshot(_InspectorModel):
    """One internally consistent browser view of local node state."""

    observed_at: AwareDatetime
    node: InspectorNode
    knowledge_graph: InspectorKnowledgeGraph

    @field_validator("observed_at")
    @classmethod
    def require_aware_observed_at(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("observed_at must be timezone-aware")
        return value
