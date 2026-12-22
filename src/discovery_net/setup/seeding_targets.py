"""Concrete ``SeedTarget`` adapter and ledger delta scanning for CometBFT nodes.

Shared by ``discovery-net seed`` and ``discovery-net init``. Keeps
``SQLiteArtifactLedgerReader`` lazily imported inside ``_scan_ledger`` so
importing ``discovery_net.setup.seeding_targets`` never pulls in ``node``,
``grpc``, or ``google.protobuf``.

TODO(#101): Move ``CometBFTSeedTarget``, ``SeedTargetOptions``, ``SeedDelta``,
and ``count_seed_delta`` into ``discovery_net.submission`` once a neutral
``storage/`` SQLite reader removes the ``inspector`` dependency.
"""

from __future__ import annotations

import os
import time
from collections.abc import Callable, Mapping, Sequence, Set
from dataclasses import dataclass, field
from datetime import UTC, datetime
from functools import partial
from hashlib import sha256
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from discovery_net.knowledge_graph import (
    ArtifactRef,
    Contribution,
    ContributionKind,
    ContributionRelation,
    LeanRole,
    LeanSpec,
    RelationKind,
    SourceFile,
)
from discovery_net.seeding import (
    ExistingArtifacts,
    LogicalId,
    Ref,
    SeedEdge,
    SeedEdgeKind,
    SeedNode,
    SeedNodeKind,
    SeedPack,
    SubmitCommitted,
    SubmitRejected,
    SubmitResult,
)
from discovery_net.submission import CometBFTRPCClient, CommittedTx, SubmissionError
from discovery_net.wire import (
    TRANSACTION_LIMITS,
    SignedEnvelope,
    TransactionLimitError,
    artifact_ref,
    decode_payload,
    encode_transaction,
    sign_artifact,
    sign_transaction,
)

_UTC_NOW: Callable[[], datetime] = partial(datetime.now, UTC)


@dataclass(frozen=True, slots=True, kw_only=True)
class SeedTargetOptions:
    """Runtime settings for submitting seed packs to a CometBFT node."""

    rpc_url: str
    private_key: Ed25519PrivateKey
    ledger_path: Path | None = None
    commit_timeout_seconds: float = 30.0
    poll_interval_seconds: float = 0.25
    trusted_signers: frozenset[bytes] | None = None
    clock: Callable[[], datetime] = _UTC_NOW
    on_chunk_submitted: Callable[[int, int, str], None] | None = None

    def __post_init__(self) -> None:
        if isinstance(self.commit_timeout_seconds, bool) or self.commit_timeout_seconds <= 0:
            raise ValueError("commit_timeout_seconds must be positive")
        if isinstance(self.poll_interval_seconds, bool) or self.poll_interval_seconds <= 0:
            raise ValueError("poll_interval_seconds must be positive")


@dataclass(frozen=True, slots=True, kw_only=True)
class SeedDelta:
    """Net-new and already-committed counts for a sequence of seed packs."""

    nodes_to_submit: int
    edges_to_submit: int
    skipped_nodes: int
    skipped_edges: int


_NODE_KIND_MAP: dict[SeedNodeKind, ContributionKind] = {
    "mathematical_area": ContributionKind.MATHEMATICAL_AREA,
    "definition": ContributionKind.DEFINITION,
    "claim": ContributionKind.CLAIM,
}
_CONTRIBUTION_KIND_MAP: dict[ContributionKind, SeedNodeKind] = {
    value: key for key, value in _NODE_KIND_MAP.items()
}
_EDGE_KIND_MAP: dict[SeedEdgeKind, RelationKind] = {
    "subarea_of": RelationKind.SUBAREA_OF,
    "about": RelationKind.ABOUT,
}
_RELATION_KIND_MAP: dict[RelationKind, SeedEdgeKind] = {
    value: key for key, value in _EDGE_KIND_MAP.items()
}


@dataclass(slots=True, kw_only=True)
class _LedgerScan:
    """Index through the last observed local height, never the RPC commit height.

    Within one file the store appends immutable blocks. A rollback or a different
    file invalidates this cursor. Rewriting history in place is unsupported.
    """

    source: os.stat_result | None = None
    height: int = 0
    node_refs_by_key: dict[tuple[SeedNodeKind, str, str], Ref] = field(default_factory=dict)
    edges: set[tuple[Ref, Ref, SeedEdgeKind]] = field(default_factory=set)
    chain_ids: set[str] = field(default_factory=set)

    def add_envelope(
        self, envelope: SignedEnvelope, trusted_signers: frozenset[bytes] | None
    ) -> None:
        artifact = decode_payload(envelope.payload_type, envelope.payload)
        if (
            isinstance(artifact, Contribution)
            and (seed_kind := _CONTRIBUTION_KIND_MAP.get(artifact.kind)) is not None
            and (trusted_signers is None or envelope.signer_public_key in trusted_signers)
        ):
            self.node_refs_by_key.setdefault(
                (seed_kind, artifact.title, artifact.body), Ref(artifact_ref(envelope))
            )
        elif (
            isinstance(artifact, ContributionRelation)
            and (edge_kind := _RELATION_KIND_MAP.get(artifact.kind)) is not None
        ):
            self.edges.add(
                (Ref(artifact.from_contribution), Ref(artifact.to_contribution), edge_kind)
            )


def _delta_from_scan(packs: Sequence[SeedPack], scan: _LedgerScan) -> SeedDelta:
    resolved = {
        node.logical_id: ref
        for pack in packs
        for node in pack.nodes
        if (ref := scan.node_refs_by_key.get((node.kind, node.title, node.body))) is not None
    }
    skipped_nodes = len(resolved)
    nodes_to_submit = sum(len(pack.nodes) for pack in packs) - skipped_nodes
    edges_to_submit, skipped_edges = _count_edge_delta(packs, resolved, scan.edges)
    return SeedDelta(
        nodes_to_submit=nodes_to_submit,
        edges_to_submit=edges_to_submit,
        skipped_nodes=skipped_nodes,
        skipped_edges=skipped_edges,
    )


def _count_edge_delta(
    packs: Sequence[SeedPack],
    resolved: Mapping[LogicalId, Ref],
    existing_edges: Set[tuple[Ref, Ref, SeedEdgeKind]],
) -> tuple[int, int]:
    seen_ref_keys: set[tuple[Ref, Ref, SeedEdgeKind]] = set()
    seen_logical_keys: set[tuple[LogicalId, LogicalId, SeedEdgeKind]] = set()
    edges_to_submit = 0
    skipped_edges = 0
    for edge in (edge for pack in packs for edge in pack.edges):
        from_ref = resolved.get(edge.from_id)
        to_ref = resolved.get(edge.to_id)
        if from_ref is None or to_ref is None:
            logical_key = (edge.from_id, edge.to_id, edge.kind)
            edges_to_submit += int(logical_key not in seen_logical_keys)
            seen_logical_keys.add(logical_key)
            continue
        ref_key = (from_ref, to_ref, edge.kind)
        if ref_key in existing_edges:
            skipped_edges += 1
        elif ref_key not in seen_ref_keys:
            seen_ref_keys.add(ref_key)
            edges_to_submit += 1
    return edges_to_submit, skipped_edges


def count_seed_delta(
    packs: Sequence[SeedPack],
    ledger_path: Path | None,
    *,
    trusted_signers: frozenset[bytes] | None = None,
) -> SeedDelta:
    """Count net-new and already-committed seed nodes and edges against ``ledger_path``."""
    return _delta_from_scan(packs, _scan_ledger(ledger_path, trusted_signers=trusted_signers))


def _scan_ledger(
    ledger_path: Path | None,
    *,
    trusted_signers: frozenset[bytes] | None,
    previous: _LedgerScan | None = None,
) -> _LedgerScan:
    if ledger_path is None or not ledger_path.is_file():
        return _LedgerScan()

    # Lazy import keeps discovery_net.setup decoupled from node/grpc/protobuf (#101, #111).
    from discovery_net.inspector.sqlite_ledger_reader import SQLiteArtifactLedgerReader

    source = ledger_path.stat()
    scan = previous
    if scan is None or scan.source is None or not os.path.samestat(scan.source, source):
        scan = _LedgerScan(source=source)

    reader = SQLiteArtifactLedgerReader(path=ledger_path)
    update = reader.updates_after(scan.height)
    if update.height < scan.height:
        scan = _LedgerScan(source=source)
        update = reader.updates_after(0)
    if not os.path.samestat(source, ledger_path.stat()):
        raise ValueError("artifact ledger was replaced during the scan")

    for entry in update.entries:
        scan.chain_ids.add(entry.transaction.chain_id)
        for envelope in entry.transaction.envelopes:
            scan.add_envelope(envelope, trusted_signers)
    scan.height = update.height
    return scan


class CometBFTSeedTarget:
    """Signs, broadcasts, and awaits commits for seed chunks on a local CometBFT node."""

    def __init__(self, options: SeedTargetOptions) -> None:
        self._options = options
        self._rpc_client = CometBFTRPCClient(url=options.rpc_url)
        self._chain_id: str | None = None
        self._scan: _LedgerScan | None = None

    def resolve_existing(self, pack: SeedPack) -> ExistingArtifacts:
        """Match ``pack`` nodes against committed ``(title, body)`` pairs in the ledger."""
        scan = self._load_scan()
        nodes = {
            node.logical_id: ref
            for node in pack.nodes
            if (ref := scan.node_refs_by_key.get((node.kind, node.title, node.body))) is not None
        }
        return ExistingArtifacts(nodes=nodes, edges=frozenset(scan.edges))

    def preview_delta(self, packs: Sequence[SeedPack]) -> SeedDelta:
        """Compute net-new and skipped counts through the latest local ledger height."""
        return _delta_from_scan(packs, self._load_scan())

    def _load_scan(self) -> _LedgerScan:
        # A failed read or decode must never leave a partially updated index in use.
        previous, self._scan = self._scan, None
        self._scan = _scan_ledger(
            self._options.ledger_path,
            trusted_signers=self._options.trusted_signers,
            previous=previous,
        )
        return self._scan

    def submit(
        self,
        nodes: tuple[SeedNode, ...],
        edges: tuple[SeedEdge, ...],
        *,
        resolved: Mapping[LogicalId, Ref],
    ) -> SubmitResult:
        """Sign, validate, broadcast, and await block commit for one chunk."""
        if self._chain_id is None:
            self._chain_id = self._rpc_client.fetch_chain_id()
        scan = self._load_scan()
        if scan.chain_ids and scan.chain_ids != {self._chain_id}:
            raise ValueError(
                f"ledger chain_id(s) {sorted(scan.chain_ids)} do not match "
                f"RPC chain_id {self._chain_id!r}"
            )
        envelopes, created = self._build_envelopes(
            nodes,
            edges,
            resolved=resolved,
            chain_id=self._chain_id,
            created_at=self._options.clock(),
        )
        encoded = self._encode_transaction(envelopes)
        response = self._rpc_client.broadcast_transaction(encoded)
        expected_hash = sha256(encoded).hexdigest().upper()
        if response.transaction_hash != expected_hash:
            raise SubmissionError("CometBFT returned a hash for a different transaction")
        if response.check_tx_code != 0:
            return SubmitRejected(
                code=response.check_tx_code,
                reason="CheckTx rejected seed transaction",
            )
        result = self._await_commit(expected_hash, created)
        if isinstance(result, SubmitCommitted) and self._options.on_chunk_submitted is not None:
            self._options.on_chunk_submitted(len(nodes), len(edges), result.tx_hash)
        return result

    def _encode_transaction(self, envelopes: tuple[SignedEnvelope, ...]) -> bytes:
        encoded = encode_transaction(
            sign_transaction(envelopes=envelopes, private_key=self._options.private_key)
        )
        try:
            TRANSACTION_LIMITS.require_artifact_count(len(envelopes))
            TRANSACTION_LIMITS.require_encoded_size(encoded)
        except TransactionLimitError as error:
            raise SubmissionError(str(error)) from error
        return encoded

    def _build_envelopes(
        self,
        nodes: tuple[SeedNode, ...],
        edges: tuple[SeedEdge, ...],
        *,
        resolved: Mapping[LogicalId, Ref],
        chain_id: str,
        created_at: datetime,
    ) -> tuple[tuple[SignedEnvelope, ...], dict[LogicalId, Ref]]:
        known = dict(resolved)
        envelopes: list[SignedEnvelope] = []
        created: dict[LogicalId, Ref] = {}
        for node in nodes:
            envelope = _sign_seed_node(
                node,
                known=known,
                chain_id=chain_id,
                created_at=created_at,
                private_key=self._options.private_key,
            )
            ref = Ref(artifact_ref(envelope))
            envelopes.append(envelope)
            known[node.logical_id] = ref
            created[node.logical_id] = ref
        for edge in edges:
            envelopes.append(
                sign_artifact(
                    chain_id=chain_id,
                    artifact=ContributionRelation(
                        from_contribution=ArtifactRef(known[edge.from_id]),
                        to_contribution=ArtifactRef(known[edge.to_id]),
                        kind=_EDGE_KIND_MAP[edge.kind],
                        created_at=created_at,
                    ),
                    private_key=self._options.private_key,
                )
            )
        return tuple(envelopes), created

    def _await_commit(self, tx_hash: str, created: dict[LogicalId, Ref]) -> SubmitResult:
        deadline = time.monotonic() + self._options.commit_timeout_seconds
        while True:
            outcome = self._rpc_client.fetch_tx_outcome(tx_hash)
            if outcome is not None:
                return _interpret_tx_outcome(outcome, tx_hash, created)
            if time.monotonic() >= deadline:
                raise SubmissionError(f"timed out waiting for seed transaction {tx_hash} to commit")
            time.sleep(self._options.poll_interval_seconds)


def _interpret_tx_outcome(
    outcome: CommittedTx,
    tx_hash: str,
    created: dict[LogicalId, Ref],
) -> SubmitResult:
    if outcome.transaction_hash != tx_hash:
        raise SubmissionError("CometBFT returned commit info for a different hash")
    if outcome.code != 0:
        return SubmitRejected(
            code=outcome.code,
            reason=outcome.log or "FinalizeBlock rejected seed transaction",
        )
    return SubmitCommitted(tx_hash=tx_hash, node_refs=created)


def _sign_seed_node(
    node: SeedNode,
    *,
    known: Mapping[LogicalId, Ref],
    chain_id: str,
    created_at: datetime,
    private_key: Ed25519PrivateKey,
) -> SignedEnvelope:
    files = tuple(SourceFile(path=f.path, content=f.content) for f in node.files)
    lean: LeanSpec | None = None
    if node.lean is not None:
        dep_refs = tuple(sorted({ArtifactRef(known[dep]) for dep in node.lean.dependencies}))
        lean = LeanSpec(
            toolchain=node.lean.toolchain,
            role=LeanRole.CONTEXT if node.lean.role == "context" else LeanRole.STATEMENT,
            entrypoint=node.lean.entrypoint,
            declaration=node.lean.declaration,
            dependencies=dep_refs,
        )
    return sign_artifact(
        chain_id=chain_id,
        artifact=Contribution(
            kind=_NODE_KIND_MAP[node.kind],
            title=node.title,
            body=node.body,
            created_at=created_at,
            files=files,
            lean=lean,
        ),
        private_key=private_key,
    )
