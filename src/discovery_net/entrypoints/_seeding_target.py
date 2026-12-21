"""Concrete ``SeedTarget`` adapter binding ``discovery_net.seeding`` to a node and ledger.

Keeps all wire, signing, RPC, and SQLite dependencies inside ``entrypoints`` so
``discovery_net.seeding`` remains isolated from lower protocol layers (DN008).
"""

from __future__ import annotations

import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import partial
from hashlib import sha256
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from discovery_net.inspector.sqlite_ledger_reader import SQLiteArtifactLedgerReader
from discovery_net.knowledge_graph import (
    ArtifactRef,
    Contribution,
    ContributionKind,
    ContributionRelation,
    RelationKind,
)
from discovery_net.seeding import (
    ExistingArtifacts,
    LogicalId,
    Ref,
    SeedEdge,
    SeedNode,
    SeedPack,
    SubmitCommitted,
    SubmitRejected,
    SubmitResult,
)
from discovery_net.submission import CometBFTRPCClient, SubmissionError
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

_PUBLIC_DOMAIN_LICENSE = "CC0-1.0"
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


@dataclass(frozen=True, slots=True, kw_only=True)
class _LedgerScan:
    area_refs_by_text: Mapping[tuple[str, str], Ref]
    subarea_edges: frozenset[tuple[Ref, Ref]]
    chain_ids: frozenset[str]


def check_seed_licenses(packs: Sequence[SeedPack], accepted: frozenset[str]) -> None:
    """Raises ``ValueError`` if any non-CC0 pack license lacks explicit acceptance."""
    missing: dict[str, list[str]] = {}
    for pack in packs:
        license_id = pack.manifest.license
        if license_id != _PUBLIC_DOMAIN_LICENSE and license_id not in accepted:
            missing.setdefault(license_id, []).append(pack.manifest.pack_id)
    if missing:
        details = "; ".join(
            f"{license_id} ({', '.join(pack_ids)})"
            for license_id, pack_ids in sorted(missing.items())
        )
        flags = " ".join(f"--accept-license {license_id}" for license_id in sorted(missing))
        raise ValueError(
            f"seed pack content is written permanently to the ledger; "
            f"accept non-CC0 license(s) to continue: {details}. Pass: {flags}"
        )


def _delta_from_scan(packs: Sequence[SeedPack], scan: _LedgerScan) -> SeedDelta:
    resolved: dict[LogicalId, Ref] = {}
    for node in (node for pack in packs for node in pack.nodes):
        if (ref := scan.area_refs_by_text.get((node.title, node.body))) is not None:
            resolved[node.logical_id] = ref
    skipped_nodes = len(resolved)
    nodes_to_submit = sum(len(pack.nodes) for pack in packs) - skipped_nodes
    seen_existing = set(scan.subarea_edges)
    seen_ref_pairs: set[tuple[Ref, Ref]] = set()
    seen_logical_pairs: set[tuple[LogicalId, LogicalId]] = set()
    edges_to_submit = 0
    skipped_edges = 0
    for edge in (edge for pack in packs for edge in pack.edges):
        from_ref = resolved.get(edge.from_id)
        to_ref = resolved.get(edge.to_id)
        if from_ref is None or to_ref is None:
            logical_pair = (edge.from_id, edge.to_id)
            if logical_pair in seen_logical_pairs:
                continue
            seen_logical_pairs.add(logical_pair)
            edges_to_submit += 1
            continue
        ref_pair = (from_ref, to_ref)
        if ref_pair in seen_existing:
            skipped_edges += 1
            continue
        if ref_pair in seen_ref_pairs:
            continue
        seen_ref_pairs.add(ref_pair)
        edges_to_submit += 1
    return SeedDelta(
        nodes_to_submit=nodes_to_submit,
        edges_to_submit=edges_to_submit,
        skipped_nodes=skipped_nodes,
        skipped_edges=skipped_edges,
    )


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
    trusted_signers: frozenset[bytes] | None = None,
) -> _LedgerScan:
    if ledger_path is None or not ledger_path.is_file():
        return _LedgerScan(area_refs_by_text={}, subarea_edges=frozenset(), chain_ids=frozenset())

    update = SQLiteArtifactLedgerReader(path=ledger_path).updates_after(0)
    area_refs: dict[tuple[str, str], Ref] = {}
    edges: set[tuple[Ref, Ref]] = set()
    chain_ids = {entry.transaction.chain_id for entry in update.entries}
    envelopes = (env for entry in update.entries for env in entry.transaction.envelopes)
    for envelope in envelopes:
        artifact = decode_payload(envelope.payload_type, envelope.payload)
        if (
            isinstance(artifact, Contribution)
            and artifact.kind is ContributionKind.MATHEMATICAL_AREA
            and (trusted_signers is None or envelope.signer_public_key in trusted_signers)
        ):
            area_refs.setdefault((artifact.title, artifact.body), Ref(artifact_ref(envelope)))
        elif (
            isinstance(artifact, ContributionRelation) and artifact.kind is RelationKind.SUBAREA_OF
        ):
            edges.add((Ref(artifact.from_contribution), Ref(artifact.to_contribution)))
    return _LedgerScan(
        area_refs_by_text=area_refs,
        subarea_edges=frozenset(edges),
        chain_ids=frozenset(chain_ids),
    )


class CometBFTSeedTarget:
    """Signs, broadcasts, and awaits commits for seed chunks on a local CometBFT node."""

    def __init__(self, options: SeedTargetOptions) -> None:
        self._options = options
        self._rpc_client = CometBFTRPCClient(url=options.rpc_url)
        self._chain_id: str | None = None
        self._scan: _LedgerScan | None = None

    def resolve_existing(self, pack: SeedPack) -> ExistingArtifacts:
        """Matches ``pack`` nodes against committed ``(title, body)`` pairs in the ledger."""
        scan = self._load_scan()
        nodes = {
            node.logical_id: ref
            for node in pack.nodes
            if (ref := scan.area_refs_by_text.get((node.title, node.body))) is not None
        }
        return ExistingArtifacts(nodes=nodes, edges=scan.subarea_edges)

    def preview_delta(self, packs: Sequence[SeedPack]) -> SeedDelta:
        """Compute net-new and skipped counts using this target's cached ledger scan."""
        return _delta_from_scan(packs, self._load_scan())

    def _load_scan(self) -> _LedgerScan:
        if self._scan is None:
            self._scan = _scan_ledger(
                self._options.ledger_path,
                trusted_signers=self._options.trusted_signers,
            )
        return self._scan

    def submit(
        self,
        nodes: tuple[SeedNode, ...],
        edges: tuple[SeedEdge, ...],
        *,
        resolved: Mapping[LogicalId, Ref],
    ) -> SubmitResult:
        """Signs, validates, broadcasts, and awaits block commit for one chunk."""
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
        if isinstance(result, SubmitCommitted):
            self._scan = None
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
            envelope = sign_artifact(
                chain_id=chain_id,
                artifact=Contribution(
                    kind=ContributionKind.MATHEMATICAL_AREA,
                    title=node.title,
                    body=node.body,
                    created_at=created_at,
                ),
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
                        kind=RelationKind.SUBAREA_OF,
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
            if outcome is None:
                if time.monotonic() >= deadline:
                    raise SubmissionError(
                        f"timed out waiting for seed transaction {tx_hash} to commit"
                    )
                time.sleep(self._options.poll_interval_seconds)
                continue
            if outcome.transaction_hash != tx_hash:
                raise SubmissionError("CometBFT returned commit info for a different hash")
            if outcome.code != 0:
                return SubmitRejected(
                    code=outcome.code,
                    reason=outcome.log or "FinalizeBlock rejected seed transaction",
                )
            return SubmitCommitted(tx_hash=tx_hash, node_refs=created)
