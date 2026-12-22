"""Concrete ``SeedTarget`` adapter, unified license gating, and Ed25519 key hygiene.

Shared by ``discovery-net seed`` and ``discovery-net init``. Keeps
``SQLiteArtifactLedgerReader`` lazily imported inside ``_scan_ledger`` so
importing ``discovery_net.setup`` never pulls in ``node``, ``grpc``, or
``google.protobuf``.
"""

from __future__ import annotations

import errno
import os
import shlex
import stat
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import partial
from hashlib import sha256
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    load_pem_private_key,
)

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
    license_allowed,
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

_PUBLIC_DOMAIN_LICENSE = "CC0-1.0"
_MAX_PRIVATE_KEY_BYTES = 64 * 1024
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


@dataclass(frozen=True, slots=True, kw_only=True)
class _LedgerScan:
    node_refs_by_key: Mapping[tuple[SeedNodeKind, str, str], Ref]
    edges: frozenset[tuple[Ref, Ref, SeedEdgeKind]]
    chain_ids: frozenset[str]


def check_seed_licenses(packs: Sequence[SeedPack], accepted: frozenset[str]) -> None:
    """Raise ``ValueError`` if any non-CC0 pack license lacks explicit acceptance."""
    effective = accepted | frozenset({_PUBLIC_DOMAIN_LICENSE})
    missing: dict[str, list[str]] = {}
    for pack in packs:
        license_id = pack.manifest.license
        if not license_allowed(license_id, effective):
            missing.setdefault(license_id, []).append(pack.manifest.pack_id)
    if missing:
        details = "; ".join(
            f"{license_id} ({', '.join(pack_ids)})"
            for license_id, pack_ids in sorted(missing.items())
        )
        flags = " ".join(
            f"--accept-license {shlex.quote(license_id)}" for license_id in sorted(missing)
        )
        raise ValueError(
            f"seed pack content is written permanently to the ledger; "
            f"accept non-CC0 license(s) to continue: {details}. Pass: {flags}"
        )


def load_ed25519_private_key(path: Path) -> Ed25519PrivateKey:
    """Load and validate an unencrypted Ed25519 PEM key with symlink and permission checks."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as error:
        if error.errno == errno.ELOOP:
            raise ValueError(f"private key path must not be a symlink: {path}") from error
        raise
    with os.fdopen(fd, "rb") as stream:
        st = os.fstat(stream.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"private key path must be a regular file: {path}")
        if os.name == "posix" and (st.st_mode & 0o077) != 0:
            mode = oct(st.st_mode & 0o777)
            raise ValueError(
                f"private key file {path} has overly permissive permissions ({mode}); "
                f"restrict it with: chmod 600 {shlex.quote(str(path))}"
            )
        if st.st_size > _MAX_PRIVATE_KEY_BYTES:
            raise ValueError(f"private key file exceeds {_MAX_PRIVATE_KEY_BYTES} bytes: {path}")
        encoded = stream.read(_MAX_PRIVATE_KEY_BYTES + 1)
    return _decode_ed25519_pem(encoded)


def ensure_generated_private_key(
    data_dir: Path,
    *,
    reuse_existing: bool,
) -> tuple[Path, Ed25519PrivateKey]:
    """Create ``<data_dir>/keys/seeder.pem`` (0o700/0o600) or reuse it under ``reuse_existing``."""
    keys_dir = data_dir / "keys"
    key_path = keys_dir / "seeder.pem"
    if key_path.exists() or key_path.is_symlink():
        if not reuse_existing:
            raise FileExistsError(
                f"seeder key already exists at {key_path}; pass --reuse-existing to reuse it"
            )
        return key_path, load_ed25519_private_key(key_path)

    keys_dir.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        os.chmod(keys_dir, 0o700)
    key = Ed25519PrivateKey.generate()
    encoded = key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    open_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(key_path, open_flags, 0o600)
    with os.fdopen(fd, "wb") as stream:
        if os.name == "posix":
            os.fchmod(stream.fileno(), 0o600)
        stream.write(encoded)
    return key_path, key


def _decode_ed25519_pem(encoded: bytes) -> Ed25519PrivateKey:
    try:
        private_key = load_pem_private_key(encoded, password=None)
    except (TypeError, ValueError) as error:
        raise ValueError(
            "private key file must contain an unencrypted Ed25519 PEM private key"
        ) from error
    if not isinstance(private_key, Ed25519PrivateKey):
        raise ValueError("private key file must contain an Ed25519 private key")
    return private_key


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
    existing_edges: frozenset[tuple[Ref, Ref, SeedEdgeKind]],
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
    trusted_signers: frozenset[bytes] | None = None,
) -> _LedgerScan:
    if ledger_path is None or not ledger_path.is_file():
        return _LedgerScan(node_refs_by_key={}, edges=frozenset(), chain_ids=frozenset())

    # Lazy import keeps discovery_net.setup decoupled from node/grpc/protobuf (#111).
    from discovery_net.inspector.sqlite_ledger_reader import SQLiteArtifactLedgerReader

    update = SQLiteArtifactLedgerReader(path=ledger_path).updates_after(0)
    node_refs: dict[tuple[SeedNodeKind, str, str], Ref] = {}
    edges: set[tuple[Ref, Ref, SeedEdgeKind]] = set()
    chain_ids = {entry.transaction.chain_id for entry in update.entries}
    for envelope in (env for entry in update.entries for env in entry.transaction.envelopes):
        artifact = decode_payload(envelope.payload_type, envelope.payload)
        if (
            isinstance(artifact, Contribution)
            and (seed_kind := _CONTRIBUTION_KIND_MAP.get(artifact.kind)) is not None
            and (trusted_signers is None or envelope.signer_public_key in trusted_signers)
        ):
            node_refs.setdefault(
                (seed_kind, artifact.title, artifact.body), Ref(artifact_ref(envelope))
            )
        elif (
            isinstance(artifact, ContributionRelation)
            and (edge_kind := _RELATION_KIND_MAP.get(artifact.kind)) is not None
        ):
            edges.add((Ref(artifact.from_contribution), Ref(artifact.to_contribution), edge_kind))
    return _LedgerScan(
        node_refs_by_key=node_refs,
        edges=frozenset(edges),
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
        """Match ``pack`` nodes against committed ``(title, body)`` pairs in the ledger."""
        scan = self._load_scan()
        nodes = {
            node.logical_id: ref
            for node in pack.nodes
            if (ref := scan.node_refs_by_key.get((node.kind, node.title, node.body))) is not None
        }
        return ExistingArtifacts(nodes=nodes, edges=scan.edges)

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
        if isinstance(result, SubmitCommitted):
            self._scan = None
            if self._options.on_chunk_submitted is not None:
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
