"""Contract tests for committed seed packs, loader ordering, and ledger round-trips."""

import re
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from discovery_net.knowledge_graph import (
    ArtifactRef,
    Contribution,
    ContributionKind,
    ContributionRelation,
    RelationKind,
)
from discovery_net.node.local_artifact_ledger import ArtifactLedgerEntry, LocalArtifactLedger
from discovery_net.node.transaction_validator import TransactionCode, TransactionValidator
from discovery_net.seeding import (
    ExistingArtifacts,
    LogicalId,
    Ref,
    SeedEdge,
    SeedNode,
    SeedPack,
    SubmitCommitted,
    SubmitResult,
    apply_seed_packs,
    load_seed_packs,
)
from discovery_net.wire.codec import (
    artifact_ref,
    decode_payload,
    decode_transaction,
    encode_transaction,
)
from discovery_net.wire.envelope import SignedEnvelope
from discovery_net.wire.signing import sign_artifact, sign_transaction

_PACKS_ROOT = Path(__file__).resolve().parent.parent / "seed" / "packs"
_MSC_ID_RE = re.compile(r"^MSC2020 classification (\d{2}(?:-XX|[A-Z]xx|[A-Z]\d{2}))\b")
_ARXIV_ID_RE = re.compile(r"Source: arXiv Category Taxonomy \(`(math\.[A-Z]{2})`\), CC0 1\.0\.\Z")


def _extract_logical_id(body: str) -> LogicalId | None:
    if match := _MSC_ID_RE.match(body):
        return LogicalId(f"msc2020:{match.group(1)}")
    if match := _ARXIV_ID_RE.search(body):
        return LogicalId(f"arxiv:{match.group(1)}")
    return None


class _InMemoryLedgerTarget:
    def __init__(self, chain_id: str) -> None:
        self._chain_id = chain_id
        self._key = Ed25519PrivateKey.generate()
        self._validator = TransactionValidator(expected_chain_id=chain_id)
        self._ledger = LocalArtifactLedger()
        self._height = 0
        self.submit_calls = 0

    def resolve_existing(self, pack: SeedPack) -> ExistingArtifacts:
        del pack
        nodes: dict[LogicalId, Ref] = {}
        edges: set[tuple[Ref, Ref]] = set()
        envelopes = [env for entry in self._ledger.entries() for env in entry.transaction.envelopes]
        for env in envelopes:
            artifact = decode_payload(env.payload_type, env.payload)
            if (
                isinstance(artifact, Contribution)
                and artifact.kind is ContributionKind.MATHEMATICAL_AREA
            ):
                if (logical_id := _extract_logical_id(artifact.body)) is not None:
                    nodes[logical_id] = Ref(artifact_ref(env))
            elif (
                isinstance(artifact, ContributionRelation)
                and artifact.kind is RelationKind.SUBAREA_OF
            ):
                edges.add((Ref(artifact.from_contribution), Ref(artifact.to_contribution)))
        return ExistingArtifacts(nodes=nodes, edges=frozenset(edges))

    def submit(
        self,
        nodes: tuple[SeedNode, ...],
        edges: tuple[SeedEdge, ...],
        *,
        resolved: Mapping[LogicalId, Ref],
    ) -> SubmitResult:
        self.submit_calls += 1
        now = datetime(2026, 1, 1, tzinfo=UTC)
        envelopes: list[SignedEnvelope] = []
        created: dict[LogicalId, Ref] = {}
        for node in nodes:
            env = sign_artifact(
                chain_id=self._chain_id,
                artifact=Contribution(
                    kind=ContributionKind.MATHEMATICAL_AREA,
                    title=node.title,
                    body=node.body,
                    created_at=now,
                ),
                private_key=self._key,
            )
            envelopes.append(env)
            created[node.logical_id] = Ref(artifact_ref(env))
        for edge in edges:
            envelopes.append(
                sign_artifact(
                    chain_id=self._chain_id,
                    artifact=ContributionRelation(
                        from_contribution=ArtifactRef(resolved[edge.from_id]),
                        to_contribution=ArtifactRef(resolved[edge.to_id]),
                        kind=RelationKind.SUBAREA_OF,
                        created_at=now,
                    ),
                    private_key=self._key,
                )
            )
        encoded = encode_transaction(
            sign_transaction(envelopes=tuple(envelopes), private_key=self._key)
        )
        verdict = self._validator.validate(encoded, self._ledger)
        assert verdict.code is TransactionCode.ACCEPTED, verdict
        self._height += 1
        self._ledger, _ = self._ledger.append_transaction(
            ArtifactLedgerEntry(
                transaction=decode_transaction(encoded),
                height=self._height,
                transaction_index=0,
            )
        )
        return SubmitCommitted(tx_hash=f"{self._height:064x}", node_refs=created)


def test_committed_packs_counts_and_rich_encodings() -> None:
    arxiv = load_seed_packs(_PACKS_ROOT, ("arxiv-math",))
    assert len(arxiv) == 1
    assert len(arxiv[0].nodes) == 32
    assert len(arxiv[0].edges) == 0
    arxiv_by_id = {node.logical_id: node for node in arxiv[0].nodes}
    assert arxiv_by_id[LogicalId("arxiv:math.NA")].title == "Numerical Analysis"
    assert "**Cross-archive alias:** `cs.NA`" in arxiv_by_id[LogicalId("arxiv:math.NA")].body
    assert "**Cross-archive alias:** `cs.IT`" in arxiv_by_id[LogicalId("arxiv:math.IT")].body
    assert "**Cross-archive alias:** `math-ph`" in arxiv_by_id[LogicalId("arxiv:math.MP")].body
    assert "**Cross-archive alias:** `stat.TH`" in arxiv_by_id[LogicalId("arxiv:math.ST")].body
    assert "Seed ID:" not in arxiv_by_id[LogicalId("arxiv:math.NA")].body

    msc = load_seed_packs(_PACKS_ROOT, ("msc2020-l3",))
    assert [pack.manifest.pack_id for pack in msc] == ["msc2020-l1", "msc2020-l2", "msc2020-l3"]
    assert [len(pack.nodes) for pack in msc] == [63, 534, 5503]
    assert [len(pack.edges) for pack in msc] == [0, 534, 5503]
    msc_by_id = {node.logical_id: node for pack in msc for node in pack.nodes}
    assert msc_by_id[LogicalId("msc2020:19-XX")].title == "K-theory"
    assert msc_by_id[LogicalId("msc2020:05Cxx")].title == "Graph theory"
    assert msc_by_id[LogicalId("msc2020:05Cxx")].body.startswith("MSC2020 classification 05Cxx.")
    assert "### Scope exclusions" in msc_by_id[LogicalId("msc2020:05Cxx")].body
    assert "`68R10` (" in msc_by_id[LogicalId("msc2020:05Cxx")].body
    assert "### See also\n\n- `05D10` — Ramsey theory" in msc_by_id[LogicalId("msc2020:05C55")].body
    assert msc_by_id[LogicalId("msc2020:05C99")].title == "Graph theory (other)"
    assert "### See mainly\n\n- `37Pxx` — " in msc_by_id[LogicalId("msc2020:11S82")].body
    assert "Seed ID:" not in msc_by_id[LogicalId("msc2020:05Cxx")].body
    assert "**Parent:**" not in msc_by_id[LogicalId("msc2020:05Cxx")].body
    assert "**Level:**" not in msc_by_id[LogicalId("msc2020:05Cxx")].body
    assert all("\\" not in node.title for pack in msc for node in pack.nodes)


def test_apply_seed_packs_roundtrip_and_idempotency() -> None:
    target = _InMemoryLedgerTarget(chain_id="seed-test")
    packs = load_seed_packs(_PACKS_ROOT, ("msc2020-l2",))
    first = apply_seed_packs(packs, target)
    assert len(first) > 0
    calls_after_first = target.submit_calls
    second = apply_seed_packs(packs, target)
    assert second == ()
    assert target.submit_calls == calls_after_first


def test_load_seed_packs_rejects_missing_dependency(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        load_seed_packs(tmp_path, ("missing-pack",))
