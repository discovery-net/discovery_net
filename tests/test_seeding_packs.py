"""Contract tests for committed seed packs, loader ordering, and ledger round-trips."""

import re
from collections.abc import Callable, Mapping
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
    SeedEdgeKind,
    SeedManifest,
    SeedNode,
    SeedPack,
    SubmitCommitted,
    SubmitRejected,
    SubmitResult,
    apply_seed_packs,
    check_seed_licenses,
    license_allowed,
    load_seed_packs,
    parse_spdx_terms,
    select_seed_packs,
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
        edges: set[tuple[Ref, Ref, SeedEdgeKind]] = set()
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
                edges.add(
                    (Ref(artifact.from_contribution), Ref(artifact.to_contribution), "subarea_of")
                )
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


def _strip_inline_math(text: str) -> str:
    parts: list[str] = []
    index = 0
    in_math = False
    while index < len(text):
        pair = text[index : index + 2]
        if pair == r"\(" and not in_math:
            in_math = True
            index += 2
            continue
        if pair == r"\)" and in_math:
            in_math = False
            parts.append("MATH")
            index += 2
            continue
        if not in_math:
            parts.append(text[index])
        index += 2 if text[index] == "\\" else 1
    assert not in_math, f"unclosed inline math in: {text!r}"
    return "".join(parts)


def _write_pack_fixture(root: Path, dir_name: str, pack: SeedPack) -> Path:
    pack_dir = root / dir_name
    pack_dir.mkdir(parents=True, exist_ok=True)
    (pack_dir / "manifest.json").write_text(
        pack.manifest.model_dump_json() + "\n", encoding="utf-8"
    )
    (pack_dir / "nodes.jsonl").write_text(
        "".join(node.model_dump_json() + "\n" for node in pack.nodes), encoding="utf-8"
    )
    (pack_dir / "edges.jsonl").write_text(
        "".join(edge.model_dump_json() + "\n" for edge in pack.edges), encoding="utf-8"
    )
    return pack_dir


def _node(logical_id: str, title: str = "Area") -> SeedNode:
    return SeedNode(logical_id=LogicalId(logical_id), title=title, body=f"Body for {logical_id}.")


def _edge(from_id: str, to_id: str) -> SeedEdge:
    return SeedEdge(from_id=LogicalId(from_id), to_id=LogicalId(to_id))


def _pack(
    pack_id: str,
    *,
    depends_on: tuple[str, ...] = (),
    nodes: tuple[SeedNode, ...] = (),
    edges: tuple[SeedEdge, ...] = (),
) -> SeedPack:
    return SeedPack(
        manifest=SeedManifest(
            schema_version=1, pack_id=pack_id, license="CC0-1.0", depends_on=depends_on
        ),
        nodes=nodes,
        edges=edges,
    )


type _SubmitHook = Callable[
    [tuple[SeedNode, ...], tuple[SeedEdge, ...], Mapping[LogicalId, Ref], int], SubmitResult
]


class _FakeTarget:
    def __init__(self, hook: _SubmitHook | None = None) -> None:
        self.hook = hook
        self.nodes: dict[LogicalId, Ref] = {}
        self.edges: set[tuple[Ref, Ref, SeedEdgeKind]] = set()
        self.submitted_edges: list[tuple[SeedEdge, ...]] = []
        self.submit_calls = 0

    def resolve_existing(self, pack: SeedPack) -> ExistingArtifacts:
        del pack
        return ExistingArtifacts(nodes=dict(self.nodes), edges=frozenset(self.edges))

    def submit(
        self,
        nodes: tuple[SeedNode, ...],
        edges: tuple[SeedEdge, ...],
        *,
        resolved: Mapping[LogicalId, Ref],
    ) -> SubmitResult:
        self.submit_calls += 1
        if edges:
            self.submitted_edges.append(edges)
        if self.hook is not None:
            return self.hook(nodes, edges, resolved, self.submit_calls)
        created = {node.logical_id: Ref(f"ref:{node.logical_id}") for node in nodes}
        self.nodes.update(created)
        self.edges.update(
            (resolved[edge.from_id], resolved[edge.to_id], edge.kind) for edge in edges
        )
        return SubmitCommitted(tx_hash=f"{self.submit_calls:064x}", node_refs=created)


def test_msc_packs_prose_invariants() -> None:
    msc = load_seed_packs(_PACKS_ROOT, ("msc2020-l3",))
    for pack in msc:
        for node in pack.nodes:
            assert "\\" not in node.title, node.logical_id
            assert "Seed ID:" not in node.body, node.logical_id
            assert "**Parent:**" not in node.body, node.logical_id
            assert "**Level:**" not in node.body, node.logical_id
            outside_math = _strip_inline_math(node.body)
            bare = outside_math.replace("**", "")
            assert bare.count("*") < 2, (node.logical_id, outside_math)
            assert re.search(r"\s+[,;]", outside_math) is None, (node.logical_id, outside_math)


def test_load_seed_packs_rejects_missing_dir_and_manifest(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError, match="missing-pack"):
        load_seed_packs(tmp_path, ("missing-pack",))

    (tmp_path / "empty-dir").mkdir()
    with pytest.raises(
        FileNotFoundError, match=r"empty-dir.*manifest\.json|manifest\.json.*empty-dir"
    ):
        load_seed_packs(tmp_path, ("empty-dir",))


@pytest.mark.parametrize("bad_id", ["", ".", "..", "../escape", "nested/pack"])
def test_load_seed_packs_rejects_path_traversal(tmp_path: Path, bad_id: str) -> None:
    with pytest.raises(ValueError, match="invalid seed pack_id"):
        load_seed_packs(tmp_path, (bad_id,))


def test_load_seed_packs_rejects_manifest_mismatch_and_cycles(tmp_path: Path) -> None:
    _write_pack_fixture(tmp_path, "dir-a", _pack("other-id"))
    with pytest.raises(ValueError, match="does not match manifest pack_id"):
        load_seed_packs(tmp_path, ("dir-a",))

    _write_pack_fixture(tmp_path, "cyc-a", _pack("cyc-a", depends_on=("cyc-b",)))
    _write_pack_fixture(tmp_path, "cyc-b", _pack("cyc-b", depends_on=("cyc-a",)))
    with pytest.raises(ValueError, match="dependency cycle"):
        load_seed_packs(tmp_path, ("cyc-a",))

    edge_cyc = _pack(
        "edge-cyc",
        nodes=(_node("test:a"), _node("test:b")),
        edges=(_edge("test:a", "test:b"), _edge("test:b", "test:a")),
    )
    _write_pack_fixture(tmp_path, "edge-cyc", edge_cyc)
    with pytest.raises(ValueError, match="subarea_of cycle"):
        load_seed_packs(tmp_path, ("edge-cyc",))


def test_load_seed_packs_rejects_dangling_edge_and_duplicate_id(tmp_path: Path) -> None:
    dangling = _pack(
        "dangling",
        nodes=(_node("test:a"),),
        edges=(_edge("test:a", "test:missing"),),
    )
    _write_pack_fixture(tmp_path, "dangling", dangling)
    with pytest.raises(ValueError, match="dangling edge"):
        load_seed_packs(tmp_path, ("dangling",))

    _write_pack_fixture(tmp_path, "dup-a", _pack("dup-a", nodes=(_node("test:shared"),)))
    _write_pack_fixture(
        tmp_path,
        "dup-b",
        _pack("dup-b", depends_on=("dup-a",), nodes=(_node("test:shared"),)),
    )
    with pytest.raises(ValueError, match=r"dup-a.*dup-b|dup-b.*dup-a"):
        load_seed_packs(tmp_path, ("dup-b",))


def test_apply_seed_packs_empty_and_validation_before_submit() -> None:
    target = _FakeTarget()
    assert apply_seed_packs((), target) == ()
    assert target.submit_calls == 0

    parent = _pack("p", nodes=(_node("test:p"),))
    child = _pack(
        "c", depends_on=("p",), nodes=(_node("test:c"),), edges=(_edge("test:c", "test:p"),)
    )
    with pytest.raises(ValueError, match=r"c.*test:p"):
        apply_seed_packs((child, parent), target)
    assert target.submit_calls == 0

    dup_b = _pack("dup-b", nodes=(_node("test:p"),))
    with pytest.raises(ValueError, match=r"p.*dup-b"):
        apply_seed_packs((parent, dup_b), target)
    assert target.submit_calls == 0


def test_apply_seed_packs_deduplicates_edges_and_freezes_resolved() -> None:
    target = _FakeTarget()
    parent = _pack("p", nodes=(_node("test:p"), _node("test:c")))
    dup_edge = _edge("test:c", "test:p")
    pack_a = _pack("a", edges=(dup_edge, dup_edge))
    pack_b = _pack("b", edges=(dup_edge,))

    apply_seed_packs((parent, pack_a, pack_b), target)
    assert target.submitted_edges == [(dup_edge,)]

    def mutate_resolved(
        nodes: tuple[SeedNode, ...],
        edges: tuple[SeedEdge, ...],
        resolved: Mapping[LogicalId, Ref],
        call: int,
    ) -> SubmitResult:
        del edges
        with pytest.raises(TypeError):
            resolved[LogicalId("test:bad")] = Ref("ref:bad")  # type: ignore[index]
        return SubmitCommitted(
            tx_hash=f"{call:064x}",
            node_refs={node.logical_id: Ref(f"ref:{node.logical_id}") for node in nodes},
        )

    apply_seed_packs((_pack("ro", nodes=(_node("test:x"),)),), _FakeTarget(mutate_resolved))


def test_apply_seed_packs_submit_reject_and_omit() -> None:
    pack = _pack("err-pack", nodes=(_node("test:a"), _node("test:b")))

    def reject(
        nodes: tuple[SeedNode, ...],
        edges: tuple[SeedEdge, ...],
        resolved: Mapping[LogicalId, Ref],
        call: int,
    ) -> SubmitResult:
        del nodes, edges, resolved, call
        return SubmitRejected(code=7, reason="boom")

    def omit(
        nodes: tuple[SeedNode, ...],
        edges: tuple[SeedEdge, ...],
        resolved: Mapping[LogicalId, Ref],
        call: int,
    ) -> SubmitResult:
        del nodes, edges, resolved, call
        return SubmitCommitted(tx_hash="deadbeef", node_refs={})

    with pytest.raises(RuntimeError, match="err-pack"):
        apply_seed_packs((pack,), _FakeTarget(reject))
    with pytest.raises(RuntimeError, match=r"err-pack.*deadbeef"):
        apply_seed_packs((pack,), _FakeTarget(omit))


def test_apply_seed_packs_rejects_conflicting_node_refs() -> None:
    def conflict(
        nodes: tuple[SeedNode, ...],
        edges: tuple[SeedEdge, ...],
        resolved: Mapping[LogicalId, Ref],
        call: int,
    ) -> SubmitResult:
        del nodes, edges, resolved, call
        return SubmitCommitted(
            tx_hash="cafebabe",
            node_refs={
                LogicalId("test:a"): Ref("ref:a"),
                LogicalId("test:existing"): Ref("ref:different"),
            },
        )

    conflict_target = _FakeTarget(conflict)
    conflict_target.nodes[LogicalId("test:existing")] = Ref("ref:original")
    with pytest.raises(RuntimeError, match=r"conflicting ref.*err-pack.*cafebabe"):
        apply_seed_packs((_pack("err-pack", nodes=(_node("test:a"),)),), conflict_target)


def test_apply_seed_packs_partial_retry_skips_committed() -> None:
    retry_target = _FakeTarget()
    retry_target.nodes[LogicalId("test:a")] = Ref("ref:a")
    p_retry = _pack(
        "retry",
        nodes=(_node("test:a"), _node("test:b")),
        edges=(_edge("test:b", "test:a"),),
    )

    def fail_on_edge(
        nodes: tuple[SeedNode, ...],
        edges: tuple[SeedEdge, ...],
        resolved: Mapping[LogicalId, Ref],
        call: int,
    ) -> SubmitResult:
        del resolved
        if edges:
            return SubmitRejected(code=9, reason="edge retry")
        created = {node.logical_id: Ref(f"ref:{node.logical_id}") for node in nodes}
        retry_target.nodes.update(created)
        return SubmitCommitted(tx_hash=f"{call:064x}", node_refs=created)

    retry_target.hook = fail_on_edge
    with pytest.raises(RuntimeError, match="retry"):
        apply_seed_packs((p_retry,), retry_target)
    assert LogicalId("test:b") in retry_target.nodes

    retry_target.hook = None
    commits = apply_seed_packs((p_retry,), retry_target)
    assert len(commits) == 1
    assert retry_target.submitted_edges == [
        (_edge("test:b", "test:a"),),
        (_edge("test:b", "test:a"),),
    ]
    assert apply_seed_packs((p_retry,), retry_target) == ()


def test_arxiv_statement_pack_retains_license_and_attribution() -> None:
    pack = _PACKS_ROOT / "formal-conjectures-arxiv"
    assert (pack / "LICENSE").is_file()
    assert "per-paper license terms" in (pack / "NOTICE").read_text(encoding="utf-8")


def test_unified_license_matching_parity_across_loader_and_seed_gate() -> None:
    assert parse_spdx_terms("Apache-2.0 AND CC-BY-4.0") == ("Apache-2.0", "CC-BY-4.0")
    with pytest.raises(ValueError, match="malformed SPDX"):
        parse_spdx_terms("AND")

    assert license_allowed("Apache-2.0 AND CC-BY-4.0", {"Apache-2.0 AND CC-BY-4.0"}) is True
    assert license_allowed("Apache-2.0 AND CC-BY-4.0", {"Apache-2.0", "CC-BY-4.0"}) is True
    assert license_allowed("Apache-2.0 AND CC-BY-4.0", {"CC-BY-4.0 AND Apache-2.0"}) is True
    assert license_allowed("Apache-2.0 AND CC-BY-NC-SA-4.0", {"Apache-2.0"}) is False
    assert license_allowed("CC-BY-NC-SA-4.0", {"Apache-2.0"}) is False
    assert license_allowed("Apache-2.0 AND CC-BY-SA-4.0", {"Apache-2.0 AND CC-BY-4.0"}) is False
    assert license_allowed("MIT", {"MIT OR Apache-2.0"}) is False

    fc_arxiv = load_seed_packs(_PACKS_ROOT, ("formal-conjectures-arxiv",))
    check_seed_licenses(fc_arxiv, frozenset({"Apache-2.0 AND CC-BY-4.0"}))
    check_seed_licenses(fc_arxiv, ("Apache-2.0", "CC-BY-4.0"))

    selected_expr = select_seed_packs(
        _PACKS_ROOT,
        ("formal-conjectures-arxiv",),
        allowed_licenses={"Apache-2.0 AND CC-BY-4.0"},
    )
    selected_terms = select_seed_packs(
        _PACKS_ROOT,
        ("formal-conjectures-arxiv",),
        allowed_licenses={"Apache-2.0", "CC-BY-4.0"},
    )
    assert [p.manifest.pack_id for p in selected_expr] == ["formal-conjectures-arxiv"]
    assert [p.manifest.pack_id for p in selected_terms] == ["formal-conjectures-arxiv"]

    msc = load_seed_packs(_PACKS_ROOT, ("msc2020-l1",))
    with pytest.raises(ValueError, match=r"CC-BY-NC-SA-4\.0"):
        check_seed_licenses(msc, frozenset({"Apache-2.0"}))
    with pytest.raises(ValueError, match=r"Apache-2\.0 AND CC-BY-4\.0"):
        check_seed_licenses(fc_arxiv, frozenset({"Apache-2.0"}))
