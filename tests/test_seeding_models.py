"""Tests for draft seeding models, invariants, exhaustiveness, and layer isolation."""

import ast
import sys
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import assert_never

import pytest

from discovery_net.seeding import (
    BatchCommitted,
    BatchLimits,
    BatchOutcome,
    BatchRejected,
    ExistingArtifacts,
    LogicalId,
    PackLicense,
    PackManifest,
    PackSource,
    PlanError,
    PlanResult,
    Ref,
    SeedBatch,
    SeedEdge,
    SeedNode,
    SeedPack,
    SeedPlan,
    SeedTarget,
)

_SHA256 = "0" * 64


def _manifest(*, depends_on: tuple[str, ...] = ()) -> PackManifest:
    return PackManifest(
        schema_version=1,
        pack_id="msc2020-l2",
        version="2020.1",
        created_at=datetime(2026, 1, 1, tzinfo=UTC),
        license=PackLicense(
            spdx_id="CC-BY-NC-SA-4.0",
            url="https://creativecommons.org/licenses/by-nc-sa/4.0/",
        ),
        source=PackSource(
            name="Mathematics Subject Classification 2020",
            url="https://msc2020.org/MSC_2020.csv",
            attribution="Mathematical Reviews (AMS) and zbMATH",
            sha256=_SHA256,
        ),
        depends_on=depends_on,
    )


def _node(logical_id: str, title: str = "Graph theory") -> SeedNode:
    return SeedNode(
        logical_id=LogicalId(logical_id),
        kind="mathematical_area",
        title=title,
        body="Source: MSC2020.",
    )


def _edge(from_id: str, to_id: str) -> SeedEdge:
    return SeedEdge(
        from_id=LogicalId(from_id),
        to_id=LogicalId(to_id),
        kind="subarea_of",
    )


class _FakeTarget:
    def __init__(self, chain_id: str) -> None:
        self._chain_id = chain_id

    @property
    def chain_id(self) -> str:
        return self._chain_id

    def resolve_existing(self, pack: SeedPack) -> ExistingArtifacts:
        del pack
        return ExistingArtifacts(
            nodes={LogicalId("msc2020:05-XX"): Ref("ref-root")},
            edges=frozenset(),
        )

    def submit_batch(
        self,
        batch: SeedBatch,
        *,
        manifest: PackManifest,
        resolved: Mapping[LogicalId, Ref],
    ) -> BatchOutcome:
        del manifest, resolved
        return BatchCommitted(
            tx_hash="ab" * 32,
            height=2,
            node_refs={node.logical_id: Ref(f"ref-{node.logical_id}") for node in batch.nodes},
        )


def test_pack_manifest_and_records_expose_fields() -> None:
    manifest = _manifest(depends_on=("msc2020-l1",))
    node = _node("msc2020:05Cxx")
    edge = _edge("msc2020:05Cxx", "msc2020:05-XX")
    pack = SeedPack(manifest=manifest, nodes=(node,), edges=(edge,))

    assert pack.manifest.schema_version == 1
    assert pack.manifest.pack_id == "msc2020-l2"
    assert pack.manifest.version == "2020.1"
    assert pack.manifest.created_at.tzinfo is UTC
    assert pack.manifest.license.spdx_id == "CC-BY-NC-SA-4.0"
    assert pack.manifest.license.url.startswith("https://")
    assert pack.manifest.source.name == "Mathematics Subject Classification 2020"
    assert pack.manifest.source.url.endswith("MSC_2020.csv")
    assert "zbMATH" in pack.manifest.source.attribution
    assert pack.manifest.source.sha256 == _SHA256
    assert pack.manifest.depends_on == ("msc2020-l1",)
    assert node.kind == "mathematical_area"
    assert node.title == "Graph theory"
    assert node.body == "Source: MSC2020."
    assert edge.from_id == LogicalId("msc2020:05Cxx")
    assert edge.to_id == LogicalId("msc2020:05-XX")
    assert edge.kind == "subarea_of"


def test_manifest_and_source_invariants() -> None:
    with pytest.raises(ValueError, match="64-character lowercase"):
        PackSource(name="src", url="https://example.org", attribution="attr", sha256="A" * 64)
    with pytest.raises(ValueError, match="timezone-aware"):
        PackManifest(
            schema_version=1,
            pack_id="p",
            version="1",
            created_at=datetime(2026, 1, 1),
            license=PackLicense(spdx_id="CC0-1.0", url="https://example.org"),
            source=PackSource(
                name="src", url="https://example.org", attribution="attr", sha256=_SHA256
            ),
        )
    with pytest.raises(ValueError, match="depend on itself"):
        _manifest(depends_on=("msc2020-l2",))
    with pytest.raises(ValueError, match="duplicate dependency"):
        _manifest(depends_on=("msc2020-l1", "msc2020-l1"))


def test_node_edge_and_batch_invariants() -> None:
    with pytest.raises(ValueError, match="<scheme>:<code>"):
        _node("missing-colon")
    with pytest.raises(ValueError, match="<scheme>:<code>"):
        _node(" :code")
    with pytest.raises(ValueError, match="distinct nodes"):
        _edge("msc2020:05-XX", "msc2020:05-XX")
    with pytest.raises(ValueError, match="at least one"):
        SeedBatch()
    with pytest.raises(ValueError, match=">= 1"):
        BatchLimits(max_artifacts=True, max_bytes=1024)
    limits = BatchLimits(max_artifacts=256, max_bytes=512 * 1024)
    assert limits.max_artifacts == 256
    assert limits.max_bytes == 512 * 1024


def test_plan_and_outcome_discriminated_unions() -> None:
    batch = SeedBatch(nodes=(_node("msc2020:05Cxx"),))
    results: tuple[PlanResult, ...] = (
        SeedPlan(batches=(batch,), skipped_nodes=1, skipped_edges=0),
        PlanError(kind="cycle_detected", detail="msc2020:05Cxx -> msc2020:05Cxx"),
    )
    summaries: list[str] = []
    for result in results:
        match result:
            case SeedPlan(batches=batches, skipped_nodes=sn, skipped_edges=se):
                summaries.append(f"plan:{len(batches)}:{sn}:{se}")
            case PlanError(kind=kind, detail=detail):
                summaries.append(f"err:{kind}:{detail}")
            case unreachable_result:
                assert_never(unreachable_result)
    assert summaries == ["plan:1:1:0", "err:cycle_detected:msc2020:05Cxx -> msc2020:05Cxx"]

    outcomes: tuple[BatchOutcome, ...] = (
        BatchCommitted(
            tx_hash="cd" * 32,
            height=3,
            node_refs={LogicalId("msc2020:05Cxx"): Ref("ref-1")},
        ),
        BatchRejected(code=4, reason="duplicate"),
    )
    labels: list[str] = []
    for outcome in outcomes:
        match outcome:
            case BatchCommitted(tx_hash=tx_hash, height=height, node_refs=node_refs):
                labels.append(f"ok:{tx_hash[:2]}:{height}:{len(node_refs)}")
            case BatchRejected(code=code, reason=reason):
                labels.append(f"rej:{code}:{reason}")
            case unreachable_outcome:
                assert_never(unreachable_outcome)
    assert labels == ["ok:cd:3:1", "rej:4:duplicate"]


def test_seed_target_protocol_and_deep_immutability() -> None:
    target: SeedTarget = _FakeTarget(chain_id="discovery-net-local")
    pack = SeedPack(manifest=_manifest(), nodes=(_node("msc2020:05Cxx"),), edges=())
    existing = target.resolve_existing(pack)
    assert target.chain_id == "discovery-net-local"
    assert existing.edges == frozenset()
    assert existing.nodes[LogicalId("msc2020:05-XX")] == Ref("ref-root")

    outcome = target.submit_batch(
        SeedBatch(nodes=pack.nodes),
        manifest=pack.manifest,
        resolved=existing.nodes,
    )
    assert isinstance(outcome, BatchCommitted)
    with pytest.raises(TypeError):
        existing.nodes[LogicalId("msc2020:01-XX")] = Ref("mutate")  # type: ignore[index]
    with pytest.raises(TypeError):
        outcome.node_refs[LogicalId("msc2020:01-XX")] = Ref("mutate")  # type: ignore[index]


def test_bool_guard_on_rejected_code_and_height() -> None:
    with pytest.raises(ValueError, match="not bool"):
        BatchRejected(code=True, reason="bad")
    with pytest.raises(ValueError, match=">= 1"):
        BatchCommitted(tx_hash="aa" * 32, height=False, node_refs={})
    with pytest.raises(ValueError, match=">= 0"):
        SeedPlan(batches=(), skipped_nodes=-1)


def test_seeding_package_is_stdlib_only() -> None:
    package_dir = Path("src/discovery_net/seeding")
    trees = [
        ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for path in sorted(package_dir.glob("*.py"))
    ]
    imported = [
        alias.name
        for tree in trees
        for node in ast.walk(tree)
        if isinstance(node, ast.Import)
        for alias in node.names
    ] + [
        node.module
        for tree in trees
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom) and node.module is not None
    ]
    for module_name in imported:
        root = module_name.split(".", 1)[0]
        assert root in sys.stdlib_module_names or module_name.startswith("discovery_net.seeding.")
