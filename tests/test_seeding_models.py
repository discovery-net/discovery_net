"""Tests for draft seeding models, invariants, exhaustiveness, and target protocol."""

from collections.abc import Mapping
from typing import assert_never

import pytest
from pydantic import ValidationError

from discovery_net.seeding import (
    ExistingArtifacts,
    LogicalId,
    Ref,
    SeedEdge,
    SeedManifest,
    SeedNode,
    SeedPack,
    SeedTarget,
    SubmitCommitted,
    SubmitRejected,
    SubmitResult,
)


def _manifest(*, depends_on: tuple[str, ...] = ()) -> SeedManifest:
    return SeedManifest(
        schema_version=1,
        pack_id="msc2020-l2",
        license="CC-BY-NC-SA-4.0",
        depends_on=depends_on,
    )


def _node(logical_id: str, title: str = "Graph theory") -> SeedNode:
    return SeedNode(
        logical_id=LogicalId(logical_id),
        title=title,
        body="Source: MSC2020.",
    )


def _edge(from_id: str, to_id: str) -> SeedEdge:
    return SeedEdge(
        from_id=LogicalId(from_id),
        to_id=LogicalId(to_id),
    )


class _FakeTarget:
    def resolve_existing(self, pack: SeedPack) -> ExistingArtifacts:
        del pack
        return ExistingArtifacts(
            nodes={LogicalId("msc2020:05-XX"): Ref("ref-root")},
            edges=frozenset(),
        )

    def submit(
        self,
        nodes: tuple[SeedNode, ...],
        edges: tuple[SeedEdge, ...],
        *,
        resolved: Mapping[LogicalId, Ref],
    ) -> SubmitResult:
        del edges, resolved
        return SubmitCommitted(
            tx_hash="ab" * 32,
            node_refs={node.logical_id: Ref(f"ref-{node.logical_id}") for node in nodes},
        )


def test_seed_pack_exposes_fields() -> None:
    manifest = _manifest(depends_on=("msc2020-l1",))
    node = _node("msc2020:05Cxx")
    edge = _edge("msc2020:05Cxx", "msc2020:05-XX")
    pack = SeedPack(manifest=manifest, nodes=(node,), edges=(edge,))

    assert pack.manifest.schema_version == 1
    assert pack.manifest.pack_id == "msc2020-l2"
    assert pack.manifest.license == "CC-BY-NC-SA-4.0"
    assert pack.manifest.depends_on == ("msc2020-l1",)
    assert node.title == "Graph theory"
    assert node.body == "Source: MSC2020."
    assert edge.from_id == LogicalId("msc2020:05Cxx")
    assert edge.to_id == LogicalId("msc2020:05-XX")


def test_manifest_node_and_edge_invariants() -> None:
    with pytest.raises(ValidationError, match="depend on itself"):
        _manifest(depends_on=("msc2020-l2",))
    with pytest.raises(ValidationError, match="duplicate"):
        _manifest(depends_on=("msc2020-l1", "msc2020-l1"))
    with pytest.raises(ValidationError):
        SeedManifest(schema_version=1, pack_id="p", license="   ")
    with pytest.raises(ValidationError):
        SeedManifest.model_validate({**_manifest().model_dump(), "unexpected": True})
    with pytest.raises(ValidationError):
        _node("missing-colon")
    with pytest.raises(ValidationError):
        _node(" :code")
    with pytest.raises(ValidationError, match="distinct nodes"):
        _edge("msc2020:05-XX", "msc2020:05-XX")


def test_submit_result_exhaustiveness_and_strict_int() -> None:
    results: tuple[SubmitResult, ...] = (
        SubmitCommitted(
            tx_hash="cd" * 32,
            node_refs={LogicalId("msc2020:05Cxx"): Ref("ref-1")},
        ),
        SubmitRejected(code=4, reason="duplicate"),
    )
    labels: list[str] = []
    for result in results:
        match result:
            case SubmitCommitted(tx_hash=tx_hash, node_refs=node_refs):
                labels.append(f"ok:{tx_hash[:2]}:{len(node_refs)}")
            case SubmitRejected(code=code, reason=reason):
                labels.append(f"rej:{code}:{reason}")
            case unreachable:
                assert_never(unreachable)
    assert labels == ["ok:cd:1", "rej:4:duplicate"]

    with pytest.raises(ValidationError):
        SubmitRejected(code=True, reason="bad")


def test_seed_target_protocol_and_deep_immutability() -> None:
    target: SeedTarget = _FakeTarget()
    pack = SeedPack(manifest=_manifest(), nodes=(_node("msc2020:05Cxx"),), edges=())
    existing = target.resolve_existing(pack)
    assert existing.edges == frozenset()
    assert existing.nodes[LogicalId("msc2020:05-XX")] == Ref("ref-root")

    result = target.submit(pack.nodes, pack.edges, resolved=existing.nodes)
    assert isinstance(result, SubmitCommitted)
    with pytest.raises(TypeError):
        existing.nodes[LogicalId("msc2020:01-XX")] = Ref("mutate")  # type: ignore[index]
    with pytest.raises(TypeError):
        result.node_refs[LogicalId("msc2020:01-XX")] = Ref("mutate")  # type: ignore[index]
