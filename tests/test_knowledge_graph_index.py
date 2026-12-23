"""Regression tests for committed graph lookup, traversal and incremental updates."""

from dataclasses import replace
from datetime import UTC, datetime

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from discovery_net.indexing import IndexedArtifact, KnowledgeGraphIndex
from discovery_net.knowledge_graph import (
    Artifact,
    ArtifactRef,
    Contribution,
    ContributionKind,
    ContributionRelation,
    LeanRole,
    LeanSpec,
    RelationKind,
    SourceFile,
)
from discovery_net.node import ArtifactLedgerEntry, ArtifactLedgerSnapshot
from discovery_net.wire import artifact_ref, sign_artifact, sign_transaction

CHAIN_ID = "discovery-net-devnet"
PRIVATE_KEY = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
NOW = datetime(2026, 8, 26, 12, tzinfo=UTC)
TOOLCHAIN = "leanprover/lean4:v4.36.0"
CLAIM_SPEC = LeanSpec(
    toolchain=TOOLCHAIN, role=LeanRole.STATEMENT, entrypoint="Goal.lean", declaration="goal"
)
PROOF_SPEC = LeanSpec(
    toolchain=TOOLCHAIN, role=LeanRole.PROOF, entrypoint="Lemma.lean", declaration="lemmaQ"
)


def test_empty_index_has_no_artifacts() -> None:
    # The initial index represents the empty ledger before the first commit.
    index = KnowledgeGraphIndex()

    assert index.indexed_height == 0
    assert index.contributions() == ()
    assert index.relations() == ()


def test_empty_append_keeps_artifacts_but_empty_refresh_clears_them() -> None:
    index = KnowledgeGraphIndex()
    entry = _entry(_contribution(ContributionKind.CLAIM, "First"))
    index.refresh(_snapshot(1, entry))

    index.append(entries=(), height=2)
    assert index.indexed_height == 2
    assert _refs(index.artifacts()) == (_ref(entry),)

    index.refresh(_snapshot(3))
    assert index.indexed_height == 3
    assert index.artifacts() == ()
    assert index.contributions(ContributionKind.CLAIM) == ()


def test_refresh_preserves_canonical_provenance_without_copying_it() -> None:
    # The indexed view decodes the payload but keeps position and envelope on one ledger entry.
    contribution = _contribution(ContributionKind.CLAIM, "A finding")
    entry = _entry(contribution, height=3)
    reference = _ref(entry)
    index = KnowledgeGraphIndex()

    index.refresh(_snapshot(3, entry))

    indexed = index.get(reference)
    assert isinstance(indexed, IndexedArtifact)
    assert indexed.artifact == contribution
    assert indexed.ledger_entry is entry
    assert indexed.artifact_ref == reference
    assert indexed.ledger_entry.height == 3


def test_queries_filter_artifacts_by_kind_in_ledger_order() -> None:
    # Kind sentinels provide direct lookup while preserving consensus order.
    area = _entry(_contribution(ContributionKind.MATHEMATICAL_AREA, "Number theory"))
    problem = _entry(
        _contribution(ContributionKind.CLAIM, "A problem"),
        transaction_index=1,
    )
    proof = _entry(
        _contribution(ContributionKind.PROOF, "A proof"),
        transaction_index=2,
    )
    relation = _entry(
        ContributionRelation(
            from_contribution=_ref(proof),
            to_contribution=_ref(problem),
            kind=RelationKind.ABOUT,
            created_at=NOW,
        ),
        transaction_index=3,
    )
    index = KnowledgeGraphIndex()

    index.refresh(_snapshot(1, area, problem, proof, relation))

    assert _refs(index.contributions()) == (
        _ref(area),
        _ref(problem),
        _ref(proof),
    )
    assert _refs(index.contributions(ContributionKind.PROOF)) == (_ref(proof),)
    assert _refs(index.relations(RelationKind.ABOUT)) == (_ref(relation),)


def test_directed_queries_share_one_incident_adjacency_map() -> None:
    # One stored edge supports forward and reverse navigation without an inverse edge.
    problem = _entry(_contribution(ContributionKind.CLAIM, "A problem"))
    problem_ref = _ref(problem)
    reply = _entry(
        _contribution(ContributionKind.DISCUSSION, "A reply"),
        transaction_index=1,
    )
    reply_ref = _ref(reply)
    replies_to = _entry(
        ContributionRelation(
            from_contribution=reply_ref,
            to_contribution=problem_ref,
            kind=RelationKind.REPLIES_TO,
            created_at=NOW,
        ),
        transaction_index=2,
    )
    proof = _entry(
        _contribution(ContributionKind.PROOF, "A proof"),
        transaction_index=3,
    )
    proof_ref = _ref(proof)
    relation = _entry(
        ContributionRelation(
            from_contribution=proof_ref,
            to_contribution=problem_ref,
            kind=RelationKind.ABOUT,
            created_at=NOW,
        ),
        transaction_index=4,
    )
    index = KnowledgeGraphIndex()
    index.refresh(_snapshot(1, problem, reply, replies_to, proof, relation))

    assert _refs(index.incoming_relations(problem_ref, RelationKind.REPLIES_TO)) == (
        _ref(replies_to),
    )
    assert _refs(index.incoming_relations(problem_ref, RelationKind.ABOUT)) == (_ref(relation),)
    assert _refs(index.outgoing_relations(reply_ref)) == (_ref(replies_to),)
    assert _refs(index.outgoing_relations(proof_ref, RelationKind.ABOUT)) == (_ref(relation),)
    assert index.outgoing_relations(problem_ref) == ()
    assert index.incoming_relations(proof_ref) == ()


def test_refresh_replaces_the_projection_with_the_latest_snapshot() -> None:
    # Rebuilding is deterministic and removes data absent from the supplied committed snapshot.
    first = _entry(_contribution(ContributionKind.CLAIM, "First"))
    second = _entry(_contribution(ContributionKind.CLAIM, "Second"), height=2)
    index = KnowledgeGraphIndex()
    index.refresh(_snapshot(1, first))

    index.refresh(_snapshot(2, second))

    assert index.indexed_height == 2
    assert index.get(_ref(first)) is None
    assert _refs(index.contributions()) == (_ref(second),)


def test_lean_proof_and_signed_relation_share_traversal_but_keep_their_origins() -> None:
    goal = _entry(_formal(ContributionKind.CLAIM, CLAIM_SPEC))
    premise_spec = replace(CLAIM_SPEC, entrypoint="Premise.lean", declaration="premise")
    premise = _entry(_formal(ContributionKind.CLAIM, premise_spec), transaction_index=1)
    conditional = replace(PROOF_SPEC, target=_ref(goal), assumptions=(_ref(premise),))
    proof = _entry(_formal(ContributionKind.PROOF, conditional), height=2)
    informal = _entry(_contribution(ContributionKind.PROOF, "Informal"), transaction_index=2)
    relation = _entry(
        ContributionRelation(
            from_contribution=_ref(informal),
            to_contribution=_ref(goal),
            kind=RelationKind.PROVES,
            created_at=NOW,
        ),
        transaction_index=3,
    )
    index = KnowledgeGraphIndex()
    index.refresh(_snapshot(1, goal, premise, informal, relation))
    index.append(entries=(proof,), height=2)

    proves, assumes = index.outgoing_links(_ref(proof))
    assert proves.kind is RelationKind.PROVES
    assert proves.origin is index.get(_ref(proof))
    assert assumes.kind is RelationKind.ASSUMES
    assert index.incoming_links(_ref(premise)) == (assumes,)
    signed, derived = index.incoming_links(_ref(goal))
    assert signed.origin is index.get(_ref(relation))
    assert derived == proves
    assert _refs(index.incoming_relations(_ref(goal))) == (_ref(relation),)
    assert index.outgoing_relations(_ref(proof)) == ()


def test_refutation_resolves_forward_dependencies_on_refresh_and_append() -> None:
    context = _formal(
        ContributionKind.DEFINITION,
        LeanSpec(toolchain=TOOLCHAIN, role=LeanRole.CONTEXT, entrypoint="Defs.lean"),
    )
    proof = _formal(ContributionKind.PROOF, PROOF_SPEC)
    claim = _entry(_formal(ContributionKind.CLAIM, CLAIM_SPEC))
    context_ref, proof_ref = _ref(_entry(context)), _ref(_entry(proof))
    refutation = LeanSpec(
        toolchain=TOOLCHAIN,
        role=LeanRole.REFUTATION,
        entrypoint="Refute.lean",
        declaration="refute",
        target=_ref(claim),
        dependencies=tuple(sorted((context_ref, proof_ref))),
    )
    batch = _entry(_formal(ContributionKind.COUNTEREXAMPLE, refutation), context, proof, height=2)
    appended = KnowledgeGraphIndex()
    appended.refresh(_snapshot(1, claim))
    appended.append(entries=(batch,), height=2)
    rebuilt = KnowledgeGraphIndex()
    rebuilt.refresh(_snapshot(2, claim, batch))

    links = appended.outgoing_links(_ref(batch))
    assert links == rebuilt.outgoing_links(_ref(batch))
    assert len(links) == 3
    assert {link.to_contribution: link.kind for link in links} == {
        _ref(claim): RelationKind.REFUTES,
        context_ref: RelationKind.USES_CONTEXT,
        proof_ref: "depends_on",
    }
    for link in links:
        assert appended.incoming_links(link.to_contribution) == (link,)
    assert appended.outgoing_links(proof_ref) == ()
    assert appended.relations() == ()


def test_refresh_expands_every_artifact_in_one_atomic_transaction() -> None:
    # The ledger stores one transaction while the graph exposes each signed artifact normally.
    contribution_envelope = sign_artifact(
        chain_id=CHAIN_ID,
        artifact=_contribution(ContributionKind.CLAIM, "A finding"),
        private_key=PRIVATE_KEY,
    )
    target = _entry(_contribution(ContributionKind.MATHEMATICAL_AREA, "An area"))
    target_envelope = target.transaction.envelopes[0]
    relation_envelope = sign_artifact(
        chain_id=CHAIN_ID,
        artifact=ContributionRelation(
            from_contribution=artifact_ref(contribution_envelope),
            to_contribution=_ref(target),
            kind=RelationKind.ABOUT,
            created_at=NOW,
        ),
        private_key=PRIVATE_KEY,
    )
    entry = ArtifactLedgerEntry(
        transaction=sign_transaction(
            envelopes=(contribution_envelope, relation_envelope, target_envelope),
            private_key=PRIVATE_KEY,
        ),
        height=1,
        transaction_index=0,
    )
    index = KnowledgeGraphIndex()

    index.refresh(_snapshot(1, entry))

    contribution = index.get(artifact_ref(contribution_envelope))
    relation = index.get(artifact_ref(relation_envelope))
    assert isinstance(contribution, IndexedArtifact)
    assert isinstance(relation, IndexedArtifact)
    assert contribution.artifact_index == 0
    assert relation.artifact_index == 1


def test_append_extends_the_index_without_rebuilding_committed_history() -> None:
    # Incremental updates preserve existing objects while adding later ledger entries.
    first = _entry(_contribution(ContributionKind.CLAIM, "First"))
    second = _entry(_contribution(ContributionKind.CLAIM, "Second"), height=2)
    index = KnowledgeGraphIndex()
    index.append(entries=(first,), height=1)
    indexed_first = index.get(_ref(first))

    index.append(entries=(second,), height=2)

    assert index.indexed_height == 2
    assert index.get(_ref(first)) is indexed_first
    assert _refs(index.contributions()) == (_ref(first), _ref(second))
    assert _refs(index.artifacts()) == (_ref(first), _ref(second))


def test_failed_append_leaves_the_previous_projection_intact() -> None:
    # A late duplicate must not expose earlier artifacts from the failed batch.
    first = _entry(_contribution(ContributionKind.CLAIM, "First"))
    second = _entry(_contribution(ContributionKind.CLAIM, "Second"), height=2)
    duplicate = ArtifactLedgerEntry(
        transaction=first.transaction,
        height=2,
        transaction_index=1,
    )
    index = KnowledgeGraphIndex()
    index.append(entries=(first,), height=1)

    with pytest.raises(ValueError, match="duplicate artifacts"):
        index.append(entries=(second, duplicate), height=2)

    assert index.indexed_height == 1
    assert _refs(index.artifacts()) == (_ref(first),)
    assert _refs(index.contributions(ContributionKind.CLAIM)) == (_ref(first),)


def test_failed_refresh_leaves_the_previous_projection_intact() -> None:
    # A complete state is swapped in only after every snapshot entry has been decoded and indexed.
    first = _entry(_contribution(ContributionKind.CLAIM, "First"))
    index = KnowledgeGraphIndex()
    index.refresh(_snapshot(1, first))

    with pytest.raises(ValueError, match="duplicate artifacts"):
        index.refresh(_snapshot(2, first, first))

    assert index.indexed_height == 1
    assert _refs(index.contributions()) == (_ref(first),)


def test_query_kind_arguments_are_typed() -> None:
    # Invalid enum families fail clearly instead of silently returning an empty result.
    index = KnowledgeGraphIndex()

    with pytest.raises(TypeError, match="ContributionKind"):
        index.contributions(RelationKind.ABOUT)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="RelationKind"):
        index.relations(ContributionKind.CLAIM)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="RelationKind"):
        index.incoming_relations(ArtifactRef("missing"), ContributionKind.CLAIM)  # type: ignore[arg-type]


def _contribution(
    kind: ContributionKind,
    title: str,
) -> Contribution:
    return Contribution(
        kind=kind,
        title=title,
        body=f"Body for {title}",
        created_at=NOW,
    )


def _formal(kind: ContributionKind, spec: LeanSpec) -> Contribution:
    return Contribution(
        kind=kind,
        title=spec.entrypoint,
        body="",
        created_at=NOW,
        lean=spec,
        files=(SourceFile(path=spec.entrypoint, content="-- Index fixture"),),
    )


def _entry(
    *artifacts: Artifact,
    height: int = 1,
    transaction_index: int = 0,
) -> ArtifactLedgerEntry:
    envelopes = tuple(
        sign_artifact(chain_id=CHAIN_ID, artifact=artifact, private_key=PRIVATE_KEY)
        for artifact in artifacts
    )
    return ArtifactLedgerEntry(
        transaction=sign_transaction(envelopes=envelopes, private_key=PRIVATE_KEY),
        height=height,
        transaction_index=transaction_index,
    )


def _snapshot(height: int, *entries: ArtifactLedgerEntry) -> ArtifactLedgerSnapshot:
    return ArtifactLedgerSnapshot(height=height, entries=entries)


def _refs(indexed: tuple[IndexedArtifact, ...]) -> tuple[ArtifactRef, ...]:
    return tuple(value.artifact_ref for value in indexed)


def _ref(entry: ArtifactLedgerEntry) -> ArtifactRef:
    return artifact_ref(entry.transaction.envelopes[0])
