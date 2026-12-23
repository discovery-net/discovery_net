"""Round-trip one signed proof through both public contribution readers."""

import json
from datetime import UTC, datetime
from threading import Thread
from urllib.request import urlopen

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from discovery_net.entrypoints.graphql import GraphQLQueryExecutor
from discovery_net.indexing import KnowledgeGraphIndex
from discovery_net.inspector import InspectorService
from discovery_net.inspector.models import InspectorKnowledgeGraph, NodeObservation
from discovery_net.inspector.seed import SeedArtifactLedgerReader, SeedNodeObservationSource
from discovery_net.inspector.server import InspectorServer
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
from discovery_net.query import KnowledgeGraphQueries
from discovery_net.wire import SignedEnvelope, artifact_ref, sign_artifact, sign_transaction

CHAIN_ID = "discovery-net-devnet"
NOW = datetime(2026, 8, 26, 18, tzinfo=UTC)
TOOLCHAIN = "leanprover/lean4:v4.36.0"
PROOF = "import Example.Premise\ntheorem proofOfOne : n = 1 := premise\n"
NOTES = "One assumption → one conclusion.\n"


def _signed_graph() -> tuple[ArtifactLedgerSnapshot, dict[str, ArtifactRef]]:
    signer = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    envelopes: list[SignedEnvelope] = []
    refs: dict[str, ArtifactRef] = {}

    def add(name: str, artifact: Artifact) -> None:
        envelope = sign_artifact(chain_id=CHAIN_ID, artifact=artifact, private_key=signer)
        envelopes.append(envelope)
        refs[name] = artifact_ref(envelope)

    def formal(
        name: str,
        kind: ContributionKind,
        source: str,
        spec: LeanSpec,
        *extra_files: SourceFile,
    ) -> None:
        add(
            name,
            Contribution(
                kind=kind,
                title=name.title(),
                body="",
                files=(SourceFile(path=spec.entrypoint, content=source), *extra_files),
                lean=spec,
                created_at=NOW,
            ),
        )

    add(
        "plain",
        Contribution(
            kind=ContributionKind.PROOF,
            title="Informal proof",
            body="Plain text",
            created_at=NOW,
        ),
    )
    formal(
        "context",
        ContributionKind.DEFINITION,
        "def n : Nat := 1\n",
        LeanSpec(toolchain=TOOLCHAIN, role=LeanRole.CONTEXT, entrypoint="Example/Defs.lean"),
    )
    for name, declaration in (("target", "claim"), ("assumption", "premise")):
        formal(
            name,
            ContributionKind.CLAIM,
            f"import Example.Defs\ntheorem {declaration} : n = 1 := by sorry\n",
            LeanSpec(
                toolchain=TOOLCHAIN,
                role=LeanRole.STATEMENT,
                entrypoint=f"Example/{declaration.title()}.lean",
                declaration=declaration,
                dependencies=(refs["context"],),
            ),
        )
    formal(
        "proof",
        ContributionKind.PROOF,
        PROOF,
        LeanSpec(
            toolchain=TOOLCHAIN,
            role=LeanRole.PROOF,
            entrypoint="Example/Proof.lean",
            declaration="proofOfOne",
            target=refs["target"],
            dependencies=(refs["context"],),
            assumptions=(refs["assumption"],),
        ),
        SourceFile(path="Notes.txt", content=NOTES),
    )
    add(
        "relation",
        ContributionRelation(
            from_contribution=refs["proof"],
            to_contribution=refs["plain"],
            kind=RelationKind.FORMALIZES,
            created_at=NOW,
        ),
    )
    transaction = sign_transaction(envelopes=tuple(envelopes), private_key=signer)
    entry = ArtifactLedgerEntry(transaction=transaction, height=1, transaction_index=0)
    return ArtifactLedgerSnapshot(height=1, entries=(entry,)), refs


def _inspector(snapshot: ArtifactLedgerSnapshot) -> InspectorService:
    observation = NodeObservation(
        node_id="a" * 40,
        moniker="test-node",
        chain_id=CHAIN_ID,
        version="0.40.0",
        latest_height=snapshot.height,
        application_height=snapshot.height,
        latest_block_time=NOW,
        catching_up=False,
        validator_power=1,
        mempool_transactions=0,
        consensus_round=0,
        consensus_step="commit",
        peers=(),
    )
    return InspectorService(
        node_source=SeedNodeObservationSource(observation=observation),
        ledger_reader=SeedArtifactLedgerReader(snapshot=snapshot),
    )


def _proof_fields(refs: dict[str, ArtifactRef], role: str) -> dict[str, object]:
    return {
        "body": "",
        "files": [
            {"path": "Example/Proof.lean", "content": PROOF},
            {"path": "Notes.txt", "content": NOTES},
        ],
        "lean": {
            "toolchain": TOOLCHAIN,
            "role": role,
            "entrypoint": "Example/Proof.lean",
            "declaration": "proofOfOne",
            "target": refs["target"],
            "dependencies": [refs["context"]],
            "assumptions": [refs["assumption"]],
        },
    }


def test_graphql_projects_signed_files_and_lean_links_separately_from_relations() -> None:
    snapshot, refs = _signed_graph()
    index = KnowledgeGraphIndex()
    index.refresh(snapshot)
    graphql = GraphQLQueryExecutor(queries=KnowledgeGraphQueries(index=index))
    result = graphql.execute(
        """
        query Read($proof: ID!, $plain: ID!, $context: ID!) {
          proof: artifact(ref: $proof) {
            ... on Contribution {
              body
              files { path content }
              lean { toolchain role entrypoint declaration target dependencies assumptions }
              outgoingRelations { artifactRef toContributionRef }
            }
          }
          plain: artifact(ref: $plain) {
            ... on Contribution { body files { path } lean { role } }
          }
          context: artifact(ref: $context) {
            ... on Contribution { lean { declaration target assumptions dependencies } }
          }
        }
        """,
        variables={"proof": refs["proof"], "plain": refs["plain"], "context": refs["context"]},
    )
    assert result.errors == ()
    assert result.data == {
        "proof": {
            **_proof_fields(refs, "PROOF"),
            "outgoingRelations": [
                {"artifactRef": refs["relation"], "toContributionRef": refs["plain"]}
            ],
        },
        "plain": {"body": "Plain text", "files": [], "lean": None},
        "context": {
            "lean": {"declaration": None, "target": None, "assumptions": [], "dependencies": []}
        },
    }


def test_inspector_serves_signed_files_and_full_lean_spec_only_on_detail_requests() -> None:
    snapshot, refs = _signed_graph()
    with InspectorServer(
        service=_inspector(snapshot), listen_host="127.0.0.1", listen_port=0
    ) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            base = f"http://{server.listen_host}:{server.listen_port}/api"
            with urlopen(f"{base}/contributions/{refs['proof']}", timeout=2) as response:
                proof = json.load(response)
            with urlopen(f"{base}/contributions/{refs['plain']}", timeout=2) as response:
                plain = json.load(response)
            with urlopen(f"{base}/graph", timeout=2) as response:
                graph = json.load(response)
            with urlopen(f"{base}/feed", timeout=2) as response:
                feed = json.load(response)
        finally:
            server.shutdown()
            thread.join(timeout=2)

    assert proof["artifact_ref"] == refs["proof"]
    assert {key: proof[key] for key in ("body", "files", "lean")} == _proof_fields(refs, "proof")
    assert plain["body"] == "Plain text"
    assert plain["files"] == [] and plain["lean"] is None
    assert [edge["artifact_ref"] for edge in graph["relations"]] == [refs["relation"]]
    roles = {item["artifact_ref"]: item["lean_role"] for item in graph["contributions"]}
    assert roles == {
        refs["plain"]: None,
        refs["context"]: "context",
        refs["target"]: "statement",
        refs["assumption"]: "statement",
        refs["proof"]: "proof",
    }
    for item in [*graph["contributions"], *feed["transactions"][0]["contributions"]]:
        assert "files" not in item and "lean" not in item


def test_inspector_graph_update_includes_both_links_declared_by_a_new_proof() -> None:
    snapshot, refs = _signed_graph()
    source = SourceFile(
        path="Reuse.lean", content="import Example.Proof\ntheorem reuse : n = 1 := proofOfOne\n"
    )
    proof = Contribution(
        kind=ContributionKind.PROOF,
        title="Reuse the earlier proof",
        body="",
        created_at=NOW,
        files=(source,),
        lean=LeanSpec(
            toolchain=TOOLCHAIN,
            role=LeanRole.PROOF,
            entrypoint=source.path,
            declaration="reuse",
            target=refs["target"],
            dependencies=(refs["proof"],),
        ),
    )
    signer = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    envelope = sign_artifact(chain_id=CHAIN_ID, artifact=proof, private_key=signer)
    transaction = sign_transaction(envelopes=(envelope,), private_key=signer)
    entry = ArtifactLedgerEntry(transaction=transaction, height=2, transaction_index=0)
    service = _inspector(ArtifactLedgerSnapshot(height=2, entries=(*snapshot.entries, entry)))

    update = service.knowledge_graph(after_height=snapshot.height)
    (summary,) = InspectorKnowledgeGraph.model_validate_json(update.model_dump_json()).contributions
    assert summary == service.knowledge_graph().contributions[-1]
    assert [(link.kind, link.to_contribution) for link in summary.lean_links] == [
        ("proves", refs["target"]),
        ("depends_on", refs["proof"]),
    ]
    assert all(link.origin_ref == artifact_ref(envelope) for link in summary.lean_links)
    assert update.relations == ()
    assert service.feed_page().transactions[0].relations == ()
