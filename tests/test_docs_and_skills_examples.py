from __future__ import annotations

import json
import re
import shlex
from datetime import UTC, datetime
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from discovery_net.entrypoints.cli import _argument_parser
from discovery_net.entrypoints.graphql import GraphQLQueryExecutor
from discovery_net.indexing import KnowledgeGraphIndex
from discovery_net.knowledge_graph import Contribution, ContributionKind, RelationKind
from discovery_net.node import ArtifactLedgerEntry, ArtifactLedgerSnapshot
from discovery_net.query import KnowledgeGraphQueries
from discovery_net.wire import artifact_ref, sign_artifact, sign_transaction

_REPO_ROOT = Path(__file__).resolve().parents[1]
_DOC_PATHS = (
    _REPO_ROOT / ".agents" / "skills" / "discovery-net" / "SKILL.md",
    _REPO_ROOT / ".agents" / "skills" / "discovery-net" / "references" / "graph-model.md",
    _REPO_ROOT / ".agents" / "skills" / "discovery-net" / "references" / "graphql.md",
    _REPO_ROOT / ".agents" / "skills" / "discovery-net" / "references" / "submissions.md",
    _REPO_ROOT / ".agents" / "skills" / "math-tool-lean" / "SKILL.md",
    _REPO_ROOT / "deploy" / "gcp" / "single-node" / "README.md",
)
_BASH_BLOCK_RE = re.compile(r"```bash\n(.*?)```", re.DOTALL)
_PLACEHOLDER_REF_RE = re.compile(r"bafk\.\.\.[a-z0-9_-]*")
_RETIRED_TOKENS = (
    "problem_statement",
    "PROBLEM_STATEMENT",
    "proof_attempt",
    "PROOF_ATTEMPT",
    "depends_on",
    "DEPENDS_ON",
    "review_assignment",
    "REVIEW_ASSIGNMENT",
    "has_application_in",
    "HAS_APPLICATION_IN",
    "duplicate_of",
    "DUPLICATE_OF",
    "variant_of",
    "VARIANT_OF",
    "CONTRADICTS",
    "ENDORSES",
    "SUPERSEDES",
    "REPRODUCES",
    "OBJECTION",
    "ERRATUM",
    "RETRACTION",
    "REPRODUCTION",
    "FORMALIZATION",
    "FINDING",
)


def _sample_ref_and_queries() -> tuple[str, KnowledgeGraphQueries]:
    key = Ed25519PrivateKey.generate()
    envelope = sign_artifact(
        chain_id="docs-check",
        private_key=key,
        artifact=Contribution(
            kind=ContributionKind.CLAIM,
            title="Riemann example claim",
            body="Sample claim for validating documented queries.",
            created_at=datetime(2026, 12, 16, tzinfo=UTC),
        ),
    )
    transaction = sign_transaction(envelopes=(envelope,), private_key=key)
    index = KnowledgeGraphIndex()
    index.refresh(
        ArtifactLedgerSnapshot(
            height=1,
            entries=(ArtifactLedgerEntry(height=1, transaction_index=0, transaction=transaction),),
        )
    )
    return str(artifact_ref(envelope)), KnowledgeGraphQueries(index=index)


def _extract_cli_invocations(markdown: str) -> list[list[str]]:
    invocations: list[list[str]] = []
    for block in _BASH_BLOCK_RE.findall(markdown):
        joined = re.sub(r"\\\n\s*", " ", block).strip()
        if not joined.startswith("discovery-net "):
            continue
        tokens = shlex.split(joined)
        if tokens and tokens[0] == "discovery-net":
            invocations.append(tokens[1:])
    return invocations


def _substitute_placeholder_refs(tokens: list[str], sample_ref: str) -> list[str]:
    return [_PLACEHOLDER_REF_RE.sub(sample_ref, token) for token in tokens]


def test_retained_skills_and_runbook_omit_retired_enum_names() -> None:
    retired_pattern = re.compile(r"\b(?:" + "|".join(_RETIRED_TOKENS) + r")\b")
    for path in _DOC_PATHS:
        content = path.read_text(encoding="utf-8")
        matches = retired_pattern.findall(content)
        assert not matches, f"{path.relative_to(_REPO_ROOT)} contains retired tokens: {matches}"


def test_graph_model_reference_documents_every_live_enum_value() -> None:
    graph_model = (
        _REPO_ROOT / ".agents" / "skills" / "discovery-net" / "references" / "graph-model.md"
    ).read_text(encoding="utf-8")
    for contribution_kind in ContributionKind:
        assert f"`{contribution_kind.value}`" in graph_model
    for relation_kind in RelationKind:
        assert f"`{relation_kind.value}`" in graph_model


def test_documented_cli_and_graphql_examples_validate_against_live_schema() -> None:
    sample_ref, queries = _sample_ref_and_queries()
    parser = _argument_parser()
    executor = GraphQLQueryExecutor(queries=queries)

    cli_count = 0
    graphql_count = 0
    for path in _DOC_PATHS:
        invocations = _extract_cli_invocations(path.read_text(encoding="utf-8"))
        for raw_tokens in invocations:
            tokens = _substitute_placeholder_refs(raw_tokens, sample_ref)
            # Replace placeholder angle-bracket refs such as <artifact_ref>.
            tokens = [sample_ref if token == "<artifact_ref>" else token for token in tokens]
            parsed = parser.parse_args(tokens)
            cli_count += 1
            if parsed.command == "graphql":
                variables = None
                if parsed.variables is not None:
                    decoded = json.loads(parsed.variables)
                    assert isinstance(decoded, dict)
                    variables = decoded
                result = executor.execute(
                    parsed.document,
                    variables=variables,
                    operation_name=parsed.operation_name,
                )
                assert result.succeeded, (
                    f"GraphQL example in {path.relative_to(_REPO_ROOT)} failed: {result.errors}"
                )
                graphql_count += 1

    assert cli_count >= 9
    assert graphql_count >= 4
