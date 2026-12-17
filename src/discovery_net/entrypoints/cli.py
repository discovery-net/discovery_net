# Provides the command-line interface to a local Discovery Net node.

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from pydantic import BaseModel, ConfigDict

from discovery_net.entrypoints.graphql import GraphQLQueryExecutor
from discovery_net.indexing import IndexedArtifact, KnowledgeGraphIndex
from discovery_net.inspector.sqlite_ledger_reader import SQLiteArtifactLedgerReader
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
from discovery_net.node import ArtifactLedgerSnapshot
from discovery_net.query import KnowledgeGraphQueries
from discovery_net.submission import (
    ArtifactSubmitter,
    IncomingRelation,
    OutgoingRelation,
    SubmissionError,
)
from discovery_net.verification import (
    CachedVerificationResult,
    CachedVerificationStatus,
    CachedVerificationView,
    LeanVerifier,
    VerificationResult,
    VerificationStatus,
)
from discovery_net.wire import PayloadType, parse_artifact_ref

_DEFAULT_COMETBFT_RPC_URL = "http://127.0.0.1:26657"


class _SubmissionOutput(BaseModel):
    model_config = ConfigDict(frozen=True)

    artifact_refs: tuple[ArtifactRef, ...]
    transaction_hash: str
    check_tx_code: int
    accepted_for_broadcast: bool


class _ArtifactOutput(BaseModel):
    model_config = ConfigDict(frozen=True)

    artifact_ref: ArtifactRef
    payload_type: PayloadType
    artifact: Contribution | ContributionRelation
    chain_id: str
    signer_public_key: str
    signature: str
    height: int
    transaction_index: int

    @classmethod
    def from_indexed(cls, indexed: IndexedArtifact) -> _ArtifactOutput:
        entry = indexed.ledger_entry
        envelope = indexed.envelope
        return cls(
            artifact_ref=indexed.artifact_ref,
            payload_type=envelope.payload_type,
            artifact=indexed.artifact,
            chain_id=envelope.chain_id,
            signer_public_key=envelope.signer_public_key.hex(),
            signature=envelope.signature.hex(),
            height=entry.height,
            transaction_index=entry.transaction_index,
        )


class _QueryOutput(BaseModel):
    model_config = ConfigDict(frozen=True)

    indexed_height: int
    artifacts: tuple[_ArtifactOutput, ...]


class _GraphQLOutput(BaseModel):
    model_config = ConfigDict(frozen=True)

    data: dict[str, object] | None
    errors: tuple[dict[str, object], ...]


class _VerificationOutput(BaseModel):
    model_config = ConfigDict(frozen=True)

    artifact_ref: ArtifactRef
    status: VerificationStatus | CachedVerificationStatus
    role: LeanRole | None
    declaration: str | None
    target: ArtifactRef | None
    axioms: tuple[str, ...]
    undischarged_assumptions: tuple[ArtifactRef, ...]
    discharged_assumptions: tuple[ArtifactRef, ...]
    refuted_assumptions: tuple[ArtifactRef, ...]
    inconclusive_candidates: tuple[ArtifactRef, ...]
    reason: str | None
    failure_kind: str | None

    @classmethod
    def from_result(
        cls,
        result: VerificationResult | CachedVerificationResult,
    ) -> _VerificationOutput:
        return cls(
            artifact_ref=result.artifact_ref,
            status=result.status,
            role=result.role,
            declaration=result.declaration,
            target=result.target,
            axioms=result.axioms,
            undischarged_assumptions=result.undischarged_assumptions,
            discharged_assumptions=result.discharged_assumptions,
            refuted_assumptions=result.refuted_assumptions,
            inconclusive_candidates=result.inconclusive_candidates,
            reason=result.reason,
            failure_kind=str(result.failure_kind) if result.failure_kind is not None else None,
        )


def main(arguments: Sequence[str] | None = None) -> int:
    """Run one Discovery Net command and return its process exit code."""
    parsed = _argument_parser().parse_args(arguments)
    try:
        if parsed.command == "submit":
            return _submit(parsed)
        if parsed.command == "query":
            return _query(parsed)
        if parsed.command == "verify":
            return _verify(parsed)
        return _graphql(parsed)
    except (OSError, sqlite3.Error, TypeError, ValueError, SubmissionError) as error:
        _write_error(error)
        return 1


def _submit(arguments: argparse.Namespace) -> int:
    private_key = _load_private_key(arguments.private_key)
    submitter = ArtifactSubmitter(
        private_key=private_key,
        cometbft_rpc_url=arguments.rpc_url,
    )
    if arguments.submission == "contribution":
        files = _load_source_files(arguments.files)
        lean_spec = _build_lean_spec(arguments)
        receipt = submitter.submit_contribution(
            Contribution(
                kind=arguments.kind,
                title=arguments.title,
                body=arguments.body,
                created_at=datetime.now(UTC),
                files=files,
                lean=lean_spec,
            ),
            relations=(
                *(
                    OutgoingRelation(kind=kind, to_contribution=reference)
                    for kind, reference in arguments.outgoing
                ),
                *(
                    IncomingRelation(from_contribution=reference, kind=kind)
                    for kind, reference in arguments.incoming
                ),
            ),
        )
    else:
        receipt = submitter.submit_relation(
            ContributionRelation(
                from_contribution=arguments.from_contribution,
                to_contribution=arguments.to_contribution,
                kind=arguments.kind,
                created_at=datetime.now(UTC),
            )
        )
    _write_output(
        _SubmissionOutput(
            artifact_refs=receipt.artifact_refs,
            transaction_hash=receipt.transaction_hash,
            check_tx_code=receipt.check_tx_code,
            accepted_for_broadcast=receipt.accepted,
        )
    )
    return 0 if receipt.accepted else 1


def _query(arguments: argparse.Namespace) -> int:
    queries = _load_queries(arguments.ledger_path)
    artifacts = _execute_query(queries, arguments)
    _write_output(
        _QueryOutput(
            indexed_height=queries.indexed_height,
            artifacts=tuple(_ArtifactOutput.from_indexed(artifact) for artifact in artifacts),
        )
    )
    return 0


def _graphql(arguments: argparse.Namespace) -> int:
    variables = None
    if arguments.variables is not None:
        decoded = json.loads(arguments.variables)
        if not isinstance(decoded, dict):
            raise ValueError("GraphQL variables must be a JSON object")
        variables = decoded

    execution = GraphQLQueryExecutor(queries=_load_queries(arguments.ledger_path)).execute(
        arguments.document,
        variables=variables,
        operation_name=arguments.operation_name,
    )
    _write_output(_GraphQLOutput(data=execution.data, errors=execution.errors))
    return 0 if execution.succeeded else 1


def _verify(arguments: argparse.Namespace) -> int:
    if arguments.cached_only:
        if arguments.cache_dir is None:
            raise ValueError("--cached-only requires --cache-dir")
        cached = CachedVerificationView(arguments.cache_dir).status_for(arguments.artifact_ref)
        _write_output(_VerificationOutput.from_result(cached))
        if arguments.require_verified:
            return 0 if cached.status is CachedVerificationStatus.VERIFIED else 1
        return (
            0
            if cached.status
            in {CachedVerificationStatus.VERIFIED, CachedVerificationStatus.WELL_FORMED}
            else 1
        )

    if arguments.ledger_path is None:
        raise ValueError("--ledger-path is required unless --cached-only is set")
    index = _load_index(arguments.ledger_path)
    proof_hints = dict(arguments.proof_hints) if arguments.proof_hints else None
    with LeanVerifier(
        lean_binary=arguments.lean_binary,
        mathlib_root=arguments.mathlib_root,
        timeout_seconds=arguments.timeout_seconds,
        total_timeout_seconds=arguments.total_timeout_seconds,
        cache_dir=arguments.cache_dir,
    ) as verifier:
        result = verifier.verify(arguments.artifact_ref, index, proof_hints=proof_hints)
    _write_output(_VerificationOutput.from_result(result))
    if arguments.require_verified:
        return 0 if result.status is VerificationStatus.VERIFIED else 1
    return (
        0 if result.status in {VerificationStatus.VERIFIED, VerificationStatus.WELL_FORMED} else 1
    )


def _load_index(ledger_path: Path) -> KnowledgeGraphIndex:
    if not ledger_path.is_file():
        raise FileNotFoundError(f"artifact ledger does not exist: {ledger_path}")

    update = SQLiteArtifactLedgerReader(path=ledger_path).updates_after(0)
    index = KnowledgeGraphIndex()
    if update.height > 0 or update.entries:
        index.refresh(ArtifactLedgerSnapshot(height=update.height, entries=update.entries))
    return index


def _load_queries(ledger_path: Path) -> KnowledgeGraphQueries:
    return KnowledgeGraphQueries(index=_load_index(ledger_path))


def _load_source_files(entries: Sequence[tuple[str, Path]]) -> tuple[SourceFile, ...]:
    seen_paths: set[str] = set()
    loaded: list[SourceFile] = []
    for target_path, local_path in entries:
        if target_path in seen_paths:
            raise ValueError(f"duplicate file path: {target_path}")
        seen_paths.add(target_path)
        loaded.append(SourceFile(path=target_path, content=local_path.read_bytes().decode("utf-8")))
    loaded.sort(key=lambda source_file: source_file.path)
    return tuple(loaded)


def _build_lean_spec(arguments: argparse.Namespace) -> LeanSpec | None:
    scalar_fields = (
        arguments.lean_toolchain,
        arguments.lean_role,
        arguments.lean_entrypoint,
        arguments.lean_declaration,
        arguments.lean_target,
    )
    if (
        not any(field is not None for field in scalar_fields)
        and not arguments.lean_dependencies
        and not arguments.lean_assumptions
    ):
        return None
    if (
        arguments.lean_toolchain is None
        or arguments.lean_role is None
        or arguments.lean_entrypoint is None
    ):
        raise ValueError(
            "Lean submissions require --lean-toolchain, --lean-role, and --lean-entrypoint"
        )
    dependencies = _sorted_unique_cli_refs(arguments.lean_dependencies, "dependency")
    assumptions = _sorted_unique_cli_refs(arguments.lean_assumptions, "assumption")
    return LeanSpec(
        toolchain=arguments.lean_toolchain,
        role=arguments.lean_role,
        entrypoint=arguments.lean_entrypoint,
        declaration=arguments.lean_declaration,
        target=arguments.lean_target,
        dependencies=dependencies,
        assumptions=assumptions,
    )


def _sorted_unique_cli_refs(
    refs: Sequence[ArtifactRef],
    label: str,
) -> tuple[ArtifactRef, ...]:
    if len(set(refs)) != len(refs):
        raise ValueError(f"duplicate Lean {label} reference")
    return tuple(sorted(refs))


def _execute_query(
    queries: KnowledgeGraphQueries,
    arguments: argparse.Namespace,
) -> tuple[IndexedArtifact, ...]:
    if arguments.query == "artifact":
        artifact = queries.artifact_by_ref(arguments.artifact_ref)
        if artifact is None:
            raise ValueError(f"artifact is not indexed: {arguments.artifact_ref}")
        return (artifact,)
    if arguments.query == "contributions":
        return (
            queries.contributions()
            if arguments.kind is None
            else queries.contributions_by_kind(arguments.kind)
        )
    if arguments.query == "relations":
        return (
            queries.relations()
            if arguments.kind is None
            else queries.relations_by_kind(arguments.kind)
        )
    if arguments.query == "outgoing-relations":
        return queries.outgoing_relations_by_ref(arguments.artifact_ref, kind=arguments.kind)
    if arguments.query == "incoming-relations":
        return queries.incoming_relations_by_ref(arguments.artifact_ref, kind=arguments.kind)
    if arguments.query == "outgoing-contributions":
        return queries.outgoing_contributions_by_ref(
            arguments.artifact_ref,
            via=arguments.via,
            kind=arguments.kind,
        )
    if arguments.query == "incoming-contributions":
        return queries.incoming_contributions_by_ref(
            arguments.artifact_ref,
            via=arguments.via,
            kind=arguments.kind,
        )
    raise RuntimeError("query command was not recognized")


def _argument_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="discovery-net",
        description="Interact with a local Discovery Net node.",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    submit = commands.add_parser(
        "submit",
        help="submit knowledge",
        description="Submit an atomic artifact transaction through a local node.",
    )
    submissions = submit.add_subparsers(dest="submission", required=True)

    contribution = submissions.add_parser(
        "contribution",
        help="submit a contribution and its initial relations",
    )
    _add_submission_arguments(contribution)
    contribution.add_argument(
        "--kind",
        required=True,
        type=ContributionKind,
        choices=tuple(ContributionKind),
        help="mathematical or organizational role of the contribution",
    )
    contribution.add_argument("--title", required=True, help="short contribution title")
    contribution.add_argument(
        "--body",
        default="",
        help="contribution prose body (defaults to empty string when attaching source files)",
    )
    contribution.add_argument(
        "--file",
        dest="files",
        action="append",
        default=[],
        type=_file_argument,
        metavar="TARGET_PATH=LOCAL_FILE",
        help=(
            "embed a UTF-8 source file at canonical relative POSIX path TARGET_PATH "
            "(use namespaced paths like Topic/Defs.lean for reusable Lean modules); may be repeated"
        ),
    )
    contribution.add_argument(
        "--lean-toolchain",
        help="pinned Lean 4 toolchain identifier (e.g. leanprover/lean4:v4.36.0)",
    )
    contribution.add_argument(
        "--lean-role",
        type=LeanRole,
        choices=tuple(LeanRole),
        help="Lean 4 verification role",
    )
    contribution.add_argument(
        "--lean-entrypoint",
        help="canonical `.lean` file path inside --file entries",
    )
    contribution.add_argument(
        "--lean-declaration",
        help="target Lean declaration name inside the entrypoint module",
    )
    contribution.add_argument(
        "--lean-target",
        type=_artifact_reference,
        help="statement contribution CID proved or refuted by this artifact",
    )
    contribution.add_argument(
        "--lean-dependency",
        dest="lean_dependencies",
        action="append",
        default=[],
        type=_artifact_reference,
        metavar="CONTRIBUTION_REF",
        help="upstream Lean context/proof CID imported by this artifact; may be repeated",
    )
    contribution.add_argument(
        "--lean-assumption",
        dest="lean_assumptions",
        action="append",
        default=[],
        type=_artifact_reference,
        metavar="CONTRIBUTION_REF",
        help="upstream Lean statement CID assumed without proof; may be repeated",
    )
    contribution.add_argument(
        "--outgoing",
        action="append",
        default=[],
        type=_relation_argument,
        metavar="KIND:CONTRIBUTION_REF",
        help="initial relation from this contribution; may be repeated",
    )
    contribution.add_argument(
        "--incoming",
        action="append",
        default=[],
        type=_relation_argument,
        metavar="KIND:CONTRIBUTION_REF",
        help="initial relation to this contribution; may be repeated",
    )

    relation = submissions.add_parser(
        "relation",
        help="submit a relation between existing contributions",
    )
    _add_submission_arguments(relation)
    relation.add_argument(
        "--kind",
        required=True,
        type=RelationKind,
        choices=tuple(RelationKind),
        help="claimed relationship between the contributions",
    )
    relation.add_argument(
        "--from",
        dest="from_contribution",
        required=True,
        type=_artifact_reference,
        help="source contribution reference",
    )
    relation.add_argument(
        "--to",
        dest="to_contribution",
        required=True,
        type=_artifact_reference,
        help="destination contribution reference",
    )

    query = commands.add_parser(
        "query",
        help="query committed knowledge",
        description="Query committed knowledge from a local Discovery Net ledger.",
    )
    query.add_argument(
        "--ledger-path",
        required=True,
        type=Path,
        help="path to the local SQLite artifact ledger",
    )
    queries = query.add_subparsers(dest="query", required=True)

    artifact = queries.add_parser("artifact", help="get an artifact by reference")
    artifact.add_argument("artifact_ref", type=_artifact_reference)

    contributions = queries.add_parser("contributions", help="list contributions")
    contributions.add_argument(
        "--kind",
        type=ContributionKind,
        choices=tuple(ContributionKind),
        help="only return contributions of this kind",
    )

    relations = queries.add_parser("relations", help="list contribution relations")
    _add_relation_kind_argument(relations)

    outgoing = queries.add_parser(
        "outgoing-relations",
        help="list relations originating from an artifact",
    )
    outgoing.add_argument("artifact_ref", type=_artifact_reference)
    _add_relation_kind_argument(outgoing)

    incoming = queries.add_parser(
        "incoming-relations",
        help="list relations terminating at an artifact",
    )
    incoming.add_argument("artifact_ref", type=_artifact_reference)
    _add_relation_kind_argument(incoming)

    outgoing_contributions = queries.add_parser(
        "outgoing-contributions",
        help="list contributions reached through outgoing relations",
    )
    _add_contribution_traversal_arguments(outgoing_contributions)

    incoming_contributions = queries.add_parser(
        "incoming-contributions",
        help="list contributions reached through incoming relations",
    )
    _add_contribution_traversal_arguments(incoming_contributions)

    graphql = commands.add_parser(
        "graphql",
        help="execute a GraphQL query",
        description="Execute GraphQL against committed knowledge in a local ledger.",
    )
    graphql.add_argument(
        "--ledger-path",
        required=True,
        type=Path,
        help="path to the local SQLite artifact ledger",
    )
    graphql.add_argument(
        "--variables",
        help="GraphQL variables as a JSON object",
    )
    graphql.add_argument(
        "--operation-name",
        help="operation to execute when the document contains multiple operations",
    )
    graphql.add_argument("document", help="GraphQL query document")

    verify = commands.add_parser(
        "verify",
        help="verify a Lean 4 contribution in a local ledger",
        description="Deterministically verify a committed Lean 4 contribution and its assumptions.",
    )
    verify.add_argument(
        "--ledger-path",
        default=None,
        type=Path,
        help="path to the local SQLite artifact ledger (required unless --cached-only is set)",
    )
    verify.add_argument(
        "--lean-binary",
        default="lean",
        help="path to the local Lean 4 executable (default: lean)",
    )
    verify.add_argument(
        "--mathlib-root",
        type=Path,
        help="trusted local checkout of the pinned Mathlib release with compiled Lake cache",
    )
    verify.add_argument(
        "--timeout-seconds",
        type=float,
        default=60.0,
        help="wall-clock timeout in seconds per Lean subprocess (default: 60.0)",
    )
    verify.add_argument(
        "--total-timeout-seconds",
        type=float,
        default=300.0,
        help="overall wall-clock verification budget in seconds (default: 300.0)",
    )
    verify.add_argument(
        "--cache-dir",
        type=Path,
        default=None,
        help="directory for persistent local verification certificates and .olean cache",
    )
    verify.add_argument(
        "--cached-only",
        action="store_true",
        help="read strictly from --cache-dir without spawning Lean (returns 'pending' on miss)",
    )
    verify.add_argument(
        "--proof-hint",
        dest="proof_hints",
        action="append",
        default=[],
        type=_proof_hint_argument,
        metavar="STATEMENT_REF=PROOF_REF",
        help="prioritize a known proof artifact when discharging an open assumption (repeatable)",
    )
    verify.add_argument(
        "--require-verified",
        action="store_true",
        help="exit non-zero unless status is strictly 'verified' (rejecting 'well_formed')",
    )
    verify.add_argument("artifact_ref", type=_artifact_reference)
    return parser


def _add_submission_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--private-key",
        required=True,
        type=Path,
        help="path to an unencrypted Ed25519 PEM private key",
    )
    parser.add_argument(
        "--rpc-url",
        default=_DEFAULT_COMETBFT_RPC_URL,
        help=f"local CometBFT RPC URL (default: {_DEFAULT_COMETBFT_RPC_URL})",
    )


def _add_relation_kind_argument(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--kind",
        type=RelationKind,
        choices=tuple(RelationKind),
        help="only return relations of this kind",
    )


def _add_contribution_traversal_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("artifact_ref", type=_artifact_reference)
    parser.add_argument(
        "--via",
        required=True,
        type=RelationKind,
        choices=tuple(RelationKind),
        help="relation kind to follow",
    )
    parser.add_argument(
        "--kind",
        type=ContributionKind,
        choices=tuple(ContributionKind),
        help="only return contributions of this kind",
    )


def _write_output(output: BaseModel) -> None:
    sys.stdout.write(f"{output.model_dump_json()}\n")


def _write_error(error: Exception) -> None:
    sys.stderr.write(f"error: {error}\n")


def _artifact_reference(value: str) -> ArtifactRef:
    try:
        return parse_artifact_ref(value)
    except (TypeError, ValueError) as error:
        raise argparse.ArgumentTypeError(str(error)) from error


def _relation_argument(value: str) -> tuple[RelationKind, ArtifactRef]:
    kind_value, separator, reference_value = value.partition(":")
    if not separator:
        raise argparse.ArgumentTypeError("relation must use KIND:CONTRIBUTION_REF")
    try:
        return RelationKind(kind_value), parse_artifact_ref(reference_value)
    except (TypeError, ValueError) as error:
        raise argparse.ArgumentTypeError(str(error)) from error


def _file_argument(value: str) -> tuple[str, Path]:
    target_path, separator, local_path = value.partition("=")
    if not separator or not target_path or not local_path:
        raise argparse.ArgumentTypeError("file must use TARGET_PATH=LOCAL_FILE")
    return target_path, Path(local_path)


def _proof_hint_argument(value: str) -> tuple[ArtifactRef, ArtifactRef]:
    statement_value, separator, proof_value = value.partition("=")
    if not separator or not statement_value or not proof_value:
        raise argparse.ArgumentTypeError("proof hint must use STATEMENT_REF=PROOF_REF")
    try:
        return parse_artifact_ref(statement_value), parse_artifact_ref(proof_value)
    except (TypeError, ValueError) as error:
        raise argparse.ArgumentTypeError(str(error)) from error


def _load_private_key(path: Path) -> Ed25519PrivateKey:
    encoded = path.read_bytes()
    try:
        private_key = load_pem_private_key(encoded, password=None)
    except (TypeError, ValueError) as error:
        raise ValueError(
            "private key file must contain an unencrypted Ed25519 PEM private key"
        ) from error
    if not isinstance(private_key, Ed25519PrivateKey):
        raise ValueError("private key file must contain an Ed25519 private key")
    return private_key


if __name__ == "__main__":
    raise SystemExit(main())
