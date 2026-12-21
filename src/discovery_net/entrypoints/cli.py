"""Command-line interface to a local Discovery Net node and ledger."""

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

from discovery_net.entrypoints._cli_parser import build_argument_parser
from discovery_net.entrypoints._seeding_target import (
    CometBFTSeedTarget,
    SeedTargetOptions,
    check_seed_licenses,
    count_seed_delta,
)
from discovery_net.entrypoints._verification import (
    VerificationCliOptions,
    VerificationCliResult,
    verify_ledger_artifact,
)
from discovery_net.entrypoints.graphql import GraphQLQueryExecutor
from discovery_net.indexing import IndexedArtifact, KnowledgeGraphIndex
from discovery_net.inspector.sqlite_ledger_reader import SQLiteArtifactLedgerReader
from discovery_net.knowledge_graph import (
    ArtifactRef,
    Contribution,
    ContributionRelation,
    LeanRole,
    LeanSpec,
    SourceFile,
)
from discovery_net.node import ArtifactLedgerSnapshot
from discovery_net.query import KnowledgeGraphQueries
from discovery_net.seeding import apply_seed_packs, load_seed_packs
from discovery_net.submission import (
    ArtifactSubmitter,
    IncomingRelation,
    OutgoingRelation,
    SubmissionError,
    SubmissionReceipt,
)
from discovery_net.verification import AssessmentStatus
from discovery_net.wire import PayloadType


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
    status: AssessmentStatus
    role: LeanRole | None
    declaration: str | None
    target: ArtifactRef | None
    open_premises: tuple[ArtifactRef, ...]
    conflicts: tuple[ArtifactRef, ...]
    dispute_detected: bool
    reason: str | None

    @classmethod
    def from_result(cls, result: VerificationCliResult) -> _VerificationOutput:
        return cls(
            artifact_ref=result.artifact_ref,
            status=result.status,
            role=result.role,
            declaration=result.declaration,
            target=result.target,
            open_premises=result.open_premises,
            conflicts=result.conflicts,
            dispute_detected=result.dispute_detected,
            reason=result.reason,
        )


class _SeedOutput(BaseModel):
    model_config = ConfigDict(frozen=True)

    packs: tuple[str, ...]
    licenses: tuple[str, ...]
    dry_run: bool
    nodes_to_submit: int
    edges_to_submit: int
    skipped_nodes: int
    skipped_edges: int
    transactions_committed: int
    tx_hashes: tuple[str, ...]


_argument_parser = build_argument_parser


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
        if parsed.command == "seed":
            return _seed(parsed)
        return _graphql(parsed)
    except (OSError, sqlite3.Error, TypeError, ValueError, RuntimeError, SubmissionError) as error:
        _write_error(error)
        return 1


def _seed(arguments: argparse.Namespace) -> int:
    packs = load_seed_packs(arguments.packs_dir, arguments.pack_ids)
    pack_ids = tuple(pack.manifest.pack_id for pack in packs)
    licenses = tuple(dict.fromkeys(pack.manifest.license for pack in packs))
    if arguments.dry_run:
        nodes_to_submit, edges_to_submit, skipped_nodes, skipped_edges = count_seed_delta(
            packs, arguments.ledger_path
        )
        if arguments.ledger_path is None or not arguments.ledger_path.is_file():
            sys.stderr.write(
                "note: --ledger-path not provided or absent; skipping existing-state dedup\n"
            )
        _write_output(
            _SeedOutput(
                packs=pack_ids,
                licenses=licenses,
                dry_run=True,
                nodes_to_submit=nodes_to_submit,
                edges_to_submit=edges_to_submit,
                skipped_nodes=skipped_nodes,
                skipped_edges=skipped_edges,
                transactions_committed=0,
                tx_hashes=(),
            )
        )
        return 0

    check_seed_licenses(packs, frozenset(arguments.accepted_licenses))
    if arguments.ephemeral_key:
        private_key = Ed25519PrivateKey.generate()
    elif arguments.private_key is not None:
        private_key = _load_private_key(arguments.private_key)
    else:
        raise ValueError("seed requires --private-key or --ephemeral-key (unless --dry-run)")

    target = CometBFTSeedTarget(
        SeedTargetOptions(
            rpc_url=arguments.rpc_url,
            private_key=private_key,
            ledger_path=arguments.ledger_path,
            commit_timeout_seconds=arguments.commit_timeout_seconds,
        )
    )
    nodes_to_submit, edges_to_submit, skipped_nodes, skipped_edges = target.preview_delta(packs)
    commits = apply_seed_packs(packs, target)
    _write_output(
        _SeedOutput(
            packs=pack_ids,
            licenses=licenses,
            dry_run=False,
            nodes_to_submit=nodes_to_submit,
            edges_to_submit=edges_to_submit,
            skipped_nodes=skipped_nodes,
            skipped_edges=skipped_edges,
            transactions_committed=len(commits),
            tx_hashes=tuple(commit.tx_hash for commit in commits),
        )
    )
    return 0


def _submit_contribution(
    submitter: ArtifactSubmitter, arguments: argparse.Namespace
) -> SubmissionReceipt:
    files = _load_source_files(arguments.files)
    lean_spec = _build_lean_spec(arguments)
    relations: tuple[IncomingRelation | OutgoingRelation, ...] = (
        *(OutgoingRelation(kind=k, to_contribution=ref) for k, ref in arguments.outgoing),
        *(IncomingRelation(from_contribution=ref, kind=k) for k, ref in arguments.incoming),
    )
    contribution = Contribution(
        kind=arguments.kind,
        title=arguments.title,
        body=arguments.body,
        created_at=datetime.now(UTC),
        files=files,
        lean=lean_spec,
    )
    return submitter.submit_contribution(contribution, relations=relations)


def _submit(arguments: argparse.Namespace) -> int:
    private_key = _load_private_key(arguments.private_key)
    submitter = ArtifactSubmitter(private_key=private_key, cometbft_rpc_url=arguments.rpc_url)
    if arguments.submission == "contribution":
        receipt = _submit_contribution(submitter, arguments)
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
    index = _load_index(arguments.ledger_path)
    options = VerificationCliOptions(
        lean_binary=arguments.lean_binary,
        mathlib_root=arguments.mathlib_root,
        timeout_seconds=arguments.timeout_seconds,
        total_timeout_seconds=arguments.total_timeout_seconds,
        cache_dir=arguments.cache_dir,
        mode=arguments.mode,
    )
    result = verify_ledger_artifact(arguments.artifact_ref, index, options)
    _write_output(_VerificationOutput.from_result(result))
    if arguments.require_verified:
        return 0 if result.status is AssessmentStatus.VERIFIED else 1
    return 0 if result.status in {AssessmentStatus.VERIFIED, AssessmentStatus.WELL_FORMED} else 1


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


def _write_output(output: BaseModel) -> None:
    sys.stdout.write(f"{output.model_dump_json()}\n")


def _write_error(error: Exception) -> None:
    sys.stderr.write(f"error: {error}\n")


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
