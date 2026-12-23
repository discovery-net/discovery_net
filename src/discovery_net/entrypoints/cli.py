"""Command-line interface for Discovery Net nodes, ledgers, and local proofs.

Use ``verify-draft`` to check unsigned proof files before submission and
``verify`` to check a committed artifact by its ledger reference.
"""

from __future__ import annotations

import argparse
import json
import sqlite3
import subprocess
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pydantic import BaseModel, ConfigDict

from discovery_net.entrypoints._cli_parser import build_argument_parser
from discovery_net.entrypoints._seeding_target import (
    CometBFTSeedTarget,
    SeedDelta,
    SeedTargetOptions,
    count_seed_delta,
)
from discovery_net.entrypoints._verification import (
    VerificationCliOptions,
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
from discovery_net.seeding import (
    SeedPack,
    apply_seed_packs,
    check_seed_licenses,
    load_seed_packs,
)
from discovery_net.submission import (
    ArtifactSubmitter,
    IncomingRelation,
    OutgoingRelation,
    SubmissionError,
    SubmissionReceipt,
)
from discovery_net.verification import AssessmentStatus
from discovery_net.wire import PayloadType
from discovery_net.wire.keys import load_ed25519_private_key


class _SubmissionOutput(BaseModel):
    model_config = ConfigDict(frozen=True)

    artifact_refs: tuple[ArtifactRef, ...]
    transaction_hash: str
    check_tx_code: int
    check_tx_log: str = ""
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


@dataclass(frozen=True, slots=True, kw_only=True)
class _SeedCliOptions:
    packs_dir: Path
    pack_ids: tuple[str, ...]
    rpc_url: str
    ledger_path: Path | None
    private_key_path: Path | None
    ephemeral_key: bool
    accepted_licenses: frozenset[str]
    dry_run: bool
    commit_timeout_seconds: float

    @classmethod
    def from_namespace(cls, arguments: argparse.Namespace) -> _SeedCliOptions:
        return cls(
            packs_dir=arguments.packs_dir,
            pack_ids=tuple(arguments.pack_ids),
            rpc_url=arguments.rpc_url,
            ledger_path=arguments.ledger_path,
            private_key_path=arguments.private_key,
            ephemeral_key=arguments.ephemeral_key,
            accepted_licenses=frozenset(arguments.accepted_licenses),
            dry_run=arguments.dry_run,
            commit_timeout_seconds=arguments.commit_timeout_seconds,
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
    """Runs one Discovery Net command and returns its process exit code."""
    parsed = _argument_parser().parse_args(arguments)
    try:
        if parsed.command == "submit":
            return _submit(parsed)
        if parsed.command == "query":
            return _query(parsed)
        if parsed.command in ("verify", "verify-draft"):
            return _verify(parsed)
        if parsed.command == "seed":
            return _seed(parsed)
        if parsed.command == "graphql":
            return _graphql(parsed)

        # Native peer operations require POSIX file locking.
        from discovery_net.entrypoints._peer_commands import run_peer_command

        try:
            return run_peer_command(parsed)
        except subprocess.TimeoutExpired as error:
            raise RuntimeError("CometBFT command timed out") from error
    except (OSError, RuntimeError, sqlite3.Error, TypeError, ValueError, SubmissionError) as error:
        _write_error(error)
        return 1


def _write_seed_output(
    *,
    packs: Sequence[SeedPack],
    delta: SeedDelta,
    dry_run: bool,
    tx_hashes: tuple[str, ...] = (),
) -> None:
    _write_output(
        _SeedOutput(
            packs=tuple(pack.manifest.pack_id for pack in packs),
            licenses=tuple(dict.fromkeys(pack.manifest.license for pack in packs)),
            dry_run=dry_run,
            nodes_to_submit=delta.nodes_to_submit,
            edges_to_submit=delta.edges_to_submit,
            skipped_nodes=delta.skipped_nodes,
            skipped_edges=delta.skipped_edges,
            transactions_committed=len(tx_hashes),
            tx_hashes=tx_hashes,
        )
    )


def _seed(arguments: argparse.Namespace) -> int:
    options = _SeedCliOptions.from_namespace(arguments)
    packs = load_seed_packs(options.packs_dir, options.pack_ids)
    if options.dry_run:
        delta = count_seed_delta(packs, options.ledger_path)
        if options.ledger_path is None or not options.ledger_path.is_file():
            sys.stderr.write(
                "note: --ledger-path not provided or absent; skipping existing-state dedup\n"
            )
        _write_seed_output(packs=packs, delta=delta, dry_run=True)
        return 0

    check_seed_licenses(packs, options.accepted_licenses)
    if options.ephemeral_key:
        private_key = Ed25519PrivateKey.generate()
    elif options.private_key_path is not None:
        private_key = load_ed25519_private_key(options.private_key_path)
    else:
        raise ValueError("seed requires --private-key or --ephemeral-key (unless --dry-run)")

    target = CometBFTSeedTarget(
        SeedTargetOptions(
            rpc_url=options.rpc_url,
            private_key=private_key,
            ledger_path=options.ledger_path,
            commit_timeout_seconds=options.commit_timeout_seconds,
        )
    )
    delta = target.preview_delta(packs)
    try:
        commits = apply_seed_packs(packs, target)
    except RuntimeError as error:
        raise SubmissionError(str(error)) from error
    _write_seed_output(
        packs=packs,
        delta=delta,
        dry_run=False,
        tx_hashes=tuple(commit.tx_hash for commit in commits),
    )
    return 0


def _build_contribution(arguments: argparse.Namespace) -> Contribution:
    files = _load_source_files(arguments.files)
    return Contribution(
        kind=arguments.kind,
        title=arguments.title,
        body=arguments.body,
        created_at=datetime.now(UTC),
        files=files,
        lean=_build_lean_spec(arguments, files),
    )


def _submit_contribution(
    submitter: ArtifactSubmitter, arguments: argparse.Namespace
) -> SubmissionReceipt:
    relations: tuple[IncomingRelation | OutgoingRelation, ...] = (
        *(OutgoingRelation(kind=k, to_contribution=ref) for k, ref in arguments.outgoing),
        *(IncomingRelation(from_contribution=ref, kind=k) for k, ref in arguments.incoming),
    )
    return submitter.submit_contribution(_build_contribution(arguments), relations=relations)


def _submit(arguments: argparse.Namespace) -> int:
    private_key = load_ed25519_private_key(arguments.private_key)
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
            check_tx_code=receipt.check_tx.code,
            check_tx_log=receipt.check_tx.log,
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
    options = VerificationCliOptions(
        lean_binary=arguments.lean_binary,
        mathlib_root=arguments.mathlib_root,
        timeout_seconds=arguments.timeout_seconds,
        total_timeout_seconds=arguments.total_timeout_seconds,
        cache_dir=arguments.cache_dir,
        use_checker_cache=arguments.use_checker_cache,
        mode=arguments.mode,
        cgroup_root=arguments.cgroup_root,
    )
    root: Contribution | ArtifactRef
    if arguments.command == "verify-draft":
        if arguments.ledger_path is None and (
            arguments.lean_target or arguments.lean_dependencies or arguments.lean_assumptions
        ):
            raise ValueError(
                "--ledger-path is required for Lean targets, dependencies or assumptions"
            )
        root = _build_contribution(arguments)
    else:
        root = arguments.artifact_ref
    index = _load_index(arguments.ledger_path) if arguments.ledger_path else KnowledgeGraphIndex()
    result = verify_ledger_artifact(root, index, options)
    _write_output(_VerificationOutput.model_validate(result, from_attributes=True))
    if result.dispute_detected:
        return 1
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


def _build_lean_spec(
    arguments: argparse.Namespace, files: tuple[SourceFile, ...]
) -> LeanSpec | None:
    entrypoint = arguments.lean_entrypoint
    if arguments.command == "verify-draft" and entrypoint is None:
        paths = [file.path for file in files if file.path.endswith(".lean")]
        if len(paths) != 1:
            raise ValueError(
                "provide one .lean file or select its TARGET_PATH with --lean-entrypoint"
            )
        entrypoint = paths[0]
    scalar_fields = (
        arguments.lean_toolchain,
        arguments.lean_role,
        entrypoint,
        arguments.lean_declaration,
        arguments.lean_target,
    )
    if (
        not any(field is not None for field in scalar_fields)
        and not arguments.lean_dependencies
        and not arguments.lean_assumptions
    ):
        return None
    if arguments.lean_toolchain is None or arguments.lean_role is None or entrypoint is None:
        raise ValueError(
            "Lean submissions require --lean-toolchain, --lean-role, and --lean-entrypoint"
        )
    return LeanSpec(
        toolchain=arguments.lean_toolchain,
        role=arguments.lean_role,
        entrypoint=entrypoint,
        declaration=arguments.lean_declaration,
        target=arguments.lean_target,
        dependencies=_sorted_unique_cli_refs(arguments.lean_dependencies, "dependency"),
        assumptions=_sorted_unique_cli_refs(arguments.lean_assumptions, "assumption"),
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


if __name__ == "__main__":
    raise SystemExit(main())
