"""Argument parser construction for the ``discovery-net`` CLI."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Final

from discovery_net.entrypoints._init import add_init_command
from discovery_net.entrypoints._join import add_join_command
from discovery_net.knowledge_graph import ArtifactRef, ContributionKind, LeanRole, RelationKind
from discovery_net.verification.lean import DEFAULT_MATHLIB_VERSION
from discovery_net.wire import parse_artifact_ref

DEFAULT_COMETBFT_RPC_URL: Final[str] = "http://127.0.0.1:26657"


def build_argument_parser() -> argparse.ArgumentParser:
    """Builds the top-level ``discovery-net`` CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="discovery-net",
        description="Interact with a local Discovery Net node.",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    _add_submit_command(commands)
    _add_query_command(commands)
    _add_graphql_command(commands)
    _add_verify_command(commands)
    _add_seed_command(commands)
    add_init_command(commands)
    add_join_command(commands)
    return parser


def _add_submit_command(
    commands: argparse._SubParsersAction[argparse.ArgumentParser],
) -> None:
    submit = commands.add_parser(
        "submit",
        help="submit knowledge",
        description="Submit an atomic artifact transaction through a local node.",
    )
    submissions = submit.add_subparsers(dest="submission", required=True)
    _add_contribution_parser(submissions)
    _add_relation_parser(submissions)


def _add_contribution_parser(
    submissions: argparse._SubParsersAction[argparse.ArgumentParser],
) -> None:
    contribution = submissions.add_parser(
        "contribution", help="submit a contribution and its initial relations"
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
    _add_source_arguments(contribution)
    _add_relation_attachment_arguments(contribution)


def _add_source_arguments(parser: argparse.ArgumentParser, *, draft: bool = False) -> None:
    parser.add_argument(
        "--file",
        dest="files",
        action="append",
        required=draft,
        default=[],
        type=_file_argument,
        metavar="TARGET_PATH=LOCAL_FILE",
        help="embed a UTF-8 source file at canonical relative POSIX path TARGET_PATH; repeatable",
    )
    parser.add_argument(
        "--lean-toolchain",
        default=f"leanprover/lean4:v{DEFAULT_MATHLIB_VERSION}" if draft else None,
        help="expected Lean 4 toolchain" + (" (default: %(default)s)" if draft else ""),
    )
    parser.add_argument(
        "--lean-role",
        type=LeanRole,
        choices=(LeanRole.PROOF,) if draft else tuple(LeanRole),
        default=LeanRole.PROOF if draft else None,
        help="Lean 4 verification role",
    )
    parser.add_argument("--lean-entrypoint", help="TARGET_PATH of the main .lean file")
    parser.add_argument(
        "--lean-declaration",
        required=draft,
        help="target Lean declaration name inside the entrypoint module",
    )
    _add_lean_reference_arguments(parser)


def _add_relation_attachment_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--outgoing",
        action="append",
        default=[],
        type=_relation_argument,
        metavar="KIND:CONTRIBUTION_REF",
        help="initial relation from this contribution; may be repeated",
    )
    parser.add_argument(
        "--incoming",
        action="append",
        default=[],
        type=_relation_argument,
        metavar="KIND:CONTRIBUTION_REF",
        help="initial relation to this contribution; may be repeated",
    )


def _add_lean_reference_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--lean-target",
        type=_artifact_reference,
        help="CID of the Lean statement to check against (only claims for proofs)",
    )
    parser.add_argument(
        "--lean-dependency",
        dest="lean_dependencies",
        action="append",
        default=[],
        type=_artifact_reference,
        metavar="CONTRIBUTION_REF",
        help="upstream Lean context/proof CID imported by this artifact; may be repeated",
    )
    parser.add_argument(
        "--lean-assumption",
        dest="lean_assumptions",
        action="append",
        default=[],
        type=_artifact_reference,
        metavar="CONTRIBUTION_REF",
        help="upstream Lean statement CID assumed without proof; may be repeated",
    )


def _add_relation_parser(
    submissions: argparse._SubParsersAction[argparse.ArgumentParser],
) -> None:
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


def _add_query_command(
    commands: argparse._SubParsersAction[argparse.ArgumentParser],
) -> None:
    query = commands.add_parser(
        "query",
        help="query committed knowledge",
        description="Query committed knowledge from a local Discovery Net ledger.",
    )
    query.add_argument(
        "--ledger-path",
        required=True,
        type=_non_empty_path,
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
    outgoing = queries.add_parser("outgoing-relations", help="list relations from an artifact")
    outgoing.add_argument("artifact_ref", type=_artifact_reference)
    _add_relation_kind_argument(outgoing)
    incoming = queries.add_parser("incoming-relations", help="list relations to an artifact")
    incoming.add_argument("artifact_ref", type=_artifact_reference)
    _add_relation_kind_argument(incoming)
    outgoing_c = queries.add_parser(
        "outgoing-contributions", help="list contributions reached through outgoing relations"
    )
    _add_contribution_traversal_arguments(outgoing_c)
    incoming_c = queries.add_parser(
        "incoming-contributions", help="list contributions reached through incoming relations"
    )
    _add_contribution_traversal_arguments(incoming_c)


def _add_graphql_command(
    commands: argparse._SubParsersAction[argparse.ArgumentParser],
) -> None:
    graphql = commands.add_parser(
        "graphql",
        help="execute a GraphQL query",
        description="Execute GraphQL against committed knowledge in a local ledger.",
    )
    graphql.add_argument(
        "--ledger-path",
        required=True,
        type=_non_empty_path,
        help="path to the local SQLite artifact ledger",
    )
    graphql.add_argument("--variables", help="GraphQL variables as a JSON object")
    graphql.add_argument(
        "--operation-name",
        help="operation to execute when the document contains multiple operations",
    )
    graphql.add_argument("document", help="GraphQL query document")


def _add_verify_command(
    commands: argparse._SubParsersAction[argparse.ArgumentParser],
) -> None:
    verify = commands.add_parser(
        "verify",
        help="verify a Lean 4 contribution in a local ledger",
        description="Deterministically verify a committed Lean 4 contribution and its assumptions.",
    )
    verify.add_argument(
        "--ledger-path", required=True, type=_non_empty_path, help="local SQLite ledger path"
    )
    _add_verify_runtime_arguments(verify)
    verify.add_argument("artifact_ref", type=_artifact_reference)

    draft = commands.add_parser(
        "verify-draft",
        help="check a local Lean 4 proof before submitting it",
        description=(
            "Check an unsigned proof locally. A single .lean file is the default entrypoint.\n"
            "Use --lean-target to check it against a committed claim."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="discovery-net verify-draft --file Demo.lean=Demo.lean --lean-declaration demo",
    )
    draft.set_defaults(kind=ContributionKind.PROOF, title="Draft proof", body="")
    _add_source_arguments(draft, draft=True)
    draft.add_argument(
        "--ledger-path",
        type=_non_empty_path,
        help="local SQLite ledger, required for targets, dependencies or assumptions",
    )
    _add_verify_runtime_arguments(draft)


def _add_verify_runtime_arguments(verify: argparse.ArgumentParser) -> None:
    verify.add_argument(
        "--lean-binary",
        default="lean",
        help="path to the Lean executable matching the pinned toolchain (default: lean)",
    )
    verify.add_argument(
        "--mathlib-root",
        type=_non_empty_path,
        help="trusted local checkout of the pinned Mathlib release with compiled Lake cache",
    )
    verify.add_argument(
        "--no-checker-cache",
        dest="use_checker_cache",
        action="store_false",
        help="build the Lean checker for this invocation without reading or writing its cache",
    )
    _add_verify_policy_arguments(verify)


def _add_verify_policy_arguments(verify: argparse.ArgumentParser) -> None:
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
        type=_non_empty_path,
        default=None,
        help="persistent disk cache directory for verified check bundles",
    )
    verify.add_argument(
        "--cgroup-root",
        type=_non_empty_path,
        default=None,
        help=(
            "delegated Linux cgroup v2 directory for Lean sandboxing "
            "(defaults to DISCOVERY_NET_CGROUP_ROOT; ignored on macOS)"
        ),
    )
    verify.add_argument(
        "--mode",
        choices=("reuse", "replay", "rebuild", "rebuild_closure"),
        default="reuse",
        help="cache and reproduction policy (default: reuse)",
    )
    verify.add_argument(
        "--require-verified",
        action="store_true",
        help="exit non-zero unless status is strictly 'verified' (rejecting 'well_formed')",
    )


def _add_seed_command(
    commands: argparse._SubParsersAction[argparse.ArgumentParser],
) -> None:
    seed = commands.add_parser(
        "seed",
        help="apply opt-in taxonomy seed packs",
        description=(
            "Load versioned seed packs and apply missing nodes and edges to a local node. "
            "No pack is selected by default."
        ),
    )
    seed.add_argument(
        "pack_ids",
        nargs="+",
        metavar="PACK_ID",
        help="seed pack ID(s) to apply (dependencies are resolved automatically)",
    )
    seed.add_argument(
        "--packs-dir",
        type=Path,
        default=Path("seed/packs"),
        help="directory containing seed pack folders (default: seed/packs)",
    )
    seed.add_argument(
        "--rpc-url",
        default=DEFAULT_COMETBFT_RPC_URL,
        help=f"local CometBFT RPC URL (default: {DEFAULT_COMETBFT_RPC_URL})",
    )
    seed.add_argument(
        "--ledger-path",
        type=Path,
        help="local SQLite ledger path for content-aware idempotent skipping",
    )
    key_group = seed.add_mutually_exclusive_group()
    key_group.add_argument(
        "--private-key",
        type=Path,
        help="path to an unencrypted Ed25519 PEM private key",
    )
    key_group.add_argument(
        "--ephemeral-key",
        action="store_true",
        help="generate a one-shot Ed25519 key in memory and discard it after seeding",
    )
    seed.add_argument(
        "--accept-license",
        dest="accepted_licenses",
        action="append",
        default=[],
        metavar="LICENSE_ID",
        help="explicitly accept a non-CC0 pack license before writing to the ledger; repeatable",
    )
    seed.add_argument(
        "--dry-run",
        action="store_true",
        help="validate packs and report net-new counts without signing or broadcasting",
    )
    seed.add_argument(
        "--commit-timeout-seconds",
        type=float,
        default=30.0,
        help="seconds to wait for each submitted seed transaction to commit (default: 30.0)",
    )


def _add_submission_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--private-key",
        required=True,
        type=_non_empty_path,
        help="path to an unencrypted Ed25519 PEM private key",
    )
    parser.add_argument(
        "--rpc-url",
        default=DEFAULT_COMETBFT_RPC_URL,
        help=f"local CometBFT RPC URL (default: {DEFAULT_COMETBFT_RPC_URL})",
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


def _non_empty_path(value: str) -> Path:
    if not value.strip() or "\x00" in value:
        raise argparse.ArgumentTypeError("path must be a non-blank string without NUL bytes")
    return Path(value)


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
