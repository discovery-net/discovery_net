"""Unit and live Lean 4.36.0 tests for the ``discovery-net`` CLI and V2 adapter."""

from __future__ import annotations

import json
import logging
import os
import subprocess
import sys
import time
from collections.abc import Iterator
from contextlib import AbstractContextManager, nullcontext
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import cast
from unittest.mock import MagicMock, patch

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
)

from discovery_net.entrypoints._verification import (
    VerificationCliOptions,
    VerificationCliResult,
    _checker_cache_dir,
    _EngineRunConfig,
    _open_store,
    _run_engine_verify,
    _Timings,
    _warm_up_checker,
    build_verification_request,
    verify_ledger_artifact,
)
from discovery_net.entrypoints._verification_slice import (
    RootMetadata,
    SliceReady,
    SliceRejected,
    convert_contribution,
    slice_request,
    slice_verification_context,
)
from discovery_net.entrypoints.cli import main
from discovery_net.indexing import KnowledgeGraphIndex
from discovery_net.inspector.sqlite_ledger_reader import SQLiteArtifactLedgerReader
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
from discovery_net.node import (
    ArtifactLedgerEntry,
    ArtifactLedgerSnapshot,
    LocalArtifactLedger,
    SQLiteArtifactLedgerStore,
    TransactionCode,
    TransactionValidator,
)
from discovery_net.submission import (
    ArtifactSubmitter,
    IncomingRelation,
    OutgoingRelation,
    SubmissionReceipt,
    TxOutcome,
)
from discovery_net.verification import (
    AssessmentStatus,
    Budget,
    BudgetExceeded,
    LimitExceeded,
    Limits,
)
from discovery_net.verification.checking.backends import (
    Bundle,
    CheckedBundle,
    CheckKey,
    CheckRequest,
    CompileResult,
    Dispute,
    Record,
    ReplayResult,
)
from discovery_net.verification.lean import LeanArtifactChecker, LeanCheckerConfig
from discovery_net.verification.models import Axiom, Checked, Incomplete, Rejected
from discovery_net.verification.storage import DiskCheckStore, MemoryCheckStore
from discovery_net.wire import artifact_ref, encode_transaction, sign_artifact, sign_transaction
from tests.lean_test_support import LEAN_436_BIN as _LEAN_436_BIN
from tests.lean_test_support import requires_lean_436

PRIVATE_KEY = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
TRANSACTION_HASH = "A" * 64
PARENT_REF = ArtifactRef("bafkreiheoeszncz3oecj7pciali6ictr5ijvtxwpvowpoczulcadpvh7bq")
OTHER_REF = ArtifactRef("bafkreickvwi5x3dzjh5ap7qa5onmiusawgdigfdufxph4v5ubzgku2aymm")
_LEAN_436 = (_LEAN_436_BIN, "leanprover/lean4:v4.36.0") if _LEAN_436_BIN is not None else None


@pytest.fixture(scope="module", autouse=True)
def _isolated_cli_cache(tmp_path_factory: pytest.TempPathFactory) -> Iterator[None]:
    """Shares one native build across CLI tests without touching the user's cache."""
    with pytest.MonkeyPatch.context() as env:
        env.setenv("XDG_CACHE_HOME", str(tmp_path_factory.mktemp("cli-cache")))
        yield


class _FakeChecker:
    """Deterministic in-memory ``ArtifactChecker`` for offline CLI adapter tests."""

    def __init__(
        self,
        *,
        reject_refs: frozenset[str] = frozenset(),
        outcomes: dict[str, CompileResult] | None = None,
    ) -> None:
        self._reject_refs = reject_refs
        self._outcomes = outcomes or {}

    @property
    def policy_fingerprint(self) -> bytes:
        return b"\x11" * 32

    def compile_and_check(self, request: CheckRequest, *, budget: Budget) -> CompileResult:
        budget.charge(1)
        key = str(request.artifact.ref)
        if key in self._outcomes:
            return self._outcomes[key]
        if key in self._reject_refs:
            return Rejected("fake_rejected")
        tag = request.artifact.entrypoint.encode("utf-8")
        return CheckedBundle(Checked(tag, tag), Bundle(tag))

    def replay(self, request: CheckRequest, bundle: Bundle, *, budget: Budget) -> ReplayResult:
        budget.charge(1)
        return Checked(bytes(bundle), request.artifact.entrypoint.encode("utf-8"))


class _DisputingFirstPinStore:
    """Wraps a store and returns a ``Dispute`` once the N-th distinct key is pinned."""

    def __init__(self, inner: MemoryCheckStore, dispute_pin_index: int) -> None:
        self._inner = inner
        self._target_index = dispute_pin_index
        self._pin_count = 0

    def pin(
        self, key: CheckKey, *, budget: Budget
    ) -> AbstractContextManager[Record | Dispute | None]:
        self._pin_count += 1
        if self._pin_count == self._target_index:
            budget.charge(1)
            return nullcontext(Dispute(Checked(b"a", b"a"), Rejected("mismatch")))
        return self._inner.pin(key, budget=budget)

    def commit(self, key: CheckKey, record: Record, *, budget: Budget) -> Record | Dispute:
        return self._inner.commit(key, record, budget=budget)


def test_cli_builds_and_submits_a_contribution_to_the_local_node(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Path: CLI arguments → contribution → submitter; guards the agent-facing boundary."""
    key_path = _write_private_key(tmp_path)
    submitter = _mock_submitter("bafy-artifact", TransactionCode.ACCEPTED)
    args = (
        "submit",
        "contribution",
        f"--private-key={key_path}",
        f"--kind={ContributionKind.PROOF}",
        "--title=A spectral approach",
        "--body=Consider the associated operator.",
        f"--outgoing=about:{PARENT_REF}",
        f"--incoming=attests:{OTHER_REF}",
    )
    with patch("discovery_net.entrypoints.cli.ArtifactSubmitter", return_value=submitter) as cls:
        exit_code = main(args)
    captured = capsys.readouterr()
    assert exit_code == 0 and captured.out.endswith("\n") and captured.err == ""
    assert json.loads(captured.out) == {
        "artifact_refs": ["bafy-artifact"],
        "transaction_hash": TRANSACTION_HASH,
        "check_tx_code": TransactionCode.ACCEPTED,
        "check_tx_log": "",
        "accepted_for_broadcast": True,
    }
    assert cls.call_args.kwargs["cometbft_rpc_url"] == "http://127.0.0.1:26657"
    assert isinstance(cls.call_args.kwargs["private_key"], Ed25519PrivateKey)
    contrib = submitter.submit_contribution.call_args.args[0]
    assert isinstance(contrib, Contribution) and contrib.kind is ContributionKind.PROOF
    assert contrib.title == "A spectral approach" and contrib.created_at.utcoffset() is not None
    assert submitter.submit_contribution.call_args.kwargs["relations"] == (
        OutgoingRelation(kind=RelationKind.ABOUT, to_contribution=PARENT_REF),
        IncomingRelation(from_contribution=OTHER_REF, kind=RelationKind.ATTESTS),
    )


def test_cli_returns_failure_when_check_tx_rejects_the_contribution(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Path: rejected CheckTx → CLI result; guards acceptance from being reported as success."""
    key_path = _write_private_key(tmp_path)
    submitter = MagicMock(spec=ArtifactSubmitter)
    submitter.submit_contribution.return_value = SubmissionReceipt(
        artifact_refs=(ArtifactRef("bafy-rejected"),),
        transaction_hash=TRANSACTION_HASH,
        check_tx=TxOutcome(
            code=TransactionCode.WRONG_CHAIN,
            log="transaction chain_id does not match node chain 'discovery-net-devnet'",
        ),
    )
    args = (
        "submit",
        "contribution",
        "--private-key",
        str(key_path),
        "--kind",
        ContributionKind.REVIEW,
        "--title",
        "A rejected objection",
        "--body",
        "This should not be reported as accepted.",
    )
    with patch("discovery_net.entrypoints.cli.ArtifactSubmitter", return_value=submitter):
        exit_code = main(args)
    assert exit_code == 1
    output = json.loads(capsys.readouterr().out)
    assert (
        output["transaction_hash"] == TRANSACTION_HASH
        and output["check_tx_code"] == TransactionCode.WRONG_CHAIN
    )
    assert (
        output["check_tx_log"]
        == "transaction chain_id does not match node chain 'discovery-net-devnet'"
    )
    assert output["accepted_for_broadcast"] is False


def test_cli_submits_a_post_hoc_relation_between_existing_contributions(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Path: relation arguments → relation artifact; guards the post-hoc connection workflow."""
    key_path = _write_private_key(tmp_path)
    submitter = MagicMock(spec=ArtifactSubmitter)
    submitter.submit_relation.return_value = SubmissionReceipt(
        artifact_refs=(ArtifactRef("bafy-relation"),),
        transaction_hash=TRANSACTION_HASH,
        check_tx=TxOutcome(code=TransactionCode.ACCEPTED),
    )
    args = (
        "submit",
        "relation",
        "--private-key",
        str(key_path),
        "--kind",
        RelationKind.ABOUT,
        "--from",
        PARENT_REF,
        "--to",
        OTHER_REF,
    )
    with patch("discovery_net.entrypoints.cli.ArtifactSubmitter", return_value=submitter):
        exit_code = main(args)
    assert exit_code == 0
    assert json.loads(capsys.readouterr().out)["artifact_refs"] == ["bafy-relation"]
    relation = submitter.submit_relation.call_args.args[0]
    assert isinstance(relation, ContributionRelation)
    assert (relation.from_contribution, relation.to_contribution, relation.kind) == (
        PARENT_REF,
        OTHER_REF,
        RelationKind.ABOUT,
    )


def test_cli_reports_an_invalid_private_key(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Path: invalid local identity → CLI error; guards unsigned input from reaching the node."""
    key_path = tmp_path / "agent.pem"
    key_path.write_text("not a private key")
    if os.name == "posix":
        os.chmod(key_path, 0o600)
    args = (
        "submit",
        "contribution",
        "--private-key",
        str(key_path),
        "--kind",
        ContributionKind.CLAIM,
        "--title",
        "A finding",
        "--body",
        "A body.",
    )
    assert main(args) == 1
    assert "must contain an unencrypted Ed25519 PEM private key" in capsys.readouterr().err

    if os.name == "posix":
        os.chmod(key_path, 0o644)
        assert main(args) == 1
        assert "chmod 600" in capsys.readouterr().err


def test_cli_returns_a_committed_artifact_with_its_provenance(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Path: SQLite snapshot → index → query facade → JSON; guards complete artifact output."""
    ledger_path, references = _write_ledger(tmp_path)
    output = _run_query(ledger_path, capsys, "artifact", references["problem"])
    assert output["indexed_height"] == 1
    artifact = cast(list[dict[str, object]], output["artifacts"])[0]
    assert artifact["artifact_ref"] == references["problem"]
    assert artifact["payload_type"] == "contribution"
    assert artifact["artifact"] == {
        "kind": "claim",
        "title": "A problem",
        "body": "Body for A problem",
        "created_at": "2026-08-26T16:00:00Z",
        "files": [],
        "lean": None,
    }
    assert artifact["chain_id"] == "discovery-net-devnet"
    assert artifact["signer_public_key"] == PRIVATE_KEY.public_key().public_bytes_raw().hex()
    assert len(cast(str, artifact["signature"])) == 128
    assert artifact["height"] == 1 and artifact["transaction_index"] == 1


def test_cli_maps_explicit_query_commands_to_the_knowledge_graph(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Path: query commands → graph operations; guards selection and traversal semantics."""
    ledger_path, refs = _write_ledger(tmp_path)

    def q(*args: str) -> tuple[ArtifactRef, ...]:
        return _output_refs(_run_query(ledger_path, capsys, *args))

    assert q("contributions") == (refs["area"], refs["problem"], refs["finding"])
    assert q("contributions", "--kind", "review") == (refs["finding"],)
    assert q("relations") == (refs["relation"],)
    assert q("relations", "--kind", "attests") == (refs["relation"],)
    assert q("outgoing-relations", refs["finding"]) == (refs["relation"],)
    assert q("incoming-relations", refs["problem"]) == (refs["relation"],)
    assert q("outgoing-contributions", refs["finding"], "--via", "attests") == (refs["problem"],)
    assert q("incoming-contributions", refs["problem"], "--via", "attests") == (refs["finding"],)
    assert (
        q("outgoing-contributions", refs["finding"], "--via", "attests", "--kind", "discussion")
        == ()
    )
    assert q("outgoing-relations", refs["finding"], "--kind", "about") == ()


def test_cli_query_rejects_missing_local_data(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Path: absent ledger or artifact → CLI error; guards reads from inventing local state."""
    missing_ledger = tmp_path / "missing.sqlite"
    assert main(("query", "--ledger-path", str(missing_ledger), "contributions")) == 1
    assert "artifact ledger does not exist" in capsys.readouterr().err
    assert not missing_ledger.exists()
    ledger_path, _ = _write_ledger(tmp_path)
    assert main(("query", "--ledger-path", str(ledger_path), "artifact", PARENT_REF)) == 1
    assert "artifact is not indexed" in capsys.readouterr().err


def test_cli_executes_graphql_with_variables_against_the_local_ledger(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Path: GraphQL document → local snapshot → nested JSON; guards the agent query boundary."""
    ledger_path, refs = _write_ledger(tmp_path)
    doc = (
        "query Findings($kind: ContributionKind!) { indexedHeight "
        "contributions(kind: $kind) { artifactRef title "
        "supported: outgoingContributions(via: ATTESTS) { artifactRef title } } }"
    )
    exit_code = main(
        (
            "graphql",
            "--ledger-path",
            str(ledger_path),
            "--variables",
            json.dumps({"kind": "REVIEW"}),
            doc,
        )
    )
    captured = capsys.readouterr()
    assert exit_code == 0 and captured.err == ""
    assert json.loads(captured.out) == {
        "data": {
            "indexedHeight": "1",
            "contributions": [
                {
                    "artifactRef": refs["finding"],
                    "title": "A finding",
                    "supported": [{"artifactRef": refs["problem"], "title": "A problem"}],
                }
            ],
        },
        "errors": [],
    }


def test_cli_returns_failure_with_a_structured_graphql_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Path: invalid GraphQL document → formatted response; guards errors from becoming crashes."""
    ledger_path, _ = _write_ledger(tmp_path)
    exit_code = main(("graphql", "--ledger-path", str(ledger_path), "{ unknownField }"))
    captured = capsys.readouterr()
    assert exit_code == 1 and captured.err == ""
    output = cast(dict[str, object], json.loads(captured.out))
    assert output["data"] is None
    errors = cast(list[dict[str, object]], output["errors"])
    assert errors[0]["message"] == "Cannot query field 'unknownField' on type 'Query'."


def test_cli_submits_contribution_with_files_and_lean_spec(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    key_path = _write_private_key(tmp_path)
    helper_file, main_file = tmp_path / "helper.lean", tmp_path / "main.lean"
    helper_file.write_bytes(b"def k : Nat := 2\r\n")
    main_file.write_text("import CliDemo.Helper\ntheorem t : k = 2 := rfl\n", encoding="utf-8")
    submitter = _mock_submitter("bafy-lean", TransactionCode.ACCEPTED)
    args = (
        "submit",
        "contribution",
        f"--private-key={key_path}",
        f"--kind={ContributionKind.PROOF}",
        "--title=CLI Lean proof",
        f"--file=CliDemo/Main.lean={main_file}",
        f"--file=CliDemo/Helper.lean={helper_file}",
        "--lean-toolchain=leanprover/lean4:v4.36.0",
        "--lean-role=proof",
        "--lean-entrypoint=CliDemo/Main.lean",
        "--lean-declaration=t",
        f"--lean-dependency={OTHER_REF}",
        f"--lean-assumption={PARENT_REF}",
    )
    with patch("discovery_net.entrypoints.cli.ArtifactSubmitter", return_value=submitter):
        assert main(args) == 0
    assert capsys.readouterr().err == ""
    contrib = submitter.submit_contribution.call_args.args[0]
    assert isinstance(contrib, Contribution) and contrib.body == ""
    assert tuple(f.path for f in contrib.files) == ("CliDemo/Helper.lean", "CliDemo/Main.lean")
    assert contrib.files[0].content == "def k : Nat := 2\r\n"
    assert contrib.lean == LeanSpec(
        toolchain="leanprover/lean4:v4.36.0",
        role=LeanRole.PROOF,
        entrypoint="CliDemo/Main.lean",
        declaration="t",
        dependencies=(OTHER_REF,),
        assumptions=(PARENT_REF,),
    )


def test_cli_submit_rejects_empty_lean_toolchain_flag_instead_of_dropping_lean(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    key_path = _write_private_key(tmp_path)
    args = (
        "submit",
        "contribution",
        "--private-key",
        str(key_path),
        "--kind",
        ContributionKind.CLAIM,
        "--title",
        "Bad empty toolchain",
        "--body",
        "Should fail.",
        "--lean-toolchain",
        "",
    )
    assert main(args) == 1
    assert "Lean submissions require" in capsys.readouterr().err


def test_lazy_package_exports_preserve_public_api_and_stdlib_isolation() -> None:
    import discovery_net
    from discovery_net import (
        ArtifactRef as TopRef,
    )
    from discovery_net import (
        Contribution as TopContrib,
    )
    from discovery_net import (
        ContributionKind as TopKind,
    )
    from discovery_net import (
        ContributionRelation as TopRel,
    )
    from discovery_net import (
        RelationKind as TopRelKind,
    )

    expected = (ArtifactRef, Contribution, ContributionKind, ContributionRelation, RelationKind)
    assert (TopRef, TopContrib, TopKind, TopRel, TopRelKind) == expected
    assert "Contribution" in dir(discovery_net) and "Contribution" in discovery_net.__dir__()
    assert discovery_net.__getattr__("Contribution") is Contribution
    with pytest.raises(AttributeError):
        discovery_net.__getattr__("nonexistent_export")
    _assert_stdlib_only_verification_import()


def test_cli_rejects_allow_unsandboxed_and_missing_or_non_lean_artifacts(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    ledger_path, refs = _write_ledger(tmp_path)
    with pytest.raises(SystemExit) as exc:
        main(("verify", "--ledger-path", str(ledger_path), "--allow-unsandboxed", refs["problem"]))
    assert exc.value.code != 0
    capsys.readouterr()

    assert main(("verify", "--ledger-path", str(ledger_path), PARENT_REF)) == 1
    missing_out = cast(dict[str, object], json.loads(capsys.readouterr().out))
    assert missing_out["status"] == "failed" and missing_out["reason"] == "artifact_not_found"

    assert main(("verify", "--ledger-path", str(ledger_path), refs["problem"])) == 1
    non_lean_out = cast(dict[str, object], json.loads(capsys.readouterr().out))
    assert non_lean_out["status"] == "failed" and non_lean_out["reason"] == "artifact_not_lean"

    assert main(("verify", "--ledger-path", str(ledger_path), refs["relation"])) == 1
    rel_out = cast(dict[str, object], json.loads(capsys.readouterr().out))
    assert rel_out["status"] == "failed" and rel_out["reason"] == "artifact_not_contribution"


def test_verification_adapter_filters_non_lean_files_and_slices_relevantly() -> None:
    entries: list[ArtifactLedgerEntry] = []
    root_entry = _lean_entry(
        0,
        _LeanEntrySpec(
            ContributionKind.PROOF,
            LeanRole.PROOF,
            (
                SourceFile(path="Pkg/Main.lean", content="theorem ok : True := trivial\r\n"),
                SourceFile(path="README.md", content="# Not Lean\n"),
            ),
            "Pkg/Main.lean",
            declaration="ok",
        ),
    )
    root_ref = artifact_ref(root_entry.transaction.envelopes[0])
    entries.append(root_entry)
    for i in range(1, 51):
        entries.append(
            _lean_entry(
                i,
                _LeanEntrySpec(
                    ContributionKind.DEFINITION,
                    LeanRole.CONTEXT,
                    (SourceFile(path=f"Noise/M{i}.lean", content=f"def n{i} := {i}\n"),),
                    f"Noise/M{i}.lean",
                ),
            )
        )
    index = _index_from_entries(entries)
    built = build_verification_request(root_ref, index)
    assert not isinstance(built, VerificationCliResult)
    request, meta = built
    assert meta.role is LeanRole.PROOF and len(request.context.artifacts) == 1
    sources = request.context.artifacts[0].sources
    assert len(sources) == 1 and sources[0].path == "Pkg/Main.lean"
    assert sources[0].content == b"theorem ok : True := trivial\r\n"


def test_verification_axiom_undischargeable_and_transitive_refutation() -> None:
    ax = _single(0, _Single(ContributionKind.AXIOM, "Ax/Post.lean", "axiom pAx : False\n", "pAx"))
    ax_ref = artifact_ref(ax.transaction.envelopes[0])
    prf = _single(
        1,
        _Single(
            ContributionKind.PROOF,
            "Ax/Use.lean",
            "import Ax.Post\ntheorem u : False := pAx\n",
            "u",
            assumptions=(ax_ref,),
        ),
    )
    prf_ref = artifact_ref(prf.transaction.envelopes[0])
    base_idx = _index_from_entries([ax, prf])
    built_ax = build_verification_request(ax_ref, base_idx)
    assert not isinstance(built_ax, VerificationCliResult)
    assert isinstance(built_ax[0].context.artifacts[0], Axiom)
    assert _run_offline_verify(ax_ref, base_idx).status is AssessmentStatus.WELL_FORMED
    assert _run_offline_verify(prf_ref, base_idx).status is AssessmentStatus.CONDITIONAL

    ref_e = _single(
        2,
        _Single(
            ContributionKind.COUNTEREXAMPLE,
            "Ax/Ref.lean",
            "theorem r : False -> False := id\n",
            "r",
            target=ax_ref,
        ),
    )
    refuted_idx = _index_from_entries([ax, prf, ref_e])
    assert _run_offline_verify(ax_ref, refuted_idx).status is AssessmentStatus.FAILED
    prf_refuted = _run_offline_verify(prf_ref, refuted_idx)
    assert prf_refuted.status is AssessmentStatus.FAILED and prf_refuted.reason == "refuted"


def test_verification_dispute_interceptor_emits_critical_log(
    caplog: pytest.LogCaptureFixture,
) -> None:
    c = _single(
        0, _Single(ContributionKind.CLAIM, "Disp/C.lean", "theorem c : True := by sorry\n", "c")
    )
    c_ref = artifact_ref(c.transaction.envelopes[0])
    p1 = _single(
        1,
        _Single(
            ContributionKind.PROOF, "Disp/P1.lean", "theorem p1 : True := trivial\n", "p1", c_ref
        ),
    )
    p2 = _single(
        2,
        _Single(
            ContributionKind.PROOF, "Disp/P2.lean", "theorem p2 : True := trivial\n", "p2", c_ref
        ),
    )
    caplog.set_level(logging.CRITICAL, logger="discovery_net.entrypoints.verification")
    disp_store = _DisputingFirstPinStore(MemoryCheckStore(), dispute_pin_index=3)
    res_disp = _run_offline_verify(c_ref, _index_from_entries([c, p1, p2]), store=disp_store)
    assert res_disp.status is AssessmentStatus.VERIFIED and res_disp.dispute_detected is True
    assert any("CheckStore dispute detected" in rec.message for rec in caplog.records)


def test_verification_conflicts_emit_critical_log(caplog: pytest.LogCaptureFixture) -> None:
    c = _single(
        0, _Single(ContributionKind.CLAIM, "Disp/C.lean", "theorem c : True := by sorry\n", "c")
    )
    c_ref = artifact_ref(c.transaction.envelopes[0])
    p1 = _single(
        1,
        _Single(
            ContributionKind.PROOF, "Disp/P1.lean", "theorem p1 : True := trivial\n", "p1", c_ref
        ),
    )
    r1 = _single(
        2,
        _Single(
            ContributionKind.COUNTEREXAMPLE,
            "Disp/R.lean",
            "theorem r : True -> False := by sorry\n",
            "r",
            c_ref,
        ),
    )
    caplog.set_level(logging.CRITICAL, logger="discovery_net.entrypoints.verification")
    res_conf = _run_offline_verify(c_ref, _index_from_entries([c, p1, r1]))
    assert res_conf.status is AssessmentStatus.FAILED and res_conf.conflicts == (c_ref,)
    assert any("Conflicting grounded proof and refutation" in rec.message for rec in caplog.records)


def test_verification_limit_exceeded_and_flock_contention(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    entry = _lean_entry(
        0,
        _LeanEntrySpec(
            ContributionKind.PROOF,
            LeanRole.PROOF,
            (SourceFile(path="Lim/P.lean", content="theorem p : True := trivial\n"),),
            "Lim/P.lean",
            declaration="p",
        ),
    )
    ref = artifact_ref(entry.transaction.envelopes[0])
    ledger_path = tmp_path / "lim.sqlite"
    SQLiteArtifactLedgerStore(path=ledger_path).save(
        ArtifactLedgerSnapshot(height=1, entries=(entry,))
    )

    with patch("discovery_net.entrypoints._verification.LocalEngine.operation") as mock_op:
        mock_verifier = MagicMock()
        mock_verifier.verify.return_value = LimitExceeded("checking", "operation", "deadline")
        mock_op.return_value.__enter__.return_value = mock_verifier
        built = build_verification_request(ref, _index_from_entries([entry]))
        assert not isinstance(built, VerificationCliResult)
        run_cfg = _EngineRunConfig(VerificationCliOptions(), 512 * 1024 * 1024, 30.0, _Timings())
        res = _run_engine_verify(built[0], built[1], run_cfg, _FakeChecker(), MemoryCheckStore())
    assert (
        res.status is AssessmentStatus.UNVERIFIABLE and res.reason == "checking:operation:deadline"
    )

    cache_dir = tmp_path / "locked_cache"
    with DiskCheckStore(cache_dir):
        exit_code = main(
            ("verify", "--ledger-path", str(ledger_path), "--cache-dir", str(cache_dir), ref)
        )
    assert exit_code == 1 and "locked by another process" in capsys.readouterr().err


def test_draft_and_committed_proof_share_assumption_and_refutation_verdicts() -> None:
    axiom, proof, refutation = _live_axiom_chain("leanprover/lean4:v4.36.0")
    ref = artifact_ref(proof.transaction.envelopes[0])
    indexed = _index_from_entries([axiom, proof]).get(ref)
    assert indexed is not None
    draft = indexed.contribution_detail
    for witnesses, status in (
        ([], AssessmentStatus.CONDITIONAL),
        ([refutation], AssessmentStatus.FAILED),
    ):
        local = _run_offline_verify(draft, _index_from_entries([axiom, *witnesses]))
        committed = _run_offline_verify(ref, _index_from_entries([axiom, proof, *witnesses]))
        assert local.status is status
        assert local == replace(committed, artifact_ref=ArtifactRef("draft"))


def test_draft_rejects_ambiguous_entrypoint_and_missing_or_invalid_references(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    source = tmp_path / "proof.lean"
    source.write_text("theorem result : True := trivial\n", encoding="utf-8")
    args = ("verify-draft", f"--file=Demo/Proof.lean={source}", "--lean-declaration=result")
    assert main((*args, f"--file=Demo/Other.lean={source}")) == 1
    assert "--lean-entrypoint" in capsys.readouterr().err
    for flag in ("--lean-target", "--lean-dependency", "--lean-assumption"):
        assert main((*args, flag, PARENT_REF)) == 1
        assert "--ledger-path" in capsys.readouterr().err

    axiom = _single(0, _Single(ContributionKind.AXIOM, "Demo/A.lean", "axiom a : True\n", "a"))
    ref = artifact_ref(axiom.transaction.envelopes[0])
    ledger = _save_entries(tmp_path / "ledger.sqlite", (axiom,))
    linked = (*args, f"--ledger-path={ledger}")
    assert main((*linked, "--lean-target", ref)) == 1
    assert "must be a claim" in capsys.readouterr().err
    assert main((*linked, "--lean-dependency", PARENT_REF)) == 1
    assert f"--lean-dependency {PARENT_REF}" in capsys.readouterr().err
    assert main((*linked, "--lean-assumption", ref, "--lean-toolchain=other")) == 1
    assert "does not match" in capsys.readouterr().err


def test_undecodable_cache_home_disables_default_cache(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("XDG_CACHE_HOME", "/cache/\udcff")
    assert _checker_cache_dir() is None


@pytest.mark.parametrize("use_checker_cache", [False, True])
@pytest.mark.parametrize("disk_proofs", [False, True])
def test_cli_checker_cache_is_independent_of_proof_store(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, use_checker_cache: bool, disk_proofs: bool
) -> None:
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    source = tmp_path / "proof.lean"
    source.write_text("theorem p : True := trivial\n", encoding="utf-8")
    args = ["verify-draft", f"--file=Proof.lean={source}", "--lean-declaration=p"]
    if disk_proofs:
        args.append(f"--cache-dir={tmp_path / 'proofs'}")
    if not use_checker_cache:
        args.append("--no-checker-cache")
    with patch("discovery_net.entrypoints._verification.LeanArtifactChecker") as checker:
        checker.return_value.warm_up.return_value = Incomplete("sandbox_unavailable")
        assert main(args) == 1
        expected = tmp_path / "discovery-net/checker" if use_checker_cache else None
        assert checker.call_args.args[0].checker_cache_dir == expected


@requires_lean_436
def test_cli_verify_draft_ignores_import_after_bare_cr_in_line_comment(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    source = tmp_path / "proof.lean"
    source.write_bytes(b"-- note\rimport Missing\ntheorem result : True := trivial\n")
    args = (
        "verify-draft",
        f"--lean-binary={_LEAN_436_BIN}",
        f"--file=Demo/Proof.lean={source}",
        "--lean-declaration=result",
        "--require-verified",
    )
    assert main(args) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "verified"


@requires_lean_436
def test_cli_verify_draft_checks_the_exact_claim_without_changing_the_ledger(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    claim = _single(
        0,
        _Single(
            ContributionKind.CLAIM, "Demo/Claim.lean", "theorem c : 2 + 2 = 4 := by sorry\n", "c"
        ),
    )
    target = artifact_ref(claim.transaction.envelopes[0])
    ledger = _save_entries(tmp_path / "ledger.sqlite", (claim,))
    before = ledger.read_bytes()
    source = tmp_path / "proof.lean"
    args = (
        "verify-draft",
        f"--lean-binary={_LEAN_436_BIN}",
        f"--file=Demo/Proof.lean={source}",
        "--lean-declaration=result",
        "--require-verified",
        f"--cache-dir={tmp_path / 'cache'}",
    )
    source.write_text("theorem result : True := trivial\n", encoding="utf-8")
    assert main(args) == 0
    standalone = json.loads(capsys.readouterr().out)
    assert standalone["artifact_ref"] == "draft" and standalone["target"] is None
    assert standalone["status"] == "verified"

    targeted = (*args, f"--ledger-path={ledger}", f"--lean-target={target}")
    assert main(targeted) == 1
    mismatch = json.loads(capsys.readouterr().out)
    assert mismatch["status"] == "failed" and mismatch["target"] == target
    source.write_text("theorem result : 2 + 2 = 4 := rfl\n", encoding="utf-8")
    assert main(targeted) == 0
    assert json.loads(capsys.readouterr().out) == {**standalone, "target": target}
    assert ledger.read_bytes() == before


@requires_lean_436
def test_cli_verify_checks_a_committed_lean_proof_against_local_ledger(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert _LEAN_436 is not None
    lean_bin, tc = _LEAN_436
    proof_entry = _single(
        0,
        _Single(
            ContributionKind.PROOF,
            "CliVerify/Main.lean",
            "theorem two_plus_two : 2 + 2 = 4 := rfl\n",
            "two_plus_two",
            toolchain=tc,
        ),
    )
    proof_ref = artifact_ref(proof_entry.transaction.envelopes[0])
    ledger_path = _save_entries(tmp_path / "lean_ledger.sqlite", (proof_entry,))
    exit_code = main(
        ("verify", f"--ledger-path={ledger_path}", f"--lean-binary={lean_bin}", proof_ref)
    )
    captured = capsys.readouterr()
    assert exit_code == 0 and captured.err == ""
    assert json.loads(captured.out) == {
        "artifact_ref": proof_ref,
        "status": "verified",
        "role": "proof",
        "declaration": "two_plus_two",
        "target": None,
        "open_premises": [],
        "conflicts": [],
        "dispute_detected": False,
        "reason": None,
    }


def test_mathlib_statement_and_proof_on_existing_ledger_format(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    s_code = "import Mathlib.Data.Nat.Prime.Basic\ntheorem claim : Nat.Prime 17 := by sorry\n"
    statement = _single(0, _Single(ContributionKind.CLAIM, "Primes/claim.lean", s_code, "claim"))
    target = artifact_ref(statement.transaction.envelopes[0])
    p_code = "import Mathlib.Tactic.NormNum.Prime\ntheorem proof17 : Nat.Prime 17 := by norm_num\n"
    proof = _single(
        1, _Single(ContributionKind.PROOF, "Primes/proof17.lean", p_code, "proof17", target)
    )
    _assert_tx_accepted((statement, proof))
    root = os.environ.get("DISCOVERY_NET_TEST_MATHLIB")
    if not root:
        pytest.skip("set DISCOVERY_NET_TEST_MATHLIB to the pinned checkout for kernel replay")
    if _LEAN_436 is None:
        pytest.skip("Pinned Lean 4.36.0 executable is not installed")
    ledger_path = _save_entries(tmp_path / "mathlib.sqlite", (statement, proof))
    ref = artifact_ref(proof.transaction.envelopes[0])
    args = (
        "verify",
        "--require-verified",
        f"--ledger-path={ledger_path}",
        f"--lean-binary={_LEAN_436[0]}",
        f"--mathlib-root={root}",
        ref,
    )
    assert main(args) == 0
    out = cast(dict[str, object], json.loads(capsys.readouterr().out))
    assert out["status"] == "verified" and out["target"] == target
    assert (
        out["open_premises"] == [] and out["conflicts"] == [] and out["dispute_detected"] is False
    )


@requires_lean_436
def test_cli_verify_handles_readonly_ledger_and_well_formed_exit_codes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert _LEAN_436 is not None
    lean_bin, toolchain = _LEAN_436
    ctx_entry = _lean_entry(
        0,
        _LeanEntrySpec(
            ContributionKind.DEFINITION,
            LeanRole.CONTEXT,
            (SourceFile(path="CliRo/Defs.lean", content="def inc (n : Nat) : Nat := n + 1\n"),),
            "CliRo/Defs.lean",
            toolchain=toolchain,
        ),
    )
    ctx_ref = artifact_ref(ctx_entry.transaction.envelopes[0])
    ledger_path = tmp_path / "readonly_ledger.sqlite"
    SQLiteArtifactLedgerStore(path=ledger_path).save(
        ArtifactLedgerSnapshot(height=1, entries=(ctx_entry,))
    )
    ledger_path.chmod(0o444)
    try:
        base = ("verify", "--ledger-path", str(ledger_path), "--lean-binary", lean_bin)
        assert main((*base, ctx_ref)) == 0
        payload = cast(dict[str, object], json.loads(capsys.readouterr().out))
        assert payload["status"] == "well_formed" and payload["dispute_detected"] is False
        assert main((*base, "--require-verified", ctx_ref)) == 1
        assert json.loads(capsys.readouterr().out)["status"] == "well_formed"
    finally:
        ledger_path.chmod(0o644)


@requires_lean_436
def test_cli_verify_cache_dir_persistent_reuse_and_replay_modes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert _LEAN_436 is not None
    lean_bin, toolchain = _LEAN_436
    proof_entry = _lean_entry(
        0,
        _LeanEntrySpec(
            ContributionKind.PROOF,
            LeanRole.PROOF,
            (SourceFile(path="CacheDemo/Main.lean", content="theorem ok : 1 + 1 = 2 := rfl\n"),),
            "CacheDemo/Main.lean",
            declaration="ok",
            toolchain=toolchain,
        ),
    )
    ref = artifact_ref(proof_entry.transaction.envelopes[0])
    ledger_path = tmp_path / "cache_ledger.sqlite"
    SQLiteArtifactLedgerStore(path=ledger_path).save(
        ArtifactLedgerSnapshot(height=1, entries=(proof_entry,))
    )
    empty_cache, warm_cache = tmp_path / "empty_cache", tmp_path / "warm_cache"
    base = ("verify", "--ledger-path", str(ledger_path), "--lean-binary", lean_bin)

    assert main((*base, "--cache-dir", str(empty_cache), "--mode", "replay", ref)) == 1
    replay_miss = cast(dict[str, object], json.loads(capsys.readouterr().out))
    assert replay_miss["status"] == "unverifiable" and replay_miss["reason"] == "missing_record"

    assert main((*base, "--cache-dir", str(warm_cache), ref)) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "verified"

    assert main((*base, "--cache-dir", str(warm_cache), "--mode", "replay", ref)) == 0
    replayed = cast(dict[str, object], json.loads(capsys.readouterr().out))
    assert replayed["status"] == "verified" and replayed["dispute_detected"] is False


def _live_axiom_chain(
    tc: str,
) -> tuple[ArtifactLedgerEntry, ArtifactLedgerEntry, ArtifactLedgerEntry]:
    ax_files = (
        SourceFile(path="LiveAx/Post.lean", content="axiom badAx : (1 : Nat) = 2\n"),
        SourceFile(path="README.md", content="Human notes ignored by Lean.\n"),
    )
    ax_spec = _LeanEntrySpec(
        ContributionKind.AXIOM,
        LeanRole.STATEMENT,
        ax_files,
        "LiveAx/Post.lean",
        "badAx",
        toolchain=tc,
    )
    ax = _lean_entry(0, ax_spec)
    ax_ref = artifact_ref(ax.transaction.envelopes[0])
    use_code = "import LiveAx.Post\ntheorem useBad : (1 : Nat) = 2 := badAx\n"
    prf_spec = _Single(
        ContributionKind.PROOF,
        "LiveAx/Use.lean",
        use_code,
        "useBad",
        assumptions=(ax_ref,),
        toolchain=tc,
    )
    ref_code = "theorem refBad : (1 : Nat) = 2 -> False := by decide\n"
    ref_spec = _Single(
        ContributionKind.COUNTEREXAMPLE, "LiveAx/Ref.lean", ref_code, "refBad", ax_ref, toolchain=tc
    )
    return ax, _single(1, prf_spec), _single(2, ref_spec)


@requires_lean_436
def test_cli_verify_axiom_readme_and_transitive_assumption_refutation(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert _LEAN_436 is not None
    lean_bin, tc = _LEAN_436
    ax_entry, prf_entry, ref_entry = _live_axiom_chain(tc)
    ax_ref = artifact_ref(ax_entry.transaction.envelopes[0])
    prf_ref = artifact_ref(prf_entry.transaction.envelopes[0])
    open_path = _save_entries(tmp_path / "live_ax_open.sqlite", (ax_entry, prf_entry))
    assert main(("verify", f"--ledger-path={open_path}", f"--lean-binary={lean_bin}", ax_ref)) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "well_formed"

    ledger_path = _save_entries(tmp_path / "live_ax.sqlite", (ax_entry, prf_entry, ref_entry))
    base = ("verify", f"--ledger-path={ledger_path}", f"--lean-binary={lean_bin}")
    assert main((*base, ax_ref)) == 1 and json.loads(capsys.readouterr().out)["status"] == "failed"
    assert main((*base, prf_ref)) == 1 and json.loads(capsys.readouterr().out)["status"] == "failed"


def _run_with_checker(
    root: ArtifactRef,
    entries: list[ArtifactLedgerEntry],
    checker: _FakeChecker,
    store: MemoryCheckStore | None = None,
) -> VerificationCliResult:
    built = build_verification_request(root, _index_from_entries(entries))
    assert not isinstance(built, VerificationCliResult)
    run_cfg = _EngineRunConfig(VerificationCliOptions(), 512 * 1024 * 1024, 30.0, _Timings())
    return _run_engine_verify(
        built[0], built[1], run_cfg, checker, MemoryCheckStore() if store is None else store
    )


def test_cli_cache_hit_refuted_proof_emits_refuted_not_sibling_compile_failed() -> None:
    ax = _single(0, _Single(ContributionKind.AXIOM, "RefHit/Ax.lean", "axiom a : False\n", "a"))
    ax_ref = artifact_ref(ax.transaction.envelopes[0])
    prf_spec = _Single(
        ContributionKind.PROOF,
        "RefHit/P.lean",
        "import RefHit.Ax\ntheorem p : False := a\n",
        "p",
        assumptions=(ax_ref,),
    )
    prf = _single(1, prf_spec)
    prf_ref = artifact_ref(prf.transaction.envelopes[0])
    ref_bad = _single(
        2,
        _Single(
            ContributionKind.COUNTEREXAMPLE,
            "RefHit/RBad.lean",
            "theorem rb : False -> False := id\n",
            "rb",
            target=ax_ref,
        ),
    )
    ref_ok = _single(
        3,
        _Single(
            ContributionKind.COUNTEREXAMPLE,
            "RefHit/ROk.lean",
            "theorem rok : False -> False := id\n",
            "rok",
            target=ax_ref,
        ),
    )
    store = MemoryCheckStore()
    warm = _run_offline_verify(prf_ref, _index_from_entries([ax, prf]), store=store)
    assert warm.status is AssessmentStatus.CONDITIONAL
    checker = _FakeChecker(
        outcomes={str(artifact_ref(ref_bad.transaction.envelopes[0])): Rejected("compile_failed")}
    )
    res = _run_with_checker(prf_ref, [ax, prf, ref_bad, ref_ok], checker, store)
    assert res.status is AssessmentStatus.FAILED and res.reason == "refuted"


def test_cli_replay_miss_and_rejected_bundle_reasons(tmp_path: Path) -> None:
    p = _single(
        0, _Single(ContributionKind.PROOF, "Rep/P.lean", "theorem p : True := trivial\n", "p")
    )
    p_ref = artifact_ref(p.transaction.envelopes[0])
    built = build_verification_request(p_ref, _index_from_entries([p]))
    assert not isinstance(built, VerificationCliResult)
    opts_replay = VerificationCliOptions(cache_dir=tmp_path / "cache", mode="replay")
    replay_cfg = _EngineRunConfig(opts_replay, 512 * 1024 * 1024, 30.0, _Timings())
    miss_res = _run_engine_verify(
        built[0], built[1], replay_cfg, _FakeChecker(), MemoryCheckStore()
    )
    assert miss_res.status is AssessmentStatus.UNVERIFIABLE and miss_res.reason == "missing_record"

    rej_store = MemoryCheckStore()
    _run_engine_verify(
        built[0],
        built[1],
        _EngineRunConfig(VerificationCliOptions(), 512 * 1024 * 1024, 30.0, _Timings()),
        _FakeChecker(reject_refs=frozenset({str(p_ref)})),
        rej_store,
    )
    bundle_miss = _run_engine_verify(built[0], built[1], replay_cfg, _FakeChecker(), rej_store)
    assert (
        bundle_miss.status is AssessmentStatus.UNVERIFIABLE
        and bundle_miss.reason == "missing_bundle"
    )


def test_cli_planning_failure_emits_exact_cause() -> None:
    bad_imp = _single(
        1,
        _Single(
            ContributionKind.PROOF,
            "Rep/BadImp.lean",
            "import Lean.Meta\ntheorem b : True := trivial\n",
            "b",
        ),
    )
    bad_imp_ref = artifact_ref(bad_imp.transaction.envelopes[0])
    imp_res = _run_offline_verify(bad_imp_ref, _index_from_entries([bad_imp]))
    assert imp_res.status is AssessmentStatus.FAILED and imp_res.reason == "unsupported_import"


def test_cli_replay_requires_cache_dir_cgroup_root_wiring_and_runtime_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(ValueError, match="--mode replay requires --cache-dir"):
        VerificationCliOptions(mode="replay", cache_dir=None)

    entry = _single(
        0, _Single(ContributionKind.PROOF, "Cg/P.lean", "theorem p : True := trivial\n", "p")
    )
    ref = artifact_ref(entry.transaction.envelopes[0])
    ledger_path = _save_entries(tmp_path / "cg.sqlite", (entry,))

    assert main(("verify", "--ledger-path", str(ledger_path), "--mode", "replay", ref)) == 1
    assert "--mode replay requires --cache-dir" in capsys.readouterr().err

    cg_dir = tmp_path / "custom-cgroup"
    captured_options: list[VerificationCliOptions] = []

    def _capture(
        art_ref: ArtifactRef, _index: KnowledgeGraphIndex, opts: VerificationCliOptions
    ) -> VerificationCliResult:
        captured_options.append(opts)
        return VerificationCliResult(art_ref, AssessmentStatus.VERIFIED, role=LeanRole.PROOF)

    with patch("discovery_net.entrypoints.cli.verify_ledger_artifact", side_effect=_capture):
        rc = main(("verify", "--ledger-path", str(ledger_path), "--cgroup-root", str(cg_dir), ref))
    assert rc == 0 and capsys.readouterr().err == ""
    assert len(captured_options) == 1 and captured_options[0].cgroup_root == cg_dir

    with patch(
        "discovery_net.entrypoints.cli.verify_ledger_artifact",
        side_effect=RuntimeError("unexpected engine fault"),
    ):
        assert main(("verify", "--ledger-path", str(ledger_path), ref)) == 1
    assert "unexpected engine fault" in capsys.readouterr().err


def test_cli_exits_nonzero_on_dispute_detected_even_when_verified(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    entry = _single(
        0, _Single(ContributionKind.PROOF, "DispExit/P.lean", "theorem p : True := trivial\n", "p")
    )
    ref = artifact_ref(entry.transaction.envelopes[0])
    ledger_path = _save_entries(tmp_path / "disp_exit.sqlite", (entry,))
    disputed_verified = VerificationCliResult(
        ref,
        AssessmentStatus.VERIFIED,
        role=LeanRole.PROOF,
        declaration="p",
        dispute_detected=True,
    )
    disputed_well_formed = VerificationCliResult(
        ref,
        AssessmentStatus.WELL_FORMED,
        role=LeanRole.CONTEXT,
        dispute_detected=True,
    )
    for res, extra in (
        (disputed_verified, ()),
        (disputed_verified, ("--require-verified",)),
        (disputed_well_formed, ()),
    ):
        with patch("discovery_net.entrypoints.cli.verify_ledger_artifact", return_value=res):
            assert main(("verify", "--ledger-path", str(ledger_path), *extra, ref)) == 1
        payload = cast(dict[str, object], json.loads(capsys.readouterr().out))
        assert payload["dispute_detected"] is True


def test_sqlite_ledger_reader_disables_trusted_schema(tmp_path: Path) -> None:
    entry = _single(0, _Single(ContributionKind.DEFINITION, "Ro/D.lean", "def x := 1\n"))
    ledger_path = _save_entries(tmp_path / "trusted_schema.sqlite", (entry,))
    ledger_path.chmod(0o444)
    try:
        reader = SQLiteArtifactLedgerReader(path=ledger_path)
        conn = reader._connect()
        try:
            assert conn.execute("PRAGMA trusted_schema").fetchone() == (0,)
        finally:
            conn.close()
        assert len(reader.updates_after(0).entries) == 1
    finally:
        ledger_path.chmod(0o644)


def _slice_pair_index() -> tuple[ArtifactRef, KnowledgeGraphIndex]:
    d1 = _single(0, _Single(ContributionKind.DEFINITION, "Sl/D1.lean", "def a := 1\n"))
    d1_ref = artifact_ref(d1.transaction.envelopes[0])
    d2 = _lean_entry(
        1,
        _LeanEntrySpec(
            ContributionKind.DEFINITION,
            LeanRole.CONTEXT,
            (SourceFile(path="Sl/D2.lean", content="import Sl.D1\ndef b := a + 1\n"),),
            "Sl/D2.lean",
            dependencies=(d1_ref,),
        ),
    )
    return artifact_ref(d2.transaction.envelopes[0]), _index_from_entries([d1, d2])


def test_slice_request_skips_witnesses_and_converts_root_once() -> None:
    d2_ref, idx = _slice_pair_index()
    with (
        patch(
            "discovery_net.entrypoints._verification_slice._index_reverse_witnesses",
            side_effect=AssertionError("Definition slicing must skip reverse witness scan"),
        ),
        patch(
            "discovery_net.entrypoints._verification_slice.convert_contribution",
            wraps=convert_contribution,
        ) as spy_convert,
    ):
        ready = slice_request(d2_ref, idx)
    assert isinstance(ready, SliceReady)
    assert len(ready.request.context.artifacts) == 2
    converted_refs = [call.args[0] for call in spy_convert.call_args_list]
    assert converted_refs.count(d2_ref) == 1


def test_slice_request_enforces_artifact_byte_and_deadline_bounds() -> None:
    d2_ref, idx = _slice_pair_index()
    too_many = slice_request(d2_ref, idx, max_artifacts=1)
    assert isinstance(too_many, SliceRejected) and too_many.reason == "context_too_large"
    assert too_many.kind == "operational"
    assert too_many.meta is not None and too_many.meta.artifact_ref == d2_ref
    direct_too_many = slice_verification_context(d2_ref, idx, max_artifacts=1)
    assert (
        isinstance(direct_too_many, SliceRejected)
        and direct_too_many.reason == "context_too_large"
        and direct_too_many.kind == "operational"
    )
    too_big = slice_request(d2_ref, idx, max_source_bytes=5)
    assert isinstance(too_big, SliceRejected) and too_big.reason == "context_too_large"
    assert too_big.kind == "operational"
    timed_out = slice_request(d2_ref, idx, deadline_monotonic=0.0)
    assert isinstance(timed_out, SliceRejected) and timed_out.reason == "slice_timeout"
    assert timed_out.kind == "operational"
    built_timeout = build_verification_request(d2_ref, idx, deadline_monotonic=0.0)
    assert isinstance(built_timeout, VerificationCliResult)
    assert (
        built_timeout.status is AssessmentStatus.UNVERIFIABLE
        and built_timeout.reason == "slice_timeout"
    )


def test_slice_request_rejects_incoherent_lean_role() -> None:
    stmt = _single(
        2,
        _Single(ContributionKind.CLAIM, "Sl/Inc.lean", "theorem x : True := by sorry\n", "x"),
    )
    inc_ref = artifact_ref(stmt.transaction.envelopes[0])
    inc_idx = _index_from_entries([stmt])
    indexed_stmt = inc_idx.get(inc_ref)
    assert indexed_stmt is not None and isinstance(indexed_stmt.artifact, Contribution)
    object.__setattr__(indexed_stmt.artifact, "kind", ContributionKind.PROOF)
    inc_sliced = slice_request(inc_ref, inc_idx)
    assert isinstance(inc_sliced, SliceRejected) and inc_sliced.reason == "incoherent_lean_role"
    assert inc_sliced.kind == "invalid"
    assert inc_sliced.meta is not None and inc_sliced.meta.role is LeanRole.STATEMENT


def test_open_store_cache_floor_and_warm_up_failures() -> None:
    cfg = LeanCheckerConfig()
    with pytest.raises(ValueError, match="4x max_bundle_bytes"):
        _open_store(VerificationCliOptions(cache_max_bytes=cfg.max_bundle_bytes * 4 - 1), cfg)

    meta = RootMetadata(PARENT_REF, LeanRole.PROOF, "p", None)
    checker_inc = MagicMock(spec=LeanArtifactChecker)
    checker_inc.warm_up.return_value = Incomplete("sandbox_unavailable")
    res_inc = _warm_up_checker(checker_inc, Budget(Limits.default(seconds=10.0)), meta)
    assert isinstance(res_inc, VerificationCliResult)
    assert (
        res_inc.status is AssessmentStatus.UNVERIFIABLE and res_inc.reason == "sandbox_unavailable"
    )

    checker_exc = MagicMock(spec=LeanArtifactChecker)
    checker_exc.warm_up.configure_mock(side_effect=BudgetExceeded("operation", "deadline"))
    res_exc = _warm_up_checker(checker_exc, Budget(Limits.default(seconds=10.0)), meta)
    assert isinstance(res_exc, VerificationCliResult)
    assert res_exc.reason == "warm_up:operation:deadline"

    clock_val = [100.0]

    def _advancing_warm(*, budget: Budget) -> None:
        del budget
        clock_val[0] = 200.0

    checker_zero = MagicMock(spec=LeanArtifactChecker)
    checker_zero.warm_up.configure_mock(side_effect=_advancing_warm)
    res_zero = _warm_up_checker(
        checker_zero, Budget(Limits.default(seconds=10.0), _clock=lambda: clock_val[0]), meta
    )
    assert isinstance(res_zero, VerificationCliResult)
    assert res_zero.reason == "warm_up:operation:deadline"


def test_verify_ledger_artifact_deducts_slice_and_startup_budget() -> None:
    entry = _single(0, _Single(ContributionKind.DEFINITION, "Ded/D.lean", "def x := 1\n"))
    ref = artifact_ref(entry.transaction.envelopes[0])
    idx = _index_from_entries([entry])
    base = time.monotonic()
    with patch(
        "discovery_net.entrypoints._verification.monotonic",
        side_effect=iter((base, base + 25.0)),
    ):
        res_slice = verify_ledger_artifact(
            ref, idx, VerificationCliOptions(total_timeout_seconds=5.0)
        )
    assert res_slice.status is AssessmentStatus.UNVERIFIABLE and res_slice.reason == "slice_timeout"
    with patch(
        "discovery_net.entrypoints._verification.monotonic",
        side_effect=iter((base, base + 1.0, base + 25.0)),
    ):
        res_startup = verify_ledger_artifact(
            ref, idx, VerificationCliOptions(total_timeout_seconds=5.0)
        )
    assert (
        res_startup.status is AssessmentStatus.UNVERIFIABLE
        and res_startup.reason == "startup:operation:deadline"
    )


def test_cli_reason_chain_resolves_blocked_replay_miss(tmp_path: Path) -> None:
    claim = _single(
        0, _Single(ContributionKind.CLAIM, "Ch/C.lean", "theorem c : True := by sorry\n", "c")
    )
    claim_ref = artifact_ref(claim.transaction.envelopes[0])
    prf = _single(
        1,
        _Single(
            ContributionKind.PROOF, "Ch/P.lean", "theorem p : True := trivial\n", "p", claim_ref
        ),
    )
    prf_ref = artifact_ref(prf.transaction.envelopes[0])
    built_p = build_verification_request(prf_ref, _index_from_entries([claim, prf]))
    assert not isinstance(built_p, VerificationCliResult)
    res_replay = _run_engine_verify(
        built_p[0],
        built_p[1],
        _EngineRunConfig(
            VerificationCliOptions(cache_dir=tmp_path / "c", mode="replay"),
            512 * 1024 * 1024,
            30.0,
            _Timings(),
        ),
        _FakeChecker(),
        MemoryCheckStore(),
    )
    assert (
        res_replay.status is AssessmentStatus.UNVERIFIABLE and res_replay.reason == "missing_record"
    )


def test_cli_reason_chain_resolves_blocked_mathlib_unavailable() -> None:
    dep = _single(2, _Single(ContributionKind.DEFINITION, "Ch/D.lean", "def d := 1\n"))
    dep_ref = artifact_ref(dep.transaction.envelopes[0])
    p_dep = _lean_entry(
        3,
        _LeanEntrySpec(
            ContributionKind.PROOF,
            LeanRole.PROOF,
            (SourceFile(path="Ch/PD.lean", content="import Ch.D\ntheorem pd : True := trivial\n"),),
            "Ch/PD.lean",
            declaration="pd",
            dependencies=(dep_ref,),
        ),
    )
    p_dep_ref = artifact_ref(p_dep.transaction.envelopes[0])
    built_pd = build_verification_request(p_dep_ref, _index_from_entries([dep, p_dep]))
    assert not isinstance(built_pd, VerificationCliResult)

    class _MathlibUnavailChecker(_FakeChecker):
        def compile_and_check(self, request: CheckRequest, *, budget: Budget) -> CompileResult:
            if str(request.artifact.ref) == str(dep_ref):
                budget.charge(1)
                return Incomplete("mathlib_unavailable")
            return super().compile_and_check(request, budget=budget)

    res_ml = _run_engine_verify(
        built_pd[0],
        built_pd[1],
        _EngineRunConfig(VerificationCliOptions(), 512 * 1024 * 1024, 30.0, _Timings()),
        _MathlibUnavailChecker(),
        MemoryCheckStore(),
    )
    assert res_ml.status is AssessmentStatus.UNVERIFIABLE and res_ml.reason == "mathlib_unavailable"


def test_cli_reason_rejected_prerequisite_does_not_clobber_timeout() -> None:
    c = _single(
        0, _Single(ContributionKind.CLAIM, "Clb/C.lean", "theorem c : True := by sorry\n", "c")
    )
    c_ref = artifact_ref(c.transaction.envelopes[0])
    bad_d = _single(1, _Single(ContributionKind.DEFINITION, "Clb/BadD.lean", "def x := 1\n"))
    bad_d_ref = artifact_ref(bad_d.transaction.envelopes[0])
    p1 = _single(
        2,
        _Single(
            ContributionKind.PROOF, "Clb/P1.lean", "theorem p1 : True := trivial\n", "p1", c_ref
        ),
    )
    p1_ref = artifact_ref(p1.transaction.envelopes[0])
    p2_src = SourceFile(
        path="Clb/P2.lean", content="import Clb.BadD\ntheorem p2 : True := trivial\n"
    )
    p2 = _lean_entry(
        3,
        _LeanEntrySpec(
            ContributionKind.PROOF,
            LeanRole.PROOF,
            (p2_src,),
            "Clb/P2.lean",
            "p2",
            c_ref,
            (bad_d_ref,),
        ),
    )
    checker = _FakeChecker(
        outcomes={str(p1_ref): Incomplete("timeout"), str(bad_d_ref): Rejected("compile_failed")}
    )
    res_c = _run_with_checker(c_ref, [c, bad_d, p1, p2], checker)
    assert res_c.status is AssessmentStatus.UNVERIFIABLE and res_c.reason == "timeout"


def test_cli_reason_refuted_blocked_proof_reports_refuted() -> None:
    ax = _single(4, _Single(ContributionKind.AXIOM, "Clb/Ax.lean", "axiom a : False\n", "a"))
    ax_ref = artifact_ref(ax.transaction.envelopes[0])
    ref_ax = _single(
        5,
        _Single(
            ContributionKind.COUNTEREXAMPLE,
            "Clb/Ref.lean",
            "theorem r : False -> False := id\n",
            "r",
            ax_ref,
        ),
    )
    inc_d = _single(6, _Single(ContributionKind.DEFINITION, "Clb/IncD.lean", "def y := 1\n"))
    inc_d_ref = artifact_ref(inc_d.transaction.envelopes[0])
    p_src = SourceFile(path="Clb/PBlk.lean", content="import Clb.IncD\ntheorem pb : False := a\n")
    p_blk = _lean_entry(
        7,
        _LeanEntrySpec(
            ContributionKind.PROOF,
            LeanRole.PROOF,
            (p_src,),
            "Clb/PBlk.lean",
            "pb",
            None,
            (inc_d_ref,),
            (ax_ref,),
        ),
    )
    p_blk_ref = artifact_ref(p_blk.transaction.envelopes[0])

    class _IncDepChecker(_FakeChecker):
        def compile_and_check(self, request: CheckRequest, *, budget: Budget) -> CompileResult:
            if str(request.artifact.ref) == str(inc_d_ref):
                budget.charge(1)
                return Incomplete("timeout")
            return super().compile_and_check(request, budget=budget)

    res_blk = _run_with_checker(p_blk_ref, [ax, ref_ax, inc_d, p_blk], _IncDepChecker())
    assert res_blk.status is AssessmentStatus.FAILED and res_blk.reason == "refuted"


def test_slice_fanout_cap_and_cli_failfast_and_non_empty_path_flags(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    fanout = _lean_entry(
        0,
        _LeanEntrySpec(
            ContributionKind.DEFINITION,
            LeanRole.CONTEXT,
            (SourceFile(path="Fan/D.lean", content="def d := 1\n"),),
            "Fan/D.lean",
            dependencies=(PARENT_REF, OTHER_REF),
        ),
    )
    fan_ref = artifact_ref(fanout.transaction.envelopes[0])
    capped = slice_request(fan_ref, _index_from_entries([fanout]), max_artifacts=2)
    assert isinstance(capped, SliceRejected) and capped.reason == "context_too_large"

    missing_ledger = tmp_path / "does_not_exist.sqlite"
    assert main(("verify", "--ledger-path", str(missing_ledger), "--mode", "replay", fan_ref)) == 1
    assert "--mode replay requires --cache-dir" in capsys.readouterr().err

    bad_invocations = (
        ("verify", "--ledger-path", "", fan_ref),
        ("query", "--ledger-path", "   ", "contributions"),
        ("graphql", "--ledger-path", "", "{ __typename }"),
        ("submit", "contribution", "--private-key", "", "--kind", "claim", "--title", "t"),
        *(
            ("verify", "--ledger-path", str(missing_ledger), flag, "", fan_ref)
            for flag in ("--cgroup-root", "--cache-dir", "--mathlib-root")
        ),
    )
    for argv in bad_invocations:
        with pytest.raises(SystemExit) as exc:
            main(argv)
        assert exc.value.code == 2
        capsys.readouterr()


@dataclass(frozen=True, slots=True)
class _LeanEntrySpec:
    kind: ContributionKind
    role: LeanRole
    files: tuple[SourceFile, ...]
    entrypoint: str
    declaration: str | None = None
    target: ArtifactRef | None = None
    dependencies: tuple[ArtifactRef, ...] = ()
    assumptions: tuple[ArtifactRef, ...] = ()
    toolchain: str = "leanprover/lean4:v4.36.0"


def _run_offline_verify(
    root: ArtifactRef | Contribution,
    index: KnowledgeGraphIndex,
    *,
    store: MemoryCheckStore | _DisputingFirstPinStore | None = None,
) -> VerificationCliResult:
    built = build_verification_request(root, index)
    assert not isinstance(built, VerificationCliResult)
    run_cfg = _EngineRunConfig(VerificationCliOptions(), 512 * 1024 * 1024, 30.0, _Timings())
    return _run_engine_verify(
        built[0], built[1], run_cfg, _FakeChecker(), MemoryCheckStore() if store is None else store
    )


def _index_from_entries(entries: list[ArtifactLedgerEntry]) -> KnowledgeGraphIndex:
    index = KnowledgeGraphIndex()
    index.refresh(ArtifactLedgerSnapshot(height=1, entries=tuple(entries)))
    return index


_ROLE_FOR_KIND: dict[ContributionKind, LeanRole] = {
    ContributionKind.DEFINITION: LeanRole.CONTEXT,
    ContributionKind.AXIOM: LeanRole.STATEMENT,
    ContributionKind.CLAIM: LeanRole.STATEMENT,
    ContributionKind.PROOF: LeanRole.PROOF,
    ContributionKind.COUNTEREXAMPLE: LeanRole.REFUTATION,
}


@dataclass(frozen=True, slots=True)
class _Single:
    kind: ContributionKind
    path: str
    content: str
    decl: str | None = None
    target: ArtifactRef | None = None
    assumptions: tuple[ArtifactRef, ...] = ()
    toolchain: str = "leanprover/lean4:v4.36.0"


def _single(index: int, item: _Single) -> ArtifactLedgerEntry:
    spec = _LeanEntrySpec(
        item.kind,
        _ROLE_FOR_KIND[item.kind],
        (SourceFile(path=item.path, content=item.content),),
        item.path,
        declaration=item.decl,
        target=item.target,
        assumptions=item.assumptions,
        toolchain=item.toolchain,
    )
    return _lean_entry(index, spec)


def _mock_submitter(ref_id: str, check_tx_code: TransactionCode) -> MagicMock:
    submitter = MagicMock(spec=ArtifactSubmitter)
    submitter.submit_contribution.return_value = SubmissionReceipt(
        artifact_refs=(ArtifactRef(ref_id),),
        transaction_hash=TRANSACTION_HASH,
        check_tx=TxOutcome(code=check_tx_code),
    )
    return submitter


def _assert_tx_accepted(entries: tuple[ArtifactLedgerEntry, ...]) -> None:
    validator = TransactionValidator(expected_chain_id="discovery-net-devnet")
    ledger = LocalArtifactLedger()
    for item in entries:
        res = validator.validate(encode_transaction(item.transaction), ledger)
        assert res.code == TransactionCode.ACCEPTED
        ledger, _ = ledger.append_transaction(item)


def _assert_stdlib_only_verification_import() -> None:
    src_root = Path(__file__).resolve().parents[1] / "src"
    script = (
        "import sys; sys.path.insert(0, sys.argv[1]); "
        "import discovery_net.verification, discovery_net.verification.lean, "
        "discovery_net.verification.storage; "
        "bad = [m for m in sys.modules if m.startswith('discovery_net.') "
        "and not m.startswith('discovery_net.verification')]; assert not bad, bad; "
        "from discovery_net.verification.lean import LeanArtifactChecker; "
        "assert len(LeanArtifactChecker().policy_fingerprint) == 32"
    )
    proc = subprocess.run(
        [sys.executable, "-I", "-S", "-c", script, str(src_root)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr


def _save_entries(path: Path, entries: tuple[ArtifactLedgerEntry, ...]) -> Path:
    SQLiteArtifactLedgerStore(path=path).save(ArtifactLedgerSnapshot(height=1, entries=entries))
    return path


def _lean_entry(index: int, spec: _LeanEntrySpec) -> ArtifactLedgerEntry:
    sorted_files = tuple(sorted(spec.files, key=lambda sf: sf.path))
    return _ledger_entry(
        Contribution(
            kind=spec.kind,
            title=f"Lean artifact {index}",
            body="",
            created_at=datetime(2026, 12, 13, tzinfo=UTC),
            files=sorted_files,
            lean=LeanSpec(
                toolchain=spec.toolchain,
                role=spec.role,
                entrypoint=spec.entrypoint,
                declaration=spec.declaration,
                target=spec.target,
                dependencies=tuple(sorted(spec.dependencies)),
                assumptions=tuple(sorted(spec.assumptions)),
            ),
        ),
        transaction_index=index,
    )


def _write_private_key(directory: Path) -> Path:
    path = directory / "agent.pem"
    path.write_bytes(PRIVATE_KEY.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
    if os.name == "posix":
        os.chmod(path, 0o600)
    return path


def _write_ledger(directory: Path) -> tuple[Path, dict[str, ArtifactRef]]:
    now = datetime(2026, 8, 26, 16, tzinfo=UTC)
    specs = (
        (ContributionKind.MATHEMATICAL_AREA, "Number theory"),
        (ContributionKind.CLAIM, "A problem"),
        (ContributionKind.REVIEW, "A finding"),
    )
    entries = [
        _ledger_entry(
            Contribution(kind=kind, title=title, body=f"Body for {title}", created_at=now),
            transaction_index=idx,
        )
        for idx, (kind, title) in enumerate(specs)
    ]
    area_ref, problem_ref, finding_ref = (artifact_ref(e.transaction.envelopes[0]) for e in entries)
    rel_entry = _ledger_entry(
        ContributionRelation(
            from_contribution=finding_ref,
            to_contribution=problem_ref,
            kind=RelationKind.ATTESTS,
            created_at=now,
        ),
        transaction_index=3,
    )
    ledger_path = _save_entries(directory / "ledger.sqlite", (*entries, rel_entry))
    return ledger_path, {
        "area": area_ref,
        "problem": problem_ref,
        "finding": finding_ref,
        "relation": artifact_ref(rel_entry.transaction.envelopes[0]),
    }


def _ledger_entry(artifact: Artifact, *, transaction_index: int) -> ArtifactLedgerEntry:
    envelope = sign_artifact(
        chain_id="discovery-net-devnet", artifact=artifact, private_key=PRIVATE_KEY
    )
    return ArtifactLedgerEntry(
        transaction=sign_transaction(envelopes=(envelope,), private_key=PRIVATE_KEY),
        height=1,
        transaction_index=transaction_index,
    )


def _run_query(
    ledger_path: Path, capsys: pytest.CaptureFixture[str], *arguments: str
) -> dict[str, object]:
    exit_code = main(("query", "--ledger-path", str(ledger_path), *arguments))
    captured = capsys.readouterr()
    assert exit_code == 0 and captured.out.endswith("\n") and captured.err == ""
    return cast(dict[str, object], json.loads(captured.out))


def _output_refs(output: dict[str, object]) -> tuple[ArtifactRef, ...]:
    artifacts = cast(list[dict[str, object]], output["artifacts"])
    return tuple(ArtifactRef(cast(str, artifact["artifact_ref"])) for artifact in artifacts)
