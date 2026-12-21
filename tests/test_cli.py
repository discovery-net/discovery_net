"""Unit and live Lean 4.36.0 tests for the ``discovery-net`` CLI and V2 adapter."""

from __future__ import annotations

import json
import logging
import os
import re
import shutil
import subprocess
import sys
from contextlib import AbstractContextManager, nullcontext
from dataclasses import dataclass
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
    _EngineRunConfig,
    _run_engine_verify,
    _Timings,
    build_verification_request,
)
from discovery_net.entrypoints.cli import main
from discovery_net.indexing import KnowledgeGraphIndex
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
)
from discovery_net.verification_v2 import AssessmentStatus, LimitExceeded
from discovery_net.verification_v2.budget import Budget
from discovery_net.verification_v2.checking.backends import (
    Bundle,
    CheckedBundle,
    CheckKey,
    CheckRequest,
    CompileResult,
    Dispute,
    Record,
    ReplayResult,
)
from discovery_net.verification_v2.models import Axiom, Checked, Rejected
from discovery_net.verification_v2.storage import DiskCheckStore, MemoryCheckStore
from discovery_net.wire import artifact_ref, encode_transaction, sign_artifact, sign_transaction

PRIVATE_KEY = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
TRANSACTION_HASH = "A" * 64
PARENT_REF = ArtifactRef("bafkreiheoeszncz3oecj7pciali6ictr5ijvtxwpvowpoczulcadpvh7bq")
OTHER_REF = ArtifactRef("bafkreickvwi5x3dzjh5ap7qa5onmiusawgdigfdufxph4v5ubzgku2aymm")
_LEAN_VERSION_RE = re.compile(r"version\s+(\d+\.\d+\.\d+(?:-[A-Za-z0-9.]+)?)")


def _resolve_lean_436() -> tuple[str, str] | None:
    """Finds a pinned Lean 4.36.0 executable without invoking ``~/.elan/bin/lean``."""
    candidates: list[Path] = []
    env_bin = os.environ.get("DISCOVERY_NET_LEAN_436")
    if env_bin:
        candidates.append(Path(env_bin))
    candidates.append(
        Path.home() / ".elan" / "toolchains" / "leanprover--lean4---v4.36.0" / "bin" / "lean"
    )
    which_bin = shutil.which("lean")
    if which_bin and ".elan/bin" not in which_bin and Path(which_bin).resolve().name != "elan":
        candidates.append(Path(which_bin))
    for cand in candidates:
        if not cand.is_file():
            continue
        res = subprocess.run([str(cand), "--version"], capture_output=True, text=True, check=False)
        match = _LEAN_VERSION_RE.search(res.stdout) if res.returncode == 0 else None
        if match is not None and match.group(1) == "4.36.0":
            return str(cand), f"leanprover/lean4:v{match.group(1)}"
    return None


_LEAN_436 = _resolve_lean_436()
requires_lean_436 = pytest.mark.skipif(
    _LEAN_436 is None, reason="Pinned Lean 4.36.0 executable is not installed"
)


class _FakeChecker:
    """Deterministic in-memory ``ArtifactChecker`` for offline CLI adapter tests."""

    def __init__(self, *, reject_refs: frozenset[str] = frozenset()) -> None:
        self._reject_refs = reject_refs

    @property
    def policy_fingerprint(self) -> bytes:
        return b"\x11" * 32

    def compile_and_check(self, request: CheckRequest, *, budget: Budget) -> CompileResult:
        budget.charge(1)
        if str(request.artifact.ref) in self._reject_refs:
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
    submitter = _mock_submitter("bafy-artifact", 0)
    args = (
        "submit",
        "contribution",
        f"--private-key={key_path}",
        f"--kind={ContributionKind.PROOF}",
        "--title=A spectral approach",
        "--body=Consider the associated operator.",
        f"--outgoing=about:{PARENT_REF}",
        f"--incoming=cites:{PARENT_REF}",
    )
    with patch("discovery_net.entrypoints.cli.ArtifactSubmitter", return_value=submitter) as cls:
        exit_code = main(args)
    captured = capsys.readouterr()
    assert exit_code == 0 and captured.out.endswith("\n") and captured.err == ""
    assert json.loads(captured.out) == {
        "artifact_refs": ["bafy-artifact"],
        "transaction_hash": TRANSACTION_HASH,
        "check_tx_code": 0,
        "accepted_for_broadcast": True,
    }
    assert cls.call_args.kwargs["cometbft_rpc_url"] == "http://127.0.0.1:26657"
    assert isinstance(cls.call_args.kwargs["private_key"], Ed25519PrivateKey)
    contrib = submitter.submit_contribution.call_args.args[0]
    assert isinstance(contrib, Contribution) and contrib.kind is ContributionKind.PROOF
    assert contrib.title == "A spectral approach" and contrib.created_at.utcoffset() is not None
    assert submitter.submit_contribution.call_args.kwargs["relations"] == (
        OutgoingRelation(kind=RelationKind.ABOUT, to_contribution=PARENT_REF),
        IncomingRelation(from_contribution=PARENT_REF, kind=RelationKind.CITES),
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
        check_tx_code=2,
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
    assert output["transaction_hash"] == TRANSACTION_HASH and output["check_tx_code"] == 2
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
        check_tx_code=0,
    )
    args = (
        "submit",
        "relation",
        "--private-key",
        str(key_path),
        "--kind",
        RelationKind.CITES,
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
        RelationKind.CITES,
    )


def test_cli_reports_an_invalid_private_key(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Path: invalid local identity → CLI error; guards unsigned input from reaching the node."""
    key_path = tmp_path / "agent.pem"
    key_path.write_text("not a private key")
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
    submitter = _mock_submitter("bafy-lean", 0)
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
    _assert_stdlib_only_v2_import()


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
    ledger_path = _save_entries(tmp_path / "mathlib.sqlite", (statement, proof))
    ref = artifact_ref(proof.transaction.envelopes[0])
    lean_args = (f"--lean-binary={_LEAN_436[0]}",) if _LEAN_436 is not None else ()
    args = (
        "verify",
        "--require-verified",
        f"--ledger-path={ledger_path}",
        *lean_args,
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
    assert json.loads(capsys.readouterr().out)["status"] == "unverifiable"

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


@dataclass(frozen=True, slots=True)
class _LeanEntrySpec:
    kind: ContributionKind
    role: LeanRole
    files: tuple[SourceFile, ...]
    entrypoint: str
    declaration: str | None = None
    target: ArtifactRef | None = None
    assumptions: tuple[ArtifactRef, ...] = ()
    toolchain: str = "leanprover/lean4:v4.36.0"


def _run_offline_verify(
    root: ArtifactRef,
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


def _mock_submitter(ref_id: str, check_tx_code: int) -> MagicMock:
    submitter = MagicMock(spec=ArtifactSubmitter)
    submitter.submit_contribution.return_value = SubmissionReceipt(
        artifact_refs=(ArtifactRef(ref_id),),
        transaction_hash=TRANSACTION_HASH,
        check_tx_code=check_tx_code,
    )
    return submitter


def _assert_tx_accepted(entries: tuple[ArtifactLedgerEntry, ...]) -> None:
    validator = TransactionValidator(expected_chain_id="discovery-net-devnet")
    ledger = LocalArtifactLedger()
    for item in entries:
        res = validator.validate(encode_transaction(item.transaction), ledger)
        assert res.code == TransactionCode.ACCEPTED
        ledger, _ = ledger.append_transaction(item)


def _assert_stdlib_only_v2_import() -> None:
    src_root = Path(__file__).resolve().parents[1] / "src"
    script = (
        "import sys; sys.path.insert(0, sys.argv[1]); "
        "import discovery_net.verification_v2, discovery_net.verification_v2.lean, "
        "discovery_net.verification_v2.storage; "
        "bad = [m for m in sys.modules if m.startswith('discovery_net.') "
        "and not m.startswith('discovery_net.verification_v2')]; assert not bad, bad; "
        "from discovery_net.verification_v2.lean import LeanArtifactChecker; "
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
                assumptions=tuple(sorted(spec.assumptions)),
            ),
        ),
        transaction_index=index,
    )


def _write_private_key(directory: Path) -> Path:
    path = directory / "agent.pem"
    path.write_bytes(PRIVATE_KEY.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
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
