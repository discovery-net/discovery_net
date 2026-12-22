"""Unit tests for deterministic diagnostic reasons on TransactionResult."""

from __future__ import annotations

import json
from dataclasses import replace
from datetime import UTC, datetime
from functools import partial
from unittest.mock import patch

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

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
    AppendOutcome,
    ArtifactLedgerEntry,
    ArtifactLedgerSnapshot,
    LocalArtifactLedger,
    TransactionCode,
    TransactionResult,
    TransactionValidator,
)
from discovery_net.node._ledger_from_snapshot import ledger_from_snapshot
from discovery_net.node.transaction_validator import MAX_TRANSACTION_REASON_LENGTH
from discovery_net.wire import (
    TRANSACTION_LIMITS,
    CodecError,
    SignedEnvelope,
    SignedTransaction,
    artifact_ref,
    encode_transaction,
    sign_artifact,
    sign_transaction,
)

CHAIN_ID = "discovery-net-devnet"
KEY_A = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
KEY_B = Ed25519PrivateKey.from_private_bytes(bytes(range(1, 33)))
CREATED_AT = datetime(2026, 8, 24, 12, 30, tzinfo=UTC)
DEFAULT_TOOLCHAIN = "leanprover/lean4:v4.36.0"


def _contrib(kind: ContributionKind, title: str) -> Contribution:
    return Contribution(kind=kind, title=title, body=f"Body of {title}.", created_at=CREATED_AT)


def _lean(kind: ContributionKind, spec: LeanSpec) -> Contribution:
    return Contribution(
        kind=kind,
        title=f"Lean {spec.entrypoint}",
        body="",
        created_at=CREATED_AT,
        files=(SourceFile(path=spec.entrypoint, content="theorem t : True := trivial\n"),),
        lean=spec,
    )


def _env(
    artifact: Artifact, *, key: Ed25519PrivateKey = KEY_A, chain_id: str = CHAIN_ID
) -> SignedEnvelope:
    return sign_artifact(chain_id=chain_id, artifact=artifact, private_key=key)


def _tx(
    envelopes: tuple[SignedEnvelope, ...], *, key: Ed25519PrivateKey = KEY_A
) -> SignedTransaction:
    return sign_transaction(envelopes=envelopes, private_key=key)


def _encode(
    artifacts: tuple[Artifact, ...], *, key: Ed25519PrivateKey = KEY_A, chain_id: str = CHAIN_ID
) -> bytes:
    envs = tuple(_env(art, key=key, chain_id=chain_id) for art in artifacts)
    return encode_transaction(_tx(envs, key=key))


def _append(
    ledger: LocalArtifactLedger, transaction: SignedTransaction, tx_index: int
) -> LocalArtifactLedger:
    updated, outcome = ledger.append_transaction(
        ArtifactLedgerEntry(transaction=transaction, height=1, transaction_index=tx_index)
    )
    assert outcome is AppendOutcome.ACCEPTED
    return updated


def _validate(raw: bytes, ledger: LocalArtifactLedger | None = None) -> TransactionResult:
    target = ledger if ledger is not None else LocalArtifactLedger()
    return TransactionValidator(expected_chain_id=CHAIN_ID).validate(raw, target)


def _assert_rejected(result: TransactionResult, code: TransactionCode, *substrings: str) -> None:
    assert result.code is code
    assert result.reason is not None and result.reason
    assert len(result.reason) <= MAX_TRANSACTION_REASON_LENGTH
    assert result.reason.isprintable()
    assert "\n" not in result.reason and "\r" not in result.reason
    for substring in substrings:
        assert substring in result.reason, (substring, result.reason)


def _raw_tx(payload_override: dict[str, object]) -> bytes:
    parsed = json.loads(_encode((_contrib(ContributionKind.CLAIM, "Base"),)).decode("utf-8"))
    parsed["envelopes"][0]["payload"] = payload_override
    return json.dumps(parsed, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def _rel(src: ArtifactRef, dst: ArtifactRef, kind: RelationKind) -> ContributionRelation:
    return ContributionRelation(
        from_contribution=src, to_contribution=dst, kind=kind, created_at=CREATED_AT
    )


def _lean_payload(kind: str, role: str, path: str, decl: str | None = None) -> dict[str, object]:
    return {
        "body": "",
        "created_at": "2026-08-24T12:30:00Z",
        "files": [{"content": "def x := 1\n", "path": path}],
        "kind": kind,
        "lean": {
            "assumptions": [],
            "declaration": decl,
            "dependencies": [],
            "entrypoint": path,
            "role": role,
            "target": None,
            "toolchain": DEFAULT_TOOLCHAIN,
        },
        "title": f"Coherence {kind}",
    }


_spec = partial(LeanSpec, toolchain=DEFAULT_TOOLCHAIN)


def test_transaction_code_values_and_result_invariants() -> None:
    assert [int(member) for member in TransactionCode] == list(range(8))
    assert TransactionResult(code=TransactionCode.ACCEPTED).reason is None
    with pytest.raises(ValueError, match="must not carry a reason"):
        TransactionResult(code=TransactionCode.ACCEPTED, reason="unexpected")
    with pytest.raises(ValueError, match="must not be empty"):
        TransactionResult(code=TransactionCode.INVALID_TRANSACTION, reason="")
    with pytest.raises(ValueError, match="must not be empty"):
        TransactionResult(code=TransactionCode.INVALID_TRANSACTION, reason="   ")
    with pytest.raises(TypeError, match="expected_chain_id must be a string"):
        TransactionValidator(expected_chain_id=123)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="exceed"):
        TransactionResult(
            code=TransactionCode.INVALID_TRANSACTION,
            reason="x" * (MAX_TRANSACTION_REASON_LENGTH + 1),
        )
    with pytest.raises(ValueError, match="printable"):
        TransactionResult(code=TransactionCode.INVALID_TRANSACTION, reason="line1\nline2")


def test_accepted_returns_none_reason_and_limit_errors_have_reasons() -> None:
    ok = _validate(_encode((_contrib(ContributionKind.CLAIM, "Valid"),)))
    assert ok == TransactionResult(code=TransactionCode.ACCEPTED)
    assert ok.reason is None
    oversized = bytes(TRANSACTION_LIMITS.maximum_encoded_bytes + 1)
    _assert_rejected(
        _validate(oversized),
        TransactionCode.TRANSACTION_TOO_LARGE,
        str(len(oversized)),
        str(TRANSACTION_LIMITS.maximum_encoded_bytes),
    )
    items = tuple(
        _contrib(ContributionKind.CLAIM, f"C{i}")
        for i in range(TRANSACTION_LIMITS.maximum_artifacts + 1)
    )
    _assert_rejected(
        _validate(_encode(items)),
        TransactionCode.TOO_MANY_ARTIFACTS,
        str(len(items)),
        str(TRANSACTION_LIMITS.maximum_artifacts),
    )
    _assert_rejected(_validate("not-bytes"), TransactionCode.INVALID_TRANSACTION, "bytes")  # type: ignore[arg-type]


def test_codec_error_reasons_are_specific() -> None:
    valid = _encode((_contrib(ContributionKind.CLAIM, "Valid"),))
    bad = TransactionCode.INVALID_TRANSACTION
    _assert_rejected(_validate(b"not-json"), bad, "transaction fields are invalid")
    _assert_rejected(_validate(b" " + valid), bad, "transaction is not canonical")
    noncanonical = _raw_tx(
        {
            "body": "Body",
            "created_at": "2026-08-24T12:30:00Z",
            "kind": "claim",
            "lean": None,
            "title": "Noncanonical",
        }
    )
    _assert_rejected(_validate(noncanonical), bad, "payload is not canonical")


def test_codec_and_type_error_reasons_never_leak_raw_text() -> None:
    with patch(
        "discovery_net.node.transaction_validator.decode_transaction",
        side_effect=CodecError("secret\nraw\x00" + "x" * 400),
    ):
        sanitized = _validate(b"{}")
    _assert_rejected(
        sanitized, TransactionCode.INVALID_TRANSACTION, "transaction fields are invalid"
    )
    assert "secret" not in (sanitized.reason or "")
    with patch(
        "discovery_net.node.transaction_validator.decode_transaction",
        side_effect=TypeError("bad internal repr <obj>"),
    ):
        type_err = _validate(b"{}")
    _assert_rejected(type_err, TransactionCode.INVALID_TRANSACTION, "transaction must be bytes")


def test_lean_coherence_mismatch_reasons() -> None:
    wrong_role = _raw_tx(_lean_payload("proof", "context", "T/A.lean"))
    _assert_rejected(
        _validate(wrong_role),
        TransactionCode.INVALID_TRANSACTION,
        "requires LeanRole 'proof'",
        "got 'context'",
    )
    forbidden = _raw_tx(_lean_payload("discussion", "context", "T/B.lean"))
    _assert_rejected(
        _validate(forbidden), TransactionCode.INVALID_TRANSACTION, "cannot carry a LeanSpec"
    )


def test_chain_signature_and_duplicate_reasons() -> None:
    other = _encode((_contrib(ContributionKind.CLAIM, "Other"),), chain_id="untrusted-secret-chain")
    wrong_result = _validate(other)
    _assert_rejected(wrong_result, TransactionCode.WRONG_CHAIN, CHAIN_ID)
    assert "untrusted-secret-chain" not in (wrong_result.reason or "")

    tx = _tx((_env(_contrib(ContributionKind.CLAIM, "Signed")),))
    bad_sig = encode_transaction(replace(tx, signature=bytes(64)))
    _assert_rejected(_validate(bad_sig), TransactionCode.INVALID_SIGNATURE, "signature")

    dup_env = tx.envelopes[0]
    same_dup = _validate(encode_transaction(_tx((dup_env, dup_env))))
    _assert_rejected(
        same_dup, TransactionCode.DUPLICATE, "duplicate artifact reference", artifact_ref(dup_env)
    )

    committed_dup = _validate(encode_transaction(tx), _append(LocalArtifactLedger(), tx, 0))
    _assert_rejected(
        committed_dup, TransactionCode.DUPLICATE, "already committed", artifact_ref(dup_env)
    )
    assert committed_dup.reason != same_dup.reason


def test_allowlisted_model_errors_and_truncation_via_validate() -> None:
    missing_decl = _raw_tx(_lean_payload("claim", "statement", "T/S.lean"))
    bad = TransactionCode.INVALID_TRANSACTION
    _assert_rejected(_validate(missing_decl), bad, "statement LeanSpec requires declaration")
    reserved = _raw_tx(_lean_payload("definition", "context", "Init/Bad.lean"))
    _assert_rejected(_validate(reserved), bad, "reserved top-level module: Init")
    bad_seg = _raw_tx(_lean_payload("definition", "context", "Bad-Seg/SecretName.lean"))
    seg_res = _validate(bad_seg)
    _assert_rejected(seg_res, bad, "invalid module segment")
    assert "SecretName" not in (seg_res.reason or "")
    src_env = _env(_contrib(ContributionKind.CLAIM, "S"))
    dst_env = _env(_contrib(ContributionKind.CLAIM, "D"))
    rel_env = _env(_rel(artifact_ref(src_env), artifact_ref(dst_env), RelationKind.CITES))
    noisy = "line1\n\t\x00" + "a" * 400
    with patch(
        "discovery_net.node.transaction_validator.validate_relation_endpoints",
        side_effect=ValueError(noisy),
    ):
        bounded = _validate(encode_transaction(_tx((src_env, dst_env, rel_env))))
    _assert_rejected(bounded, bad, "line1 ")
    assert len(bounded.reason or "") == MAX_TRANSACTION_REASON_LENGTH
    assert (bounded.reason or "").endswith("...")


def test_file_collision_and_missing_entrypoint_reasons() -> None:
    collision_payload: dict[str, object] = {
        "body": "",
        "created_at": "2026-08-24T12:30:00Z",
        "files": [{"content": "a", "path": "Pkg"}, {"content": "b", "path": "Pkg/Secret.lean"}],
        "kind": "definition",
        "title": "Collision",
    }
    collision_res = _validate(_raw_tx(collision_payload))
    _assert_rejected(
        collision_res, TransactionCode.INVALID_TRANSACTION, "collides with directory prefix"
    )
    assert "Secret" not in (collision_res.reason or "")
    missing_entry = _raw_tx(_lean_payload("definition", "context", "Pkg/Missing.lean"))
    parsed = json.loads(missing_entry.decode("utf-8"))
    parsed["envelopes"][0]["payload"]["files"] = [
        {"content": "def x := 1\n", "path": "Pkg/Other.lean"}
    ]
    raw = json.dumps(parsed, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    _assert_rejected(
        _validate(raw), TransactionCode.INVALID_TRANSACTION, "lean entrypoint must match"
    )


def test_missing_reference_reasons_for_relations() -> None:
    src_env = _env(_contrib(ContributionKind.CLAIM, "Source"))
    src_ref = artifact_ref(src_env)
    missing_ref = artifact_ref(_env(_contrib(ContributionKind.CLAIM, "Missing")))
    missing_src = _rel(missing_ref, src_ref, RelationKind.CITES)
    _assert_rejected(
        _validate(encode_transaction(_tx((src_env, _env(missing_src))))),
        TransactionCode.MISSING_REFERENCE,
        "source reference is missing or not a contribution",
        missing_ref,
    )
    missing_dst = _rel(src_ref, missing_ref, RelationKind.CITES)
    _assert_rejected(
        _validate(encode_transaction(_tx((src_env, _env(missing_dst))))),
        TransactionCode.MISSING_REFERENCE,
        "target reference is missing or not a contribution",
        missing_ref,
    )


def test_missing_reference_reasons_for_lean_refs() -> None:
    missing_ref = artifact_ref(_env(_contrib(ContributionKind.CLAIM, "Missing")))
    dep = _lean(
        ContributionKind.PROOF,
        _spec(
            role=LeanRole.PROOF, entrypoint="M/D.lean", declaration="d", dependencies=(missing_ref,)
        ),
    )
    asm = _lean(
        ContributionKind.PROOF,
        _spec(
            role=LeanRole.PROOF, entrypoint="M/A.lean", declaration="a", assumptions=(missing_ref,)
        ),
    )
    tgt = _lean(
        ContributionKind.COUNTEREXAMPLE,
        _spec(role=LeanRole.REFUTATION, entrypoint="M/T.lean", declaration="t", target=missing_ref),
    )
    _assert_rejected(
        _validate(_encode((dep,))),
        TransactionCode.MISSING_REFERENCE,
        "Lean dependency",
        missing_ref,
    )
    _assert_rejected(
        _validate(_encode((asm,))),
        TransactionCode.MISSING_REFERENCE,
        "Lean assumption",
        missing_ref,
    )
    _assert_rejected(
        _validate(_encode((tgt,))), TransactionCode.MISSING_REFERENCE, "Lean target", missing_ref
    )


def test_grammar_and_authorship_reasons() -> None:
    txs = (
        _tx((_env(_contrib(ContributionKind.DISCUSSION, "Chat")),)),
        _tx((_env(_contrib(ContributionKind.MATHEMATICAL_AREA, "NT")),)),
        _tx((_env(_contrib(ContributionKind.PROOF, "P")),)),
        _tx((_env(_contrib(ContributionKind.CLAIM, "C")),)),
        _tx((_env(_contrib(ContributionKind.REVIEW, "Rev"), key=KEY_B),), key=KEY_B),
    )
    ledger = LocalArtifactLedger()
    for idx, tx in enumerate(txs):
        ledger = _append(ledger, tx, idx)
    disc_r, area_r, proof_r, claim_r, rev_b_r = (artifact_ref(tx.envelopes[0]) for tx in txs)

    bad = TransactionCode.INVALID_TRANSACTION
    _assert_rejected(
        _validate(_encode((_rel(disc_r, area_r, RelationKind.PROVES),)), ledger),
        bad,
        "does not allow source kind 'discussion'",
    )
    _assert_rejected(
        _validate(_encode((_rel(proof_r, claim_r, RelationKind.PROVES),), key=KEY_B), ledger),
        bad,
        "signed by source contribution author",
    )
    retract = _rel(rev_b_r, proof_r, RelationKind.RETRACTS)
    _assert_rejected(
        _validate(_encode((retract,), key=KEY_A), ledger),
        bad,
        "retracts",
        "source contribution author",
    )
    _assert_rejected(
        _validate(_encode((retract,), key=KEY_B), ledger),
        bad,
        "retracts",
        "target contribution author",
    )


def _lean_endpoint_fixture() -> tuple[LocalArtifactLedger, ArtifactRef, ArtifactRef, ArtifactRef]:
    def_tx = _tx(
        (
            _env(
                _lean(
                    ContributionKind.DEFINITION, _spec(role=LeanRole.CONTEXT, entrypoint="E/D.lean")
                )
            ),
        )
    )
    ax_tx = _tx(
        (
            _env(
                _lean(
                    ContributionKind.AXIOM,
                    _spec(role=LeanRole.STATEMENT, entrypoint="E/Ax.lean", declaration="ax"),
                )
            ),
        )
    )
    other = LeanSpec(
        toolchain="leanprover/lean4:v4.35.0", role=LeanRole.CONTEXT, entrypoint="E/O.lean"
    )
    other_tx = _tx((_env(_lean(ContributionKind.DEFINITION, other)),))
    ledger = LocalArtifactLedger()
    for idx, tx in enumerate((def_tx, ax_tx, other_tx)):
        ledger = _append(ledger, tx, idx)
    return (
        ledger,
        artifact_ref(def_tx.envelopes[0]),
        artifact_ref(ax_tx.envelopes[0]),
        artifact_ref(other_tx.envelopes[0]),
    )


def test_lean_endpoint_and_toolchain_reasons() -> None:
    ledger, def_r, ax_r, other_r = _lean_endpoint_fixture()
    bad = TransactionCode.INVALID_TRANSACTION
    dep_p = _lean(
        ContributionKind.PROOF,
        _spec(role=LeanRole.PROOF, entrypoint="E/P1.lean", declaration="p", dependencies=(ax_r,)),
    )
    tc_p = _lean(
        ContributionKind.PROOF,
        _spec(
            role=LeanRole.PROOF, entrypoint="E/P2.lean", declaration="p", dependencies=(other_r,)
        ),
    )
    tgt_p = _lean(
        ContributionKind.PROOF,
        _spec(role=LeanRole.PROOF, entrypoint="E/P3.lean", declaration="p", target=ax_r),
    )
    _assert_rejected(
        _validate(_encode((dep_p,)), ledger), bad, ax_r, "requires role", "got 'statement'"
    )
    _assert_rejected(
        _validate(_encode((tc_p,)), ledger),
        bad,
        other_r,
        "leanprover/lean4:v4.35.0",
        DEFAULT_TOOLCHAIN,
    )
    _assert_rejected(_validate(_encode((tgt_p,)), ledger), bad, ax_r, "claim, not an axiom")
    lean_src_rel = _rel(def_r, ax_r, RelationKind.USES_CONTEXT)
    _assert_rejected(
        _validate(_encode((lean_src_rel,)), ledger),
        bad,
        "cannot originate from a Lean contribution",
    )


def test_lean_self_ref_and_same_tx_cycle_reasons() -> None:
    def_a = _lean(ContributionKind.DEFINITION, _spec(role=LeanRole.CONTEXT, entrypoint="C/A.lean"))
    def_b = _lean(ContributionKind.DEFINITION, _spec(role=LeanRole.CONTEXT, entrypoint="C/B.lean"))
    ref_a, ref_b = artifact_ref(_env(def_a)), artifact_ref(_env(def_b))
    self_dep = _lean(
        ContributionKind.DEFINITION,
        _spec(role=LeanRole.CONTEXT, entrypoint="C/Self.lean", dependencies=(ref_a,)),
    )
    with patch("discovery_net.node.transaction_validator.artifact_ref", return_value=ref_a):
        _assert_rejected(
            _validate(_encode((self_dep,))),
            TransactionCode.INVALID_TRANSACTION,
            "cannot reference itself",
        )
    cycle_tx = _encode(
        (
            _lean(
                ContributionKind.DEFINITION,
                _spec(role=LeanRole.CONTEXT, entrypoint="C/A.lean", dependencies=(ref_b,)),
            ),
            _lean(
                ContributionKind.DEFINITION,
                _spec(role=LeanRole.CONTEXT, entrypoint="C/B.lean", dependencies=(ref_a,)),
            ),
        )
    )
    with (
        patch("discovery_net.node.transaction_validator.artifact_ref", side_effect=[ref_a, ref_b]),
        patch(
            "discovery_net.node.transaction_validator._validate_lean_references", return_value=None
        ),
    ):
        _assert_rejected(
            _validate(cycle_tx),
            TransactionCode.INVALID_TRANSACTION,
            "same-transaction Lean reference cycle",
        )


def test_acyclic_dag_cycle_reasons() -> None:
    area_a = _env(_contrib(ContributionKind.MATHEMATICAL_AREA, "A"))
    area_b = _env(_contrib(ContributionKind.MATHEMATICAL_AREA, "B"))
    ra, rb = artifact_ref(area_a), artifact_ref(area_b)
    sub_cycle = _tx(
        (
            area_a,
            area_b,
            _env(_rel(ra, rb, RelationKind.SUBAREA_OF)),
            _env(_rel(rb, ra, RelationKind.SUBAREA_OF)),
        )
    )
    _assert_rejected(
        _validate(encode_transaction(sub_cycle)),
        TransactionCode.INVALID_TRANSACTION,
        "subarea_of",
        "cycle",
    )
    def_a = _env(_contrib(ContributionKind.DEFINITION, "DA"))
    def_b = _env(_contrib(ContributionKind.DEFINITION, "DB"))
    da, db = artifact_ref(def_a), artifact_ref(def_b)
    ctx_cycle = _tx(
        (
            def_a,
            def_b,
            _env(_rel(da, db, RelationKind.USES_CONTEXT)),
            _env(_rel(db, da, RelationKind.USES_CONTEXT)),
        )
    )
    _assert_rejected(
        _validate(encode_transaction(ctx_cycle)),
        TransactionCode.INVALID_TRANSACTION,
        "uses_context",
        "cycle",
    )


def test_snapshot_error_includes_reason() -> None:
    wrong_tx = _tx((_env(_contrib(ContributionKind.CLAIM, "Wrong"), chain_id="other"),))
    snap = ArtifactLedgerSnapshot(
        height=1,
        entries=(ArtifactLedgerEntry(transaction=wrong_tx, height=1, transaction_index=0),),
    )
    with pytest.raises(ValueError, match="WRONG_CHAIN: transaction chain_id does not match"):
        ledger_from_snapshot(snap, TransactionValidator(expected_chain_id=CHAIN_ID))
