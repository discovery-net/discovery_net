"""Tests for deterministic TransactionResult.reason diagnostics and ABCI log propagation."""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from multiformats import CID

from discovery_net._cometbft.v0_40.tendermint.abci import types_pb2 as abci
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
    MAX_TRANSACTION_REASON_LENGTH,
    AppendOutcome,
    ArtifactLedgerEntry,
    ArtifactLedgerSnapshot,
    CometBFTABCIAdapter,
    CometBFTCallbackHandler,
    LocalArtifactLedger,
    TransactionCode,
    TransactionResult,
    TransactionValidator,
)
from discovery_net.node._ledger_from_snapshot import ledger_from_snapshot
from discovery_net.node.transaction_validator import _bound_reason
from discovery_net.wire import (
    TRANSACTION_LIMITS,
    SignedEnvelope,
    artifact_ref,
    encode_envelope,
    encode_transaction,
    sign_artifact,
    sign_transaction,
)

CHAIN_ID = "discovery-net-devnet"
KEY_A = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
KEY_B = Ed25519PrivateKey.from_private_bytes(bytes(range(1, 33)))
NOW = datetime(2026, 8, 25, 12, tzinfo=UTC)
TOOLCHAIN = "leanprover/lean4:v4.36.0"


def _contrib(
    kind: ContributionKind,
    title: str,
    *,
    lean: LeanSpec | None = None,
    files: tuple[SourceFile, ...] = (),
) -> Contribution:
    return Contribution(
        kind=kind, title=title, body=f"Body for {title}", created_at=NOW, files=files, lean=lean
    )


def _lean(kind: ContributionKind, title: str, spec: LeanSpec) -> Contribution:
    return _contrib(
        kind,
        title,
        files=(SourceFile(path=spec.entrypoint, content="def item : Nat := 1\n"),),
        lean=spec,
    )


def _env(
    artifact: Artifact,
    *,
    chain_id: str = CHAIN_ID,
    key: Ed25519PrivateKey = KEY_A,
) -> SignedEnvelope:
    return sign_artifact(chain_id=chain_id, artifact=artifact, private_key=key)


def _tx(*envelopes: SignedEnvelope, key: Ed25519PrivateKey = KEY_A) -> bytes:
    return encode_transaction(sign_transaction(envelopes=envelopes, private_key=key))


def _commit(
    ledger: LocalArtifactLedger,
    *envelopes: SignedEnvelope,
    key: Ed25519PrivateKey = KEY_A,
) -> LocalArtifactLedger:
    signed = sign_transaction(envelopes=envelopes, private_key=key)
    next_ledger, outcome = ledger.append_transaction(
        ArtifactLedgerEntry(transaction=signed, height=1, transaction_index=len(ledger.entries()))
    )
    assert outcome is AppendOutcome.ACCEPTED
    return next_ledger


def _validate(raw: bytes, ledger: LocalArtifactLedger | None = None) -> TransactionResult:
    return TransactionValidator(expected_chain_id=CHAIN_ID).validate(
        raw, ledger if ledger is not None else LocalArtifactLedger()
    )


def test_transaction_result_invariants_and_bound_reason() -> None:
    assert TransactionResult(code=TransactionCode.ACCEPTED).reason == ""
    with pytest.raises(ValueError, match="accepted transactions must not carry"):
        TransactionResult(code=TransactionCode.ACCEPTED, reason="not allowed")

    with pytest.raises(ValueError, match="non-blank reason"):
        TransactionResult(code=TransactionCode.INVALID_TRANSACTION)
    for blank in ("", "   "):
        with pytest.raises(ValueError, match="non-blank reason"):
            TransactionResult(code=TransactionCode.INVALID_TRANSACTION, reason=blank)
    with pytest.raises(ValueError, match="at most 256 characters"):
        TransactionResult(code=TransactionCode.INVALID_TRANSACTION, reason="x" * 257)
    for non_printable in ("line1\nline2", "bad\x00char"):
        with pytest.raises(ValueError, match="single-line printable"):
            TransactionResult(code=TransactionCode.INVALID_TRANSACTION, reason=non_printable)

    assert _bound_reason(" \n\t ") == "transaction rejected"
    assert _bound_reason("a\nb\x00\tc") == "a b c"
    bounded = _bound_reason("z" * (MAX_TRANSACTION_REASON_LENGTH + 40))
    assert len(bounded) == MAX_TRANSACTION_REASON_LENGTH
    assert bounded.endswith("...")


def test_size_count_chain_signature_and_duplicate_reasons() -> None:
    claim_env = _env(_contrib(ContributionKind.CLAIM, "Main claim"))
    ledger = _commit(LocalArtifactLedger(), claim_env)

    oversized = _validate(bytes(TRANSACTION_LIMITS.maximum_encoded_bytes + 1))
    assert oversized.code is TransactionCode.TRANSACTION_TOO_LARGE
    assert str(TRANSACTION_LIMITS.maximum_encoded_bytes) in oversized.reason

    envelopes = tuple(
        _env(_contrib(ContributionKind.CLAIM, f"C{i}"))
        for i in range(TRANSACTION_LIMITS.maximum_artifacts + 1)
    )
    too_many = _validate(_tx(*envelopes))
    assert too_many.code is TransactionCode.TOO_MANY_ARTIFACTS
    assert str(TRANSACTION_LIMITS.maximum_artifacts) in too_many.reason

    wrong_chain = _validate(_tx(_env(_contrib(ContributionKind.CLAIM, "X"), chain_id="SECRET_CH")))
    assert wrong_chain.code is TransactionCode.WRONG_CHAIN
    assert CHAIN_ID in wrong_chain.reason
    assert "SECRET_CH" not in wrong_chain.reason

    bad_sig_tx = encode_transaction(
        replace(sign_transaction(envelopes=(claim_env,), private_key=KEY_A), signature=bytes(64))
    )
    bad_sig = _validate(bad_sig_tx)
    assert bad_sig.code is TransactionCode.INVALID_SIGNATURE
    assert "Ed25519 signature" in bad_sig.reason

    dup_ledger = _validate(_tx(claim_env), ledger)
    assert dup_ledger.code is TransactionCode.DUPLICATE
    assert f"artifact {artifact_ref(claim_env)} already exists in ledger" == dup_ledger.reason

    fresh = _env(_contrib(ContributionKind.CLAIM, "Fresh"))
    dup_same = _validate(_tx(fresh, fresh))
    assert dup_same.code is TransactionCode.DUPLICATE
    assert f"duplicate artifact {artifact_ref(fresh)} within transaction" == dup_same.reason


def test_relation_missing_grammar_authorship_and_cycle_reasons() -> None:
    claim = _env(_contrib(ContributionKind.CLAIM, "Claim"))
    proof = _env(_contrib(ContributionKind.PROOF, "Proof"))
    axiom = _env(_contrib(ContributionKind.AXIOM, "Axiom"))
    review = _env(_contrib(ContributionKind.REVIEW, "Review"))
    other_claim = _env(_contrib(ContributionKind.CLAIM, "Other claim"), key=KEY_B)
    area_a = _env(_contrib(ContributionKind.MATHEMATICAL_AREA, "Area A"))
    area_b = _env(_contrib(ContributionKind.MATHEMATICAL_AREA, "Area B"))
    missing = artifact_ref(_env(_contrib(ContributionKind.CLAIM, "Uncommitted")))
    ledger = _commit(LocalArtifactLedger(), claim, proof, axiom, review, area_a)
    ledger = _commit(ledger, area_b)
    ledger_other = _commit(ledger, other_claim, key=KEY_B)

    def _rel(
        src: ArtifactRef, dst: ArtifactRef, kind: RelationKind, key: Ed25519PrivateKey = KEY_A
    ) -> SignedEnvelope:
        rel = ContributionRelation(
            from_contribution=src, to_contribution=dst, kind=kind, created_at=NOW
        )
        return _env(rel, key=key)

    res_missing = _validate(_tx(_rel(artifact_ref(proof), missing, RelationKind.PROVES)), ledger)
    assert res_missing.code is TransactionCode.MISSING_REFERENCE
    assert res_missing.reason == f"relation 'proves' target {missing} not found"

    committed_rel = _rel(artifact_ref(proof), artifact_ref(claim), RelationKind.PROVES)
    ledger_rel = _commit(ledger, committed_rel)
    rel_as_target = _validate(
        _tx(_rel(artifact_ref(proof), artifact_ref(committed_rel), RelationKind.ABOUT)),
        ledger_rel,
    )
    assert rel_as_target.code is TransactionCode.MISSING_REFERENCE
    assert rel_as_target.reason == (
        f"relation 'about' target {artifact_ref(committed_rel)} is a relation, not a contribution"
    )

    res_gram = _validate(
        _tx(_rel(artifact_ref(proof), artifact_ref(axiom), RelationKind.PROVES)), ledger
    )
    assert res_gram.code is TransactionCode.INVALID_TRANSACTION
    assert "does not allow target kind 'axiom'" in res_gram.reason
    assert "(allowed: claim)" in res_gram.reason

    res_auth = _validate(
        _tx(_rel(artifact_ref(proof), artifact_ref(claim), RelationKind.PROVES, KEY_B), key=KEY_B),
        ledger,
    )
    assert res_auth.code is TransactionCode.INVALID_TRANSACTION
    assert "must be signed by the author" in res_auth.reason

    res_retract = _validate(
        _tx(_rel(artifact_ref(review), artifact_ref(other_claim), RelationKind.RETRACTS)),
        ledger_other,
    )
    assert res_retract.code is TransactionCode.INVALID_TRANSACTION
    assert "shared author" in res_retract.reason

    ab = _rel(artifact_ref(area_a), artifact_ref(area_b), RelationKind.SUBAREA_OF)
    ba = _rel(artifact_ref(area_b), artifact_ref(area_a), RelationKind.SUBAREA_OF)
    res_cycle = _validate(_tx(ab, ba), ledger)
    assert res_cycle.code is TransactionCode.INVALID_TRANSACTION
    assert "would create a cycle" in res_cycle.reason


def test_lean_missing_and_endpoint_mismatch_reasons() -> None:
    claim_spec = LeanSpec(
        toolchain=TOOLCHAIN, role=LeanRole.STATEMENT, entrypoint="Demo/C.lean", declaration="c"
    )
    old_def_spec = LeanSpec(
        toolchain="leanprover/lean4:v4.35.0", role=LeanRole.CONTEXT, entrypoint="Demo/D.lean"
    )
    lean_claim = _env(_lean(ContributionKind.CLAIM, "Stmt", claim_spec))
    lean_axiom = _env(_lean(ContributionKind.AXIOM, "Ax", claim_spec))
    old_def = _env(_lean(ContributionKind.DEFINITION, "OldDef", old_def_spec))
    missing_ref = artifact_ref(_env(_contrib(ContributionKind.CLAIM, "Missing")))
    ledger = _commit(LocalArtifactLedger(), lean_claim, lean_axiom, old_def)

    def _proof(
        *,
        deps: tuple[ArtifactRef, ...] = (),
        assumptions: tuple[ArtifactRef, ...] = (),
        target: ArtifactRef | None = None,
    ) -> bytes:
        spec = LeanSpec(
            toolchain=TOOLCHAIN,
            role=LeanRole.PROOF,
            entrypoint="Demo/P.lean",
            declaration="p",
            dependencies=deps,
            assumptions=assumptions,
            target=target,
        )
        return _tx(_env(_lean(ContributionKind.PROOF, "P", spec)))

    res_missing_dep = _validate(_proof(deps=(missing_ref,)), ledger)
    assert res_missing_dep.code is TransactionCode.MISSING_REFERENCE
    assert res_missing_dep.reason == f"Lean dependency {missing_ref} not found"

    res_missing_ass = _validate(_proof(assumptions=(missing_ref,)), ledger)
    assert res_missing_ass.code is TransactionCode.MISSING_REFERENCE
    assert res_missing_ass.reason == f"Lean assumption {missing_ref} not found"

    res_missing_tgt = _validate(_proof(target=missing_ref), ledger)
    assert res_missing_tgt.code is TransactionCode.MISSING_REFERENCE
    assert res_missing_tgt.reason == f"Lean target {missing_ref} not found"

    about_rel = _env(
        ContributionRelation(
            from_contribution=artifact_ref(lean_claim),
            to_contribution=artifact_ref(lean_axiom),
            kind=RelationKind.ABOUT,
            created_at=NOW,
        )
    )
    ledger_with_rel = _commit(ledger, about_rel)
    res_rel_dep = _validate(_proof(deps=(artifact_ref(about_rel),)), ledger_with_rel)
    assert res_rel_dep.code is TransactionCode.MISSING_REFERENCE
    assert (
        res_rel_dep.reason
        == f"Lean dependency {artifact_ref(about_rel)} is a relation, not a contribution"
    )

    res_role = _validate(_proof(deps=(artifact_ref(lean_claim),)), ledger)
    assert res_role.code is TransactionCode.INVALID_TRANSACTION
    assert str(artifact_ref(lean_claim)) in res_role.reason
    assert "(context, proof)" in res_role.reason

    res_tc = _validate(_proof(deps=(artifact_ref(old_def),)), ledger)
    assert res_tc.code is TransactionCode.INVALID_TRANSACTION
    assert str(artifact_ref(old_def)) in res_tc.reason
    assert "v4.35.0" in res_tc.reason and "v4.36.0" in res_tc.reason

    long_tc = "leanprover/lean4:v4." + ("9" * 280)
    long_spec = LeanSpec(
        toolchain=long_tc,
        role=LeanRole.PROOF,
        entrypoint="Demo/Long.lean",
        declaration="p",
        dependencies=(artifact_ref(old_def),),
    )
    res_long_tc = _validate(_tx(_env(_lean(ContributionKind.PROOF, "LongTc", long_spec))), ledger)
    assert res_long_tc.code is TransactionCode.INVALID_TRANSACTION
    assert len(res_long_tc.reason) <= MAX_TRANSACTION_REASON_LENGTH
    assert "does not match contribution toolchain '" in res_long_tc.reason

    res_ax = _validate(_proof(target=artifact_ref(lean_axiom)), ledger)
    assert res_ax.code is TransactionCode.INVALID_TRANSACTION
    assert str(artifact_ref(lean_axiom)) in res_ax.reason
    assert "must be a claim, not an axiom" in res_ax.reason


def test_wire_codec_reasons_and_non_reflection_through_validator() -> None:
    sig = b"00" * 64
    empty_res = _validate(b'{"envelopes":[],"signature":"' + sig + b'"}')
    assert empty_res.code is TransactionCode.INVALID_TRANSACTION
    assert empty_res.reason == "transaction must contain at least one envelope"

    claim_env = _env(_contrib(ContributionKind.CLAIM, "A"))
    other_chain = encode_envelope(replace(claim_env, chain_id="SECRET_OTHER_CHAIN"))
    mixed_chain = (
        b'{"envelopes":[' + encode_envelope(claim_env) + b"," + other_chain + b'],"signature":"'
    )
    assert _validate(mixed_chain + sig + b'"}').reason == "transaction envelopes must use one chain"

    base58_cid = CID.decode(artifact_ref(claim_env)).encode("base58btc").encode()
    bad_cid_tx = (
        b'{"envelopes":[{"chain_id":"discovery-net-devnet","payload":'
        b'{"created_at":"2026-08-25T12:00:00Z","from_contribution":"' + base58_cid + b'",'
        b'"kind":"about","to_contribution":"' + artifact_ref(claim_env).encode() + b'"},'
        b'"payload_type":"contribution_relation","signature":"' + sig + b'",'
        b'"signer_public_key":"' + claim_env.signer_public_key.hex().encode() + b'"}],'
        b'"signature":"' + sig + b'"}'
    )
    assert (
        _validate(bad_cid_tx).reason
        == "artifact reference must be canonical CIDv1 raw sha2-256 base32 "
        "(field 'from_contribution')"
    )

    hostile_tx = (
        b'{"envelopes":[{"chain_id":"discovery-net-devnet","payload":'
        b'{"body":"","created_at":"2026-08-25T12:00:00Z",'
        b'"files":[{"content":"def x := 1","path":"Topic/Hostile-Secret999.lean"}],'
        b'"kind":"definition","lean":{"assumptions":[],"declaration":null,"dependencies":[],'
        b'"entrypoint":"Topic/Hostile-Secret999.lean","role":"context","target":null,'
        b'"toolchain":"leanprover/lean4:v4.36.0"},"title":"X"},'
        b'"payload_type":"contribution","signature":"' + sig + b'",'
        b'"signer_public_key":"' + claim_env.signer_public_key.hex().encode() + b'"}],'
        b'"signature":"' + sig + b'"}'
    )
    hostile_res = _validate(hostile_tx)
    assert hostile_res.code is TransactionCode.INVALID_TRANSACTION
    assert "Secret999" not in hostile_res.reason
    assert "invalid module segment" in hostile_res.reason


def test_abci_logs_preserve_app_hash_and_snapshot_replay_surfaces_reason() -> None:
    class _MemStore:
        snapshot: ArtifactLedgerSnapshot | None = None

        def load(self) -> ArtifactLedgerSnapshot | None:
            return self.snapshot

        def save(self, snapshot: ArtifactLedgerSnapshot) -> None:
            self.snapshot = snapshot

    store = _MemStore()
    handler = CometBFTCallbackHandler(
        validator=TransactionValidator(expected_chain_id=CHAIN_ID),
        store=store,
    )
    adapter = CometBFTABCIAdapter(handler=handler)
    valid_env = _env(_contrib(ContributionKind.CLAIM, "Accepted"))
    valid_tx = _tx(valid_env)
    wrong_chain_tx = _tx(_env(_contrib(ContributionKind.CLAIM, "Wrong"), chain_id="SECRET_CHAIN"))

    check_ok = adapter.check_tx(abci.RequestCheckTx(tx=valid_tx))
    check_bad = adapter.check_tx(abci.RequestCheckTx(tx=wrong_chain_tx))
    assert check_ok.code == TransactionCode.ACCEPTED and check_ok.log == ""
    assert check_bad.code == TransactionCode.WRONG_CHAIN
    assert CHAIN_ID in check_bad.log and "SECRET_CHAIN" not in check_bad.log

    finalized = adapter.finalize_block(
        abci.RequestFinalizeBlock(height=1, txs=(valid_tx, wrong_chain_tx))
    )
    adapter.commit(abci.RequestCommit())
    assert store.snapshot is not None
    assert finalized.tx_results[0].log == ""
    assert finalized.tx_results[1].log == check_bad.log
    assert finalized.app_hash == _commit(LocalArtifactLedger(), valid_env).state_hash()

    bad_signed = sign_transaction(
        envelopes=(_env(_contrib(ContributionKind.CLAIM, "Wrong"), chain_id="other-chain"),),
        private_key=KEY_A,
    )
    corrupt_snapshot = ArtifactLedgerSnapshot(
        height=1,
        entries=(ArtifactLedgerEntry(transaction=bad_signed, height=1, transaction_index=0),),
    )
    with pytest.raises(ValueError, match=f"WRONG_CHAIN:.*{CHAIN_ID}"):
        ledger_from_snapshot(corrupt_snapshot, TransactionValidator(expected_chain_id=CHAIN_ID))
