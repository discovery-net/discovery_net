from dataclasses import replace
from datetime import UTC, datetime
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
    LocalArtifactLedger,
    TransactionCode,
    TransactionResult,
    TransactionValidator,
)
from discovery_net.node.transaction_validator import _has_same_tx_lean_cycle
from discovery_net.wire import (
    TRANSACTION_LIMITS,
    SignedEnvelope,
    SignedTransaction,
    artifact_ref,
    encode_transaction,
    sign_artifact,
    sign_transaction,
)

CHAIN_ID = "discovery-net-devnet"
PRIVATE_KEY = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
CREATED_AT = datetime(2026, 8, 24, 12, 30, tzinfo=UTC)


def contribution(title: str) -> Contribution:
    return Contribution(
        kind=ContributionKind.CLAIM,
        title=title,
        body=f"The body of {title}.",
        created_at=CREATED_AT,
    )


def envelope(artifact: Artifact, *, chain_id: str = CHAIN_ID) -> SignedEnvelope:
    return sign_artifact(chain_id=chain_id, artifact=artifact, private_key=PRIVATE_KEY)


def signed_transaction(
    artifacts: tuple[Artifact, ...],
    *,
    chain_id: str = CHAIN_ID,
) -> SignedTransaction:
    return sign_transaction(
        envelopes=tuple(envelope(artifact, chain_id=chain_id) for artifact in artifacts),
        private_key=PRIVATE_KEY,
    )


def validate(encoded: bytes, ledger: LocalArtifactLedger | None = None) -> TransactionResult:
    return TransactionValidator(expected_chain_id=CHAIN_ID).validate(
        encoded,
        ledger if ledger is not None else LocalArtifactLedger(),
    )


def transaction_with_size(encoded_size: int) -> bytes:
    base = Contribution(
        kind=ContributionKind.CLAIM,
        title="Boundary-sized contribution",
        body="",
        created_at=CREATED_AT,
    )
    base_size = len(encode_transaction(signed_transaction((base,))))
    return encode_transaction(
        signed_transaction((replace(base, body="x" * (encoded_size - base_size)),))
    )


def append(
    ledger: LocalArtifactLedger,
    transaction: SignedTransaction,
    *,
    transaction_index: int,
) -> LocalArtifactLedger:
    resulting, outcome = ledger.append_transaction(
        ArtifactLedgerEntry(
            transaction=transaction,
            height=1,
            transaction_index=transaction_index,
        )
    )
    assert outcome is AppendOutcome.ACCEPTED
    return resulting


def test_transaction_codes_are_stable() -> None:
    assert dict(TransactionCode.__members__) == {
        "ACCEPTED": TransactionCode(0),
        "INVALID_TRANSACTION": TransactionCode(1),
        "WRONG_CHAIN": TransactionCode(2),
        "INVALID_SIGNATURE": TransactionCode(3),
        "DUPLICATE": TransactionCode(4),
        "MISSING_REFERENCE": TransactionCode(5),
        "TRANSACTION_TOO_LARGE": TransactionCode(6),
        "TOO_MANY_ARTIFACTS": TransactionCode(7),
    }


def test_accepts_a_canonical_signed_transaction_for_the_chain() -> None:
    transaction = signed_transaction((contribution("Riemann hypothesis"),))

    assert validate(encode_transaction(transaction)) == TransactionResult(
        code=TransactionCode.ACCEPTED
    )


def test_accepts_a_valid_transaction_at_the_encoded_byte_limit() -> None:
    encoded = transaction_with_size(TRANSACTION_LIMITS.maximum_encoded_bytes)

    assert len(encoded) == TRANSACTION_LIMITS.maximum_encoded_bytes
    assert validate(encoded).code is TransactionCode.ACCEPTED


def test_rejects_an_oversized_transaction_before_decoding() -> None:
    encoded = bytes(TRANSACTION_LIMITS.maximum_encoded_bytes + 1)

    with patch("discovery_net.node.transaction_validator.decode_transaction") as decode:
        result = validate(encoded)

    assert result.code is TransactionCode.TRANSACTION_TOO_LARGE
    decode.assert_not_called()


def test_accepts_the_maximum_number_of_artifacts() -> None:
    transaction = signed_transaction(
        tuple(
            contribution(f"Contribution {index}")
            for index in range(TRANSACTION_LIMITS.maximum_artifacts)
        )
    )

    assert len(transaction.envelopes) == TRANSACTION_LIMITS.maximum_artifacts
    assert validate(encode_transaction(transaction)).code is TransactionCode.ACCEPTED


def test_rejects_one_artifact_over_the_atomic_package_limit() -> None:
    transaction = signed_transaction(
        tuple(
            contribution(f"Contribution {index}")
            for index in range(TRANSACTION_LIMITS.maximum_artifacts + 1)
        )
    )

    encoded = encode_transaction(transaction)

    assert len(encoded) <= TRANSACTION_LIMITS.maximum_encoded_bytes
    assert validate(encoded).code is TransactionCode.TOO_MANY_ARTIFACTS


def test_accepts_a_relation_to_a_contribution_in_the_same_atomic_transaction() -> None:
    problem_envelope = envelope(contribution("Riemann hypothesis"))
    area_envelope = envelope(contribution("Number theory"))
    relation_envelope = envelope(
        ContributionRelation(
            from_contribution=artifact_ref(problem_envelope),
            to_contribution=artifact_ref(area_envelope),
            kind=RelationKind.ABOUT,
            created_at=CREATED_AT,
        )
    )
    transaction = sign_transaction(
        envelopes=(problem_envelope, relation_envelope, area_envelope),
        private_key=PRIVATE_KEY,
    )

    assert validate(encode_transaction(transaction)).code is TransactionCode.ACCEPTED


def test_accepts_a_post_hoc_relation_between_committed_contributions() -> None:
    source = signed_transaction((contribution("Source"),))
    target = signed_transaction((contribution("Target"),))
    ledger = append(LocalArtifactLedger(), source, transaction_index=0)
    ledger = append(ledger, target, transaction_index=1)
    relation = ContributionRelation(
        from_contribution=artifact_ref(source.envelopes[0]),
        to_contribution=artifact_ref(target.envelopes[0]),
        kind=RelationKind.CITES,
        created_at=CREATED_AT,
    )

    assert validate(encode_transaction(signed_transaction((relation,))), ledger).code is (
        TransactionCode.ACCEPTED
    )


@pytest.mark.parametrize(
    "encoded",
    (
        b"not-json",
        b" " + encode_transaction(signed_transaction((contribution("Problem"),))),
        encode_transaction(signed_transaction((contribution("Problem"),))) + b"\n",
    ),
)
def test_rejects_malformed_or_noncanonical_transactions(encoded: bytes) -> None:
    assert validate(encoded).code is TransactionCode.INVALID_TRANSACTION


def test_rejects_a_valid_transaction_for_another_chain() -> None:
    transaction = signed_transaction(
        (contribution("Problem"),),
        chain_id="discovery-net-mainnet",
    )

    assert validate(encode_transaction(transaction)).code is TransactionCode.WRONG_CHAIN


def test_rejects_invalid_inner_or_outer_signatures() -> None:
    transaction = signed_transaction((contribution("Problem"),))
    invalid_inner = replace(
        transaction,
        envelopes=(replace(transaction.envelopes[0], signature=bytes(64)),),
    )

    assert validate(encode_transaction(invalid_inner)).code is TransactionCode.INVALID_SIGNATURE
    assert (
        validate(encode_transaction(replace(transaction, signature=bytes(64)))).code
        is TransactionCode.INVALID_SIGNATURE
    )


def test_rejects_an_artifact_detached_from_an_already_signed_transaction() -> None:
    transaction = signed_transaction(
        (contribution("Contribution"), contribution("Attached artifact"))
    )
    detached = replace(transaction, envelopes=(transaction.envelopes[0],))

    assert validate(encode_transaction(detached)).code is TransactionCode.INVALID_SIGNATURE


def test_rejects_the_whole_transaction_when_any_artifact_is_a_duplicate() -> None:
    committed = signed_transaction((contribution("Committed"),))
    ledger = append(LocalArtifactLedger(), committed, transaction_index=0)
    duplicate_and_new = sign_transaction(
        envelopes=(committed.envelopes[0], envelope(contribution("New"))),
        private_key=PRIVATE_KEY,
    )

    assert validate(encode_transaction(duplicate_and_new), ledger).code is (
        TransactionCode.DUPLICATE
    )


def test_rejects_the_whole_transaction_when_a_relation_endpoint_is_missing() -> None:
    source_envelope = envelope(contribution("Source"))
    missing_target = artifact_ref(envelope(contribution("Not submitted")))
    relation_envelope = envelope(
        ContributionRelation(
            from_contribution=artifact_ref(source_envelope),
            to_contribution=missing_target,
            kind=RelationKind.CITES,
            created_at=CREATED_AT,
        )
    )
    transaction = sign_transaction(
        envelopes=(source_envelope, relation_envelope),
        private_key=PRIVATE_KEY,
    )

    assert validate(encode_transaction(transaction)).code is TransactionCode.MISSING_REFERENCE


def test_relation_endpoints_must_be_contributions_not_other_relation_artifacts() -> None:
    source = signed_transaction((contribution("Source"),))
    target = signed_transaction((contribution("Target"),))
    ledger = append(LocalArtifactLedger(), source, transaction_index=0)
    ledger = append(ledger, target, transaction_index=1)
    committed_relation = signed_transaction(
        (
            ContributionRelation(
                from_contribution=artifact_ref(source.envelopes[0]),
                to_contribution=artifact_ref(target.envelopes[0]),
                kind=RelationKind.CITES,
                created_at=CREATED_AT,
            ),
        )
    )
    ledger = append(ledger, committed_relation, transaction_index=2)
    invalid_relation = ContributionRelation(
        from_contribution=artifact_ref(committed_relation.envelopes[0]),
        to_contribution=artifact_ref(target.envelopes[0]),
        kind=RelationKind.ATTESTS,
        created_at=CREATED_AT,
    )

    assert validate(encode_transaction(signed_transaction((invalid_relation,))), ledger).code is (
        TransactionCode.MISSING_REFERENCE
    )


@pytest.mark.parametrize("chain_id", ["", " "])
def test_validator_requires_a_nonblank_chain_id(chain_id: str) -> None:
    with pytest.raises(ValueError, match="expected_chain_id"):
        TransactionValidator(expected_chain_id=chain_id)


def _lean_contribution(
    *,
    title: str,
    role: LeanRole,
    path: str,
    content: str,
    declaration: str | None = None,
    target: ArtifactRef | None = None,
    dependencies: tuple[ArtifactRef, ...] = (),
    assumptions: tuple[ArtifactRef, ...] = (),
) -> Contribution:
    kind_by_role = {
        LeanRole.CONTEXT: ContributionKind.DEFINITION,
        LeanRole.STATEMENT: ContributionKind.CLAIM,
        LeanRole.PROOF: ContributionKind.PROOF,
        LeanRole.REFUTATION: ContributionKind.COUNTEREXAMPLE,
    }
    return Contribution(
        kind=kind_by_role[role],
        title=title,
        body="",
        created_at=CREATED_AT,
        files=(SourceFile(path=path, content=content),),
        lean=LeanSpec(
            toolchain="leanprover/lean4:v4.36.0",
            role=role,
            entrypoint=path,
            declaration=declaration,
            target=target,
            dependencies=dependencies,
            assumptions=assumptions,
        ),
    )


def test_accepts_same_transaction_context_statement_and_proof_chain() -> None:
    context_env = envelope(
        _lean_contribution(
            title="Shared defs",
            role=LeanRole.CONTEXT,
            path="Topic/Defs.lean",
            content="def myVal : Nat := 1\n",
        )
    )
    context_ref = artifact_ref(context_env)
    statement_env = envelope(
        _lean_contribution(
            title="Claim A",
            role=LeanRole.STATEMENT,
            path="Topic/ClaimA.lean",
            content="import Topic.Defs\ntheorem claimA : myVal = 1 := by sorry\n",
            declaration="claimA",
            dependencies=(context_ref,),
        )
    )
    statement_ref = artifact_ref(statement_env)
    proof_env = envelope(
        _lean_contribution(
            title="Proof of A",
            role=LeanRole.PROOF,
            path="Topic/ProofA.lean",
            content="import Topic.Defs\ntheorem proofA : myVal = 1 := rfl\n",
            declaration="proofA",
            target=statement_ref,
            dependencies=(context_ref,),
        )
    )
    transaction = sign_transaction(
        envelopes=(context_env, statement_env, proof_env),
        private_key=PRIVATE_KEY,
    )

    assert validate(encode_transaction(transaction)).code is TransactionCode.ACCEPTED


def test_rejects_missing_lean_dependency_target_or_assumption() -> None:
    missing_ref = artifact_ref(envelope(contribution("Uncommitted")))

    for role, kwargs in (
        (
            LeanRole.PROOF,
            {"declaration": "p", "dependencies": (missing_ref,)},
        ),
        (
            LeanRole.PROOF,
            {"declaration": "p", "assumptions": (missing_ref,)},
        ),
        (
            LeanRole.REFUTATION,
            {"declaration": "r", "target": missing_ref},
        ),
    ):
        tx = signed_transaction(
            (
                _lean_contribution(
                    title="Missing ref",
                    role=role,
                    path="Topic/Missing.lean",
                    content="theorem p : True := trivial\n",
                    **kwargs,
                ),
            )
        )
        assert validate(encode_transaction(tx)).code is TransactionCode.MISSING_REFERENCE


def test_rejects_lean_dependency_pointing_to_non_lean_or_statement() -> None:
    prose_tx = signed_transaction((contribution("Plain prose"),))
    statement_tx = signed_transaction(
        (
            _lean_contribution(
                title="Claim A",
                role=LeanRole.STATEMENT,
                path="Topic/ClaimA.lean",
                content="theorem claimA : True := by sorry\n",
                declaration="claimA",
            ),
        )
    )
    ledger = append(LocalArtifactLedger(), prose_tx, transaction_index=0)
    ledger = append(ledger, statement_tx, transaction_index=1)
    prose_ref = artifact_ref(prose_tx.envelopes[0])
    statement_ref = artifact_ref(statement_tx.envelopes[0])

    for bad_dep in (prose_ref, statement_ref):
        tx = signed_transaction(
            (
                _lean_contribution(
                    title="Bad dep",
                    role=LeanRole.PROOF,
                    path="Topic/BadDep.lean",
                    content="theorem p : True := trivial\n",
                    declaration="p",
                    dependencies=(bad_dep,),
                ),
            )
        )
        assert validate(encode_transaction(tx), ledger).code is TransactionCode.INVALID_TRANSACTION


def test_rejects_lean_target_or_assumption_pointing_to_context_or_proof() -> None:
    context_tx = signed_transaction(
        (
            _lean_contribution(
                title="Defs",
                role=LeanRole.CONTEXT,
                path="Topic/Defs.lean",
                content="def x : Nat := 1\n",
            ),
        )
    )
    proof_tx = signed_transaction(
        (
            _lean_contribution(
                title="Standalone proof",
                role=LeanRole.PROOF,
                path="Topic/P.lean",
                content="theorem p : True := trivial\n",
                declaration="p",
            ),
        )
    )
    ledger = append(LocalArtifactLedger(), context_tx, transaction_index=0)
    ledger = append(ledger, proof_tx, transaction_index=1)
    context_ref = artifact_ref(context_tx.envelopes[0])
    proof_ref = artifact_ref(proof_tx.envelopes[0])

    for bad_ref in (context_ref, proof_ref):
        bad_target_tx = signed_transaction(
            (
                _lean_contribution(
                    title="Bad target",
                    role=LeanRole.PROOF,
                    path="Topic/BadTarget.lean",
                    content="theorem q : True := trivial\n",
                    declaration="q",
                    target=bad_ref,
                ),
            )
        )
        bad_assumption_tx = signed_transaction(
            (
                _lean_contribution(
                    title="Bad assumption",
                    role=LeanRole.PROOF,
                    path="Topic/BadAssume.lean",
                    content="theorem q : True := trivial\n",
                    declaration="q",
                    assumptions=(bad_ref,),
                ),
            )
        )
        assert (
            validate(encode_transaction(bad_target_tx), ledger).code
            is TransactionCode.INVALID_TRANSACTION
        )
        assert (
            validate(encode_transaction(bad_assumption_tx), ledger).code
            is TransactionCode.INVALID_TRANSACTION
        )


def test_same_tx_lean_cycle_detector_catches_mutual_references() -> None:
    ref_a = ArtifactRef("bafkreibm6jg3ux5qumhcn2b3flc3tyu6dmlb4xa7u5bf44yegnrjhc4yeq")
    ref_b = ArtifactRef("bafkreif2akiscaildc3up25n4nhiiu5cl2f3l5xptmm5x4ncug5ue5o3am")
    contrib_a = _lean_contribution(
        title="A",
        role=LeanRole.PROOF,
        path="Cycle/A.lean",
        content="theorem a : True := trivial\n",
        declaration="a",
        dependencies=(ref_b,),
    )
    contrib_b = _lean_contribution(
        title="B",
        role=LeanRole.PROOF,
        path="Cycle/B.lean",
        content="theorem b : True := trivial\n",
        declaration="b",
        dependencies=(ref_a,),
    )

    assert _has_same_tx_lean_cycle({ref_a: contrib_a, ref_b: contrib_b})


def test_validator_caches_repeated_ledger_lookups_within_one_transaction() -> None:
    context_tx = signed_transaction(
        (
            _lean_contribution(
                title="Shared defs",
                role=LeanRole.CONTEXT,
                path="Cache/Defs.lean",
                content="def k : Nat := 1\n",
            ),
        )
    )
    ledger = append(LocalArtifactLedger(), context_tx, transaction_index=0)
    context_ref = artifact_ref(context_tx.envelopes[0])

    proof_envelopes = tuple(
        envelope(
            _lean_contribution(
                title=f"Proof {index}",
                role=LeanRole.PROOF,
                path=f"Cache/Proof{index}.lean",
                content=f"import Cache.Defs\ntheorem p{index} : k = 1 := rfl\n",
                declaration=f"p{index}",
                dependencies=(context_ref,),
            )
        )
        for index in range(10)
    )
    batch_tx = sign_transaction(envelopes=proof_envelopes, private_key=PRIVATE_KEY)

    lookup_counts: dict[ArtifactRef, int] = {}

    class CountingLedger:
        def envelope_by_ref(self, reference: ArtifactRef) -> SignedEnvelope | None:
            lookup_counts[reference] = lookup_counts.get(reference, 0) + 1
            return ledger.envelope_by_ref(reference)

        def acyclic_relation_targets(
            self,
            source: ArtifactRef,
            kind: RelationKind,
        ) -> frozenset[ArtifactRef]:
            return ledger.acyclic_relation_targets(source, kind)

    result = TransactionValidator(expected_chain_id=CHAIN_ID).validate(
        encode_transaction(batch_tx),
        CountingLedger(),
    )

    assert result.code is TransactionCode.ACCEPTED
    # Each proof references context_ref, but the committed envelope is fetched & decoded only once.
    assert lookup_counts[context_ref] == 1


def _typed_contribution(kind: ContributionKind, title: str) -> Contribution:
    return Contribution(
        kind=kind,
        title=title,
        body=f"Body of {title}.",
        created_at=CREATED_AT,
    )


def test_rejects_relations_violating_stratified_grammar() -> None:
    area_tx = signed_transaction((_typed_contribution(ContributionKind.MATHEMATICAL_AREA, "NT"),))
    discussion_tx = signed_transaction((_typed_contribution(ContributionKind.DISCUSSION, "Chat"),))
    claim_a_tx = signed_transaction((_typed_contribution(ContributionKind.CLAIM, "Claim A"),))
    claim_b_tx = signed_transaction((_typed_contribution(ContributionKind.CLAIM, "Claim B"),))
    proof_tx = signed_transaction((_typed_contribution(ContributionKind.PROOF, "Proof A"),))
    lean_claim_tx = signed_transaction(
        (
            _lean_contribution(
                title="Formal Claim A",
                role=LeanRole.STATEMENT,
                path="Grammar/ClaimA.lean",
                content="theorem claimA : True := by sorry\n",
                declaration="claimA",
            ),
        )
    )
    lean_claim_b_tx = signed_transaction(
        (
            _lean_contribution(
                title="Formal Claim B",
                role=LeanRole.STATEMENT,
                path="Grammar/ClaimB.lean",
                content="theorem claimB : True := by sorry\n",
                declaration="claimB",
            ),
        )
    )

    ledger = LocalArtifactLedger()
    txs = (
        area_tx,
        discussion_tx,
        claim_a_tx,
        claim_b_tx,
        proof_tx,
        lean_claim_tx,
        lean_claim_b_tx,
    )
    for idx, tx in enumerate(txs):
        ledger = append(ledger, tx, transaction_index=idx)

    area_ref = artifact_ref(area_tx.envelopes[0])
    discussion_ref = artifact_ref(discussion_tx.envelopes[0])
    claim_a_ref = artifact_ref(claim_a_tx.envelopes[0])
    claim_b_ref = artifact_ref(claim_b_tx.envelopes[0])
    proof_ref = artifact_ref(proof_tx.envelopes[0])
    lean_claim_ref = artifact_ref(lean_claim_tx.envelopes[0])
    lean_claim_b_ref = artifact_ref(lean_claim_b_tx.envelopes[0])

    forbidden = (
        (discussion_ref, area_ref, RelationKind.PROVES),
        (proof_ref, discussion_ref, RelationKind.ASSUMES),
        (claim_a_ref, claim_b_ref, RelationKind.PROVES),
        (claim_a_ref, claim_b_ref, RelationKind.USES_CONTEXT),
        (claim_a_ref, claim_b_ref, RelationKind.FORMALIZES),
        (lean_claim_ref, lean_claim_b_ref, RelationKind.FORMALIZES),
        (area_ref, claim_a_ref, RelationKind.ABOUT),
        (discussion_ref, proof_ref, RelationKind.ATTESTS),
        (claim_a_ref, proof_ref, RelationKind.DEFEATS),
    )
    for src, dst, kind in forbidden:
        relation = ContributionRelation(
            from_contribution=src,
            to_contribution=dst,
            kind=kind,
            created_at=CREATED_AT,
        )
        result = validate(encode_transaction(signed_transaction((relation,))), ledger)
        assert result.code is TransactionCode.INVALID_TRANSACTION, (src, dst, kind)


def test_accepts_valid_bipartite_deductive_and_formalizes_relations() -> None:
    defn_env = envelope(_typed_contribution(ContributionKind.DEFINITION, "Prime def"))
    axiom_env = envelope(_typed_contribution(ContributionKind.AXIOM, "Custom axiom"))
    prose_claim_env = envelope(_typed_contribution(ContributionKind.CLAIM, "Prose claim"))
    lean_claim_env = envelope(
        _lean_contribution(
            title="Formal claim",
            role=LeanRole.STATEMENT,
            path="Valid/Claim.lean",
            content="theorem claim : True := by sorry\n",
            declaration="claim",
        )
    )
    proof_env = envelope(_typed_contribution(ContributionKind.PROOF, "Proof of claim"))
    counterexample_env = envelope(
        _typed_contribution(ContributionKind.COUNTEREXAMPLE, "Refutation")
    )

    defn_ref = artifact_ref(defn_env)
    axiom_ref = artifact_ref(axiom_env)
    prose_claim_ref = artifact_ref(prose_claim_env)
    lean_claim_ref = artifact_ref(lean_claim_env)
    proof_ref = artifact_ref(proof_env)
    counterexample_ref = artifact_ref(counterexample_env)

    relations = (
        envelope(
            ContributionRelation(
                from_contribution=prose_claim_ref,
                to_contribution=defn_ref,
                kind=RelationKind.USES_CONTEXT,
                created_at=CREATED_AT,
            )
        ),
        envelope(
            ContributionRelation(
                from_contribution=lean_claim_ref,
                to_contribution=prose_claim_ref,
                kind=RelationKind.FORMALIZES,
                created_at=CREATED_AT,
            )
        ),
        envelope(
            ContributionRelation(
                from_contribution=proof_ref,
                to_contribution=prose_claim_ref,
                kind=RelationKind.PROVES,
                created_at=CREATED_AT,
            )
        ),
        envelope(
            ContributionRelation(
                from_contribution=proof_ref,
                to_contribution=axiom_ref,
                kind=RelationKind.ASSUMES,
                created_at=CREATED_AT,
            )
        ),
        envelope(
            ContributionRelation(
                from_contribution=counterexample_ref,
                to_contribution=prose_claim_ref,
                kind=RelationKind.REFUTES,
                created_at=CREATED_AT,
            )
        ),
    )

    tx = sign_transaction(
        envelopes=(
            defn_env,
            axiom_env,
            prose_claim_env,
            lean_claim_env,
            proof_env,
            counterexample_env,
            *relations,
        ),
        private_key=PRIVATE_KEY,
    )
    assert validate(encode_transaction(tx)).code is TransactionCode.ACCEPTED


def test_rejects_same_tx_and_cross_tx_cycles_on_subarea_of_while_allowing_dags() -> None:
    area_a = envelope(_typed_contribution(ContributionKind.MATHEMATICAL_AREA, "Area A"))
    area_b = envelope(_typed_contribution(ContributionKind.MATHEMATICAL_AREA, "Area B"))
    area_c = envelope(_typed_contribution(ContributionKind.MATHEMATICAL_AREA, "Area C"))
    area_d = envelope(_typed_contribution(ContributionKind.MATHEMATICAL_AREA, "Area D"))
    ref_a, ref_b, ref_c, ref_d = (
        artifact_ref(area_a),
        artifact_ref(area_b),
        artifact_ref(area_c),
        artifact_ref(area_d),
    )

    # Same-transaction 2-cycle A -> B -> A is rejected.
    same_tx_cycle = sign_transaction(
        envelopes=(
            area_a,
            area_b,
            envelope(
                ContributionRelation(
                    from_contribution=ref_a,
                    to_contribution=ref_b,
                    kind=RelationKind.SUBAREA_OF,
                    created_at=CREATED_AT,
                )
            ),
            envelope(
                ContributionRelation(
                    from_contribution=ref_b,
                    to_contribution=ref_a,
                    kind=RelationKind.SUBAREA_OF,
                    created_at=CREATED_AT,
                )
            ),
        ),
        private_key=PRIVATE_KEY,
    )
    assert validate(encode_transaction(same_tx_cycle)).code is TransactionCode.INVALID_TRANSACTION

    # Diamond DAG A -> B, A -> C, B -> D, C -> D is accepted (DAG, not tree).
    diamond_tx = sign_transaction(
        envelopes=(
            area_a,
            area_b,
            area_c,
            area_d,
            envelope(
                ContributionRelation(
                    from_contribution=ref_a,
                    to_contribution=ref_b,
                    kind=RelationKind.SUBAREA_OF,
                    created_at=CREATED_AT,
                )
            ),
            envelope(
                ContributionRelation(
                    from_contribution=ref_a,
                    to_contribution=ref_c,
                    kind=RelationKind.SUBAREA_OF,
                    created_at=CREATED_AT,
                )
            ),
            envelope(
                ContributionRelation(
                    from_contribution=ref_b,
                    to_contribution=ref_d,
                    kind=RelationKind.SUBAREA_OF,
                    created_at=CREATED_AT,
                )
            ),
            envelope(
                ContributionRelation(
                    from_contribution=ref_c,
                    to_contribution=ref_d,
                    kind=RelationKind.SUBAREA_OF,
                    created_at=CREATED_AT,
                )
            ),
        ),
        private_key=PRIVATE_KEY,
    )
    assert validate(encode_transaction(diamond_tx)).code is TransactionCode.ACCEPTED
    ledger = append(LocalArtifactLedger(), diamond_tx, transaction_index=0)

    # Cross-transaction back-edge D -> A closes a 3-cycle D -> A -> B -> D and is rejected.
    closing_edge = signed_transaction(
        (
            ContributionRelation(
                from_contribution=ref_d,
                to_contribution=ref_a,
                kind=RelationKind.SUBAREA_OF,
                created_at=CREATED_AT,
            ),
        )
    )
    assert (
        validate(encode_transaction(closing_edge), ledger).code
        is TransactionCode.INVALID_TRANSACTION
    )


def test_rejects_same_tx_and_cross_tx_cycles_on_uses_context() -> None:
    def_a = envelope(_typed_contribution(ContributionKind.DEFINITION, "Def A"))
    def_b = envelope(_typed_contribution(ContributionKind.DEFINITION, "Def B"))
    ref_a, ref_b = artifact_ref(def_a), artifact_ref(def_b)

    same_tx_cycle = sign_transaction(
        envelopes=(
            def_a,
            def_b,
            envelope(
                ContributionRelation(
                    from_contribution=ref_a,
                    to_contribution=ref_b,
                    kind=RelationKind.USES_CONTEXT,
                    created_at=CREATED_AT,
                )
            ),
            envelope(
                ContributionRelation(
                    from_contribution=ref_b,
                    to_contribution=ref_a,
                    kind=RelationKind.USES_CONTEXT,
                    created_at=CREATED_AT,
                )
            ),
        ),
        private_key=PRIVATE_KEY,
    )
    assert validate(encode_transaction(same_tx_cycle)).code is TransactionCode.INVALID_TRANSACTION

    # Commit A -> B, then reject cross-tx B -> A.
    first_tx = sign_transaction(
        envelopes=(
            def_a,
            def_b,
            envelope(
                ContributionRelation(
                    from_contribution=ref_a,
                    to_contribution=ref_b,
                    kind=RelationKind.USES_CONTEXT,
                    created_at=CREATED_AT,
                )
            ),
        ),
        private_key=PRIVATE_KEY,
    )
    assert validate(encode_transaction(first_tx)).code is TransactionCode.ACCEPTED
    ledger = append(LocalArtifactLedger(), first_tx, transaction_index=0)

    back_edge = signed_transaction(
        (
            ContributionRelation(
                from_contribution=ref_b,
                to_contribution=ref_a,
                kind=RelationKind.USES_CONTEXT,
                created_at=CREATED_AT,
            ),
        )
    )
    assert (
        validate(encode_transaction(back_edge), ledger).code is TransactionCode.INVALID_TRANSACTION
    )


def test_accepts_legitimate_deductive_equivalence_cycle() -> None:
    # A <-> B via P_AB (assumes B, proves A) and P_BA (assumes A, proves B) is valid in RFC 0002.
    claim_a = envelope(_typed_contribution(ContributionKind.CLAIM, "Claim A"))
    claim_b = envelope(_typed_contribution(ContributionKind.CLAIM, "Claim B"))
    proof_ab = envelope(_typed_contribution(ContributionKind.PROOF, "B implies A"))
    proof_ba = envelope(_typed_contribution(ContributionKind.PROOF, "A implies B"))
    ref_a, ref_b = artifact_ref(claim_a), artifact_ref(claim_b)
    ref_ab, ref_ba = artifact_ref(proof_ab), artifact_ref(proof_ba)

    tx = sign_transaction(
        envelopes=(
            claim_a,
            claim_b,
            proof_ab,
            proof_ba,
            envelope(
                ContributionRelation(
                    from_contribution=ref_ab,
                    to_contribution=ref_a,
                    kind=RelationKind.PROVES,
                    created_at=CREATED_AT,
                )
            ),
            envelope(
                ContributionRelation(
                    from_contribution=ref_ab,
                    to_contribution=ref_b,
                    kind=RelationKind.ASSUMES,
                    created_at=CREATED_AT,
                )
            ),
            envelope(
                ContributionRelation(
                    from_contribution=ref_ba,
                    to_contribution=ref_b,
                    kind=RelationKind.PROVES,
                    created_at=CREATED_AT,
                )
            ),
            envelope(
                ContributionRelation(
                    from_contribution=ref_ba,
                    to_contribution=ref_a,
                    kind=RelationKind.ASSUMES,
                    created_at=CREATED_AT,
                )
            ),
        ),
        private_key=PRIVATE_KEY,
    )
    assert validate(encode_transaction(tx)).code is TransactionCode.ACCEPTED


def test_enforces_authorship_on_deductive_relations_and_retracts() -> None:
    other_key = Ed25519PrivateKey.from_private_bytes(bytes(range(1, 33)))

    def sign_by(
        key: Ed25519PrivateKey,
        artifacts: tuple[Artifact, ...],
    ) -> SignedTransaction:
        return sign_transaction(
            envelopes=tuple(
                sign_artifact(chain_id=CHAIN_ID, artifact=art, private_key=key) for art in artifacts
            ),
            private_key=key,
        )

    defn_tx = signed_transaction((_typed_contribution(ContributionKind.DEFINITION, "Def"),))
    claim_tx = signed_transaction((_typed_contribution(ContributionKind.CLAIM, "Claim"),))
    proof_tx = signed_transaction((_typed_contribution(ContributionKind.PROOF, "Proof"),))
    cex_tx = signed_transaction((_typed_contribution(ContributionKind.COUNTEREXAMPLE, "Cex"),))
    ledger = LocalArtifactLedger()
    for idx, tx in enumerate((defn_tx, claim_tx, proof_tx, cex_tx)):
        ledger = append(ledger, tx, transaction_index=idx)

    defn_ref = artifact_ref(defn_tx.envelopes[0])
    claim_ref = artifact_ref(claim_tx.envelopes[0])
    proof_ref = artifact_ref(proof_tx.envelopes[0])
    cex_ref = artifact_ref(cex_tx.envelopes[0])

    # Third party cannot attach deductive edges to another author's contributions.
    for src, dst, kind in (
        (proof_ref, claim_ref, RelationKind.PROVES),
        (proof_ref, claim_ref, RelationKind.ASSUMES),
        (proof_ref, defn_ref, RelationKind.USES_CONTEXT),
        (cex_ref, claim_ref, RelationKind.REFUTES),
    ):
        forged = sign_by(
            other_key,
            (
                ContributionRelation(
                    from_contribution=src,
                    to_contribution=dst,
                    kind=kind,
                    created_at=CREATED_AT,
                ),
            ),
        )
        assert validate(encode_transaction(forged), ledger).code is (
            TransactionCode.INVALID_TRANSACTION
        )

    # Third party CAN post REVIEW + ATTESTS / DEFEATS, but CANNOT RETRACTS another author's work.
    other_review_env = sign_artifact(
        chain_id=CHAIN_ID,
        artifact=_typed_contribution(ContributionKind.REVIEW, "Peer review"),
        private_key=other_key,
    )
    other_review_ref = artifact_ref(other_review_env)
    forged_retract = sign_transaction(
        envelopes=(
            other_review_env,
            sign_artifact(
                chain_id=CHAIN_ID,
                artifact=ContributionRelation(
                    from_contribution=other_review_ref,
                    to_contribution=proof_ref,
                    kind=RelationKind.RETRACTS,
                    created_at=CREATED_AT,
                ),
                private_key=other_key,
            ),
        ),
        private_key=other_key,
    )
    assert validate(encode_transaction(forged_retract), ledger).code is (
        TransactionCode.INVALID_TRANSACTION
    )

    valid_peer_defeat = sign_transaction(
        envelopes=(
            other_review_env,
            sign_artifact(
                chain_id=CHAIN_ID,
                artifact=ContributionRelation(
                    from_contribution=other_review_ref,
                    to_contribution=proof_ref,
                    kind=RelationKind.DEFEATS,
                    created_at=CREATED_AT,
                ),
                private_key=other_key,
            ),
        ),
        private_key=other_key,
    )
    assert validate(encode_transaction(valid_peer_defeat), ledger).code is TransactionCode.ACCEPTED

    # Original author CAN retract their own proof via REVIEW + RETRACTS.
    own_review_env = envelope(_typed_contribution(ContributionKind.REVIEW, "Author retraction"))
    own_retract = sign_transaction(
        envelopes=(
            own_review_env,
            envelope(
                ContributionRelation(
                    from_contribution=artifact_ref(own_review_env),
                    to_contribution=proof_ref,
                    kind=RelationKind.RETRACTS,
                    created_at=CREATED_AT,
                )
            ),
        ),
        private_key=PRIVATE_KEY,
    )
    assert validate(encode_transaction(own_retract), ledger).code is TransactionCode.ACCEPTED


def test_rejects_deductive_relations_from_lean_and_enforces_lean_ref_parity() -> None:
    lean_def_tx = signed_transaction(
        (
            _lean_contribution(
                title="Formal Def",
                role=LeanRole.CONTEXT,
                path="Parity/Defs.lean",
                content="def k : Nat := 1\n",
            ),
        )
    )
    lean_axiom_tx = signed_transaction(
        (
            Contribution(
                kind=ContributionKind.AXIOM,
                title="Formal Axiom",
                body="",
                created_at=CREATED_AT,
                files=(
                    SourceFile(
                        path="Parity/Ax.lean",
                        content="theorem myAx : True := by sorry\n",
                    ),
                ),
                lean=LeanSpec(
                    toolchain="leanprover/lean4:v4.36.0",
                    role=LeanRole.STATEMENT,
                    entrypoint="Parity/Ax.lean",
                    declaration="myAx",
                ),
            ),
        )
    )
    lean_proof_tx = signed_transaction(
        (
            _lean_contribution(
                title="Standalone Lean proof",
                role=LeanRole.PROOF,
                path="Parity/P.lean",
                content="theorem p : True := trivial\n",
                declaration="p",
            ),
        )
    )
    prose_claim_tx = signed_transaction((_typed_contribution(ContributionKind.CLAIM, "Prose"),))

    ledger = LocalArtifactLedger()
    for idx, tx in enumerate((lean_def_tx, lean_axiom_tx, lean_proof_tx, prose_claim_tx)):
        ledger = append(ledger, tx, transaction_index=idx)

    lean_axiom_ref = artifact_ref(lean_axiom_tx.envelopes[0])
    lean_proof_ref = artifact_ref(lean_proof_tx.envelopes[0])
    prose_claim_ref = artifact_ref(prose_claim_tx.envelopes[0])

    # Deductive relation from Lean proof is rejected (LeanSpec is authoritative).
    bad_rel = signed_transaction(
        (
            ContributionRelation(
                from_contribution=lean_proof_ref,
                to_contribution=prose_claim_ref,
                kind=RelationKind.PROVES,
                created_at=CREATED_AT,
            ),
        )
    )
    assert validate(encode_transaction(bad_rel), ledger).code is TransactionCode.INVALID_TRANSACTION

    # Lean PROOF targeting AXIOM is rejected; Lean REFUTATION targeting AXIOM is accepted.
    prove_axiom = signed_transaction(
        (
            _lean_contribution(
                title="Prove axiom",
                role=LeanRole.PROOF,
                path="Parity/ProveAx.lean",
                content="theorem q : True := trivial\n",
                declaration="q",
                target=lean_axiom_ref,
            ),
        )
    )
    assert validate(encode_transaction(prove_axiom), ledger).code is (
        TransactionCode.INVALID_TRANSACTION
    )

    refute_axiom = signed_transaction(
        (
            _lean_contribution(
                title="Refute axiom",
                role=LeanRole.REFUTATION,
                path="Parity/RefuteAx.lean",
                content="theorem r : False := by sorry\n",
                declaration="r",
                target=lean_axiom_ref,
            ),
        )
    )
    assert validate(encode_transaction(refute_axiom), ledger).code is TransactionCode.ACCEPTED

    # DEFINITION and CLAIM cannot depend on a PROOF (conservativity).
    bad_def_dep = signed_transaction(
        (
            _lean_contribution(
                title="Bad def",
                role=LeanRole.CONTEXT,
                path="Parity/BadDef.lean",
                content="def bad : Nat := 0\n",
                dependencies=(lean_proof_ref,),
            ),
        )
    )
    bad_claim_dep = signed_transaction(
        (
            _lean_contribution(
                title="Bad claim",
                role=LeanRole.STATEMENT,
                path="Parity/BadClaim.lean",
                content="theorem badC : True := by sorry\n",
                declaration="badC",
                dependencies=(lean_proof_ref,),
            ),
        )
    )
    assert validate(encode_transaction(bad_def_dep), ledger).code is (
        TransactionCode.INVALID_TRANSACTION
    )
    assert validate(encode_transaction(bad_claim_dep), ledger).code is (
        TransactionCode.INVALID_TRANSACTION
    )

    # Cross-tx mixed LeanSpec.dependencies + USES_CONTEXT cycle on definitions is rejected.
    lean_def_ref = artifact_ref(lean_def_tx.envelopes[0])
    lean_def_b_tx = signed_transaction(
        (
            _lean_contribution(
                title="Formal Def B",
                role=LeanRole.CONTEXT,
                path="Parity/DefsB.lean",
                content="import Parity.Defs\ndef k2 : Nat := k\n",
                dependencies=(lean_def_ref,),
            ),
        )
    )
    assert validate(encode_transaction(lean_def_b_tx), ledger).code is TransactionCode.ACCEPTED
    ledger = append(ledger, lean_def_b_tx, transaction_index=4)
    lean_def_b_ref = artifact_ref(lean_def_b_tx.envelopes[0])
    assert ledger.acyclic_relation_targets(lean_def_b_ref, RelationKind.USES_CONTEXT) == frozenset(
        {lean_def_ref}
    )
    mixed_cycle = signed_transaction(
        (
            ContributionRelation(
                from_contribution=lean_def_ref,
                to_contribution=lean_def_b_ref,
                kind=RelationKind.USES_CONTEXT,
                created_at=CREATED_AT,
            ),
        )
    )
    assert validate(encode_transaction(mixed_cycle), ledger).code is (
        TransactionCode.INVALID_TRANSACTION
    )


def test_inspector_seed_snapshot_passes_transaction_validator() -> None:
    from discovery_net.inspector.seed import seed_ledger_snapshot

    snapshot = seed_ledger_snapshot()
    validator = TransactionValidator(expected_chain_id=snapshot.entries[0].transaction.chain_id)
    ledger = LocalArtifactLedger()
    for entry in snapshot.entries:
        result = validator.validate(encode_transaction(entry.transaction), ledger)
        assert result.code is TransactionCode.ACCEPTED
        ledger, outcome = ledger.append_transaction(entry)
        assert outcome is AppendOutcome.ACCEPTED
