from dataclasses import dataclass, field, replace
from datetime import UTC, datetime

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from discovery_net.knowledge_graph import (
    Contribution,
    ContributionKind,
    ContributionRelation,
    RelationKind,
)
from discovery_net.node import (
    AppendOutcome,
    ArtifactLedgerEntry,
    ArtifactLedgerHead,
    ArtifactLedgerSnapshot,
    CometBFTCallbackHandler,
    FinalizeBlockResult,
    LocalArtifactLedger,
    TransactionCode,
    TransactionResult,
    TransactionValidator,
)
from discovery_net.wire import (
    TRANSACTION_LIMITS,
    SignedTransaction,
    artifact_ref,
    decode_transaction,
    encode_transaction,
    sign_artifact,
    sign_transaction,
)

CHAIN_ID = "discovery-net-devnet"
PRIVATE_KEY = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))


@dataclass(slots=True)
class MemoryArtifactLedgerStore:
    snapshot: ArtifactLedgerSnapshot | None = None
    failures_remaining: int = 0
    save_calls: int = 0
    saved_snapshots: list[ArtifactLedgerSnapshot] = field(default_factory=list)

    def load(self) -> ArtifactLedgerSnapshot | None:
        return self.snapshot

    def save(self, snapshot: ArtifactLedgerSnapshot) -> None:
        self.save_calls += 1
        if self.failures_remaining:
            self.failures_remaining -= 1
            raise OSError("persistence failed")
        self.snapshot = snapshot
        self.saved_snapshots.append(snapshot)


def signed_transaction(
    title: str,
    *,
    chain_id: str = CHAIN_ID,
) -> SignedTransaction:
    return sign_transaction(
        envelopes=(
            sign_artifact(
                chain_id=chain_id,
                artifact=Contribution(
                    kind=ContributionKind.CLAIM,
                    title=title,
                    body=f"Body for {title}",
                    created_at=datetime(2026, 8, 25, 12, tzinfo=UTC),
                ),
                private_key=PRIVATE_KEY,
            ),
        ),
        private_key=PRIVATE_KEY,
    )


def transaction(title: str, *, chain_id: str = CHAIN_ID) -> bytes:
    return encode_transaction(signed_transaction(title, chain_id=chain_id))


def callback_handler(
    store: MemoryArtifactLedgerStore | None = None,
) -> tuple[CometBFTCallbackHandler, MemoryArtifactLedgerStore]:
    artifact_store = store if store is not None else MemoryArtifactLedgerStore()
    return (
        CometBFTCallbackHandler(
            validator=TransactionValidator(expected_chain_id=CHAIN_ID),
            store=artifact_store,
        ),
        artifact_store,
    )


def invalid_signature_transaction(title: str) -> bytes:
    return encode_transaction(replace(signed_transaction(title), signature=bytes(64)))


def transaction_with_artifact_count(artifact_count: int) -> bytes:
    envelopes = tuple(
        signed_transaction(f"Artifact {index}").envelopes[0] for index in range(artifact_count)
    )
    return encode_transaction(sign_transaction(envelopes=envelopes, private_key=PRIVATE_KEY))


def test_check_tx_reads_committed_state_without_mutation() -> None:
    handler, store = callback_handler()
    encoded = transaction("First")

    assert handler.check_tx(encoded) == TransactionResult(code=TransactionCode.ACCEPTED)
    assert handler.check_tx(encoded) == TransactionResult(code=TransactionCode.ACCEPTED)
    assert store.save_calls == 0
    assert store.snapshot is None


def test_check_tx_and_finalize_block_enforce_identical_resource_limits() -> None:
    rejected_transactions = (
        (
            bytes(TRANSACTION_LIMITS.maximum_encoded_bytes + 1),
            TransactionCode.TRANSACTION_TOO_LARGE,
        ),
        (
            transaction_with_artifact_count(TRANSACTION_LIMITS.maximum_artifacts + 1),
            TransactionCode.TOO_MANY_ARTIFACTS,
        ),
    )

    for transaction_bytes, expected_code in rejected_transactions:
        handler, store = callback_handler()

        checked = handler.check_tx(transaction_bytes)
        finalized = handler.finalize_block(height=1, transactions=(transaction_bytes,))
        committed = handler.commit()

        assert checked.code is expected_code
        assert checked.reason
        assert len(finalized.transaction_results) == 1
        assert finalized.transaction_results[0] == checked
        assert committed == ()
        assert store.snapshot == ArtifactLedgerSnapshot(height=1, entries=())


def test_committed_head_changes_only_after_successful_commit() -> None:
    handler, _ = callback_handler()
    initial_head = ArtifactLedgerHead(
        height=0,
        state_hash=LocalArtifactLedger().state_hash(),
    )

    assert handler.committed_head() == initial_head

    finalized = handler.finalize_block(height=1, transactions=(transaction("First"),))

    assert handler.committed_head() == initial_head

    handler.commit()

    assert handler.committed_head() == ArtifactLedgerHead(
        height=1,
        state_hash=finalized.state_hash,
    )


def test_initialize_chain_validates_genesis_without_changing_state() -> None:
    handler, store = callback_handler()
    initial_head = handler.committed_head()

    state_hash = handler.initialize_chain(
        chain_id=CHAIN_ID,
        initial_height=1,
        genesis_state=b"",
    )

    assert state_hash == initial_head.state_hash
    assert handler.committed_head() == initial_head
    assert store.save_calls == 0
    assert store.snapshot is None


@pytest.mark.parametrize(
    ("chain_id", "initial_height", "genesis_state", "error"),
    [
        ("discovery-net-mainnet", 1, b"", "configured chain"),
        (CHAIN_ID, 2, b"", "initial height of 1"),
        (CHAIN_ID, 1, b"{}", "application state is not supported"),
    ],
)
def test_initialize_chain_rejects_unsupported_genesis(
    chain_id: str,
    initial_height: int,
    genesis_state: bytes,
    error: str,
) -> None:
    handler, _ = callback_handler()

    with pytest.raises(ValueError, match=error):
        handler.initialize_chain(
            chain_id=chain_id,
            initial_height=initial_height,
            genesis_state=genesis_state,
        )


def test_initialize_chain_must_precede_block_execution() -> None:
    handler, _ = callback_handler()
    handler.finalize_block(height=1, transactions=())

    with pytest.raises(RuntimeError, match="precede block execution"):
        handler.initialize_chain(
            chain_id=CHAIN_ID,
            initial_height=1,
            genesis_state=b"",
        )


def test_prepare_proposal_returns_the_longest_valid_prefix_within_the_byte_limit() -> None:
    handler, store = callback_handler()
    first = transaction("First")
    second = transaction("Second")
    third = transaction("Third")

    assert handler.prepare_proposal(
        transactions=(b"not-json", first, first, second, third),
        maximum_transaction_bytes=len(first) + len(second),
    ) == (first, second)
    assert handler.prepare_proposal(
        transactions=(first, second, third),
        maximum_transaction_bytes=len(first) + len(second) - 1,
    ) == (first,)
    assert store.save_calls == 0
    assert store.snapshot is None


def test_prepare_and_process_proposal_enforce_sequential_grammar_and_cycle_rules() -> None:
    handler, store = callback_handler()
    now = datetime(2026, 8, 25, 12, tzinfo=UTC)

    def _encode_artifacts(*artifacts: Contribution | ContributionRelation) -> bytes:
        envelopes = tuple(
            sign_artifact(chain_id=CHAIN_ID, artifact=art, private_key=PRIVATE_KEY)
            for art in artifacts
        )
        return encode_transaction(sign_transaction(envelopes=envelopes, private_key=PRIVATE_KEY))

    def_a = Contribution(kind=ContributionKind.DEFINITION, title="Def A", body="", created_at=now)
    def_b = Contribution(kind=ContributionKind.DEFINITION, title="Def B", body="", created_at=now)
    area = Contribution(
        kind=ContributionKind.MATHEMATICAL_AREA, title="NT", body="", created_at=now
    )
    discussion = Contribution(
        kind=ContributionKind.DISCUSSION, title="Chat", body="", created_at=now
    )

    env_a = sign_artifact(chain_id=CHAIN_ID, artifact=def_a, private_key=PRIVATE_KEY)
    env_b = sign_artifact(chain_id=CHAIN_ID, artifact=def_b, private_key=PRIVATE_KEY)
    env_area = sign_artifact(chain_id=CHAIN_ID, artifact=area, private_key=PRIVATE_KEY)
    env_disc = sign_artifact(chain_id=CHAIN_ID, artifact=discussion, private_key=PRIVATE_KEY)
    ref_a, ref_b = artifact_ref(env_a), artifact_ref(env_b)
    ref_area, ref_disc = artifact_ref(env_area), artifact_ref(env_disc)

    tx_nodes = encode_transaction(
        sign_transaction(envelopes=(env_a, env_b, env_area, env_disc), private_key=PRIVATE_KEY)
    )
    tx_valid_edge = _encode_artifacts(
        ContributionRelation(
            from_contribution=ref_a,
            to_contribution=ref_b,
            kind=RelationKind.USES_CONTEXT,
            created_at=now,
        )
    )
    tx_cycle_edge = _encode_artifacts(
        ContributionRelation(
            from_contribution=ref_b,
            to_contribution=ref_a,
            kind=RelationKind.USES_CONTEXT,
            created_at=now,
        )
    )
    tx_bad_grammar = _encode_artifacts(
        ContributionRelation(
            from_contribution=ref_disc,
            to_contribution=ref_area,
            kind=RelationKind.PROVES,
            created_at=now,
        )
    )

    # PrepareProposal keeps tx_nodes and dependent tx_valid_edge, dropping cycle & bad grammar.
    prepared = handler.prepare_proposal(
        transactions=(tx_nodes, tx_bad_grammar, tx_valid_edge, tx_cycle_edge),
        maximum_transaction_bytes=1 << 20,
    )
    assert prepared == (tx_nodes, tx_valid_edge)

    # ProcessProposal accepts the valid causal sequence and rejects any invalid/cyclic block.
    assert handler.process_proposal(height=1, transactions=prepared) is True
    assert handler.process_proposal(height=1, transactions=()) is True
    assert handler.process_proposal(height=1, transactions=(tx_nodes, tx_bad_grammar)) is False
    assert (
        handler.process_proposal(height=1, transactions=(tx_nodes, tx_valid_edge, tx_cycle_edge))
        is False
    )
    assert handler.process_proposal(height=2, transactions=prepared) is False
    assert store.save_calls == 0
    assert store.snapshot is None


@pytest.mark.parametrize("height", [0, -1, 1 << 63])
def test_process_proposal_rejects_height_outside_cometbft_range(height: int) -> None:
    handler, _ = callback_handler()

    with pytest.raises(ValueError, match="height"):
        handler.process_proposal(height=height, transactions=())


def test_process_proposal_requires_bytes_transactions() -> None:
    handler, _ = callback_handler()

    with pytest.raises(TypeError, match="transactions must contain bytes"):
        handler.process_proposal(
            height=1,
            transactions=(b"valid", "invalid"),  # type: ignore[arg-type]
        )


@pytest.mark.parametrize("maximum_transaction_bytes", [-1, 1 << 63])
def test_prepare_proposal_rejects_an_invalid_byte_limit(
    maximum_transaction_bytes: int,
) -> None:
    handler, _ = callback_handler()

    with pytest.raises(ValueError, match="maximum_transaction_bytes"):
        handler.prepare_proposal(
            transactions=(),
            maximum_transaction_bytes=maximum_transaction_bytes,
        )


def test_prepare_proposal_requires_bytes_transactions() -> None:
    handler, _ = callback_handler()

    with pytest.raises(TypeError, match="transactions must contain bytes"):
        handler.prepare_proposal(
            transactions=(b"valid", "invalid"),  # type: ignore[arg-type]
            maximum_transaction_bytes=100,
        )


def test_finalize_block_executes_transactions_in_order_without_persisting() -> None:
    handler, store = callback_handler()
    first = transaction("First")
    second = transaction("Second")
    transactions = (
        first,
        b"not-json",
        transaction("Wrong chain", chain_id="discovery-net-mainnet"),
        invalid_signature_transaction("Invalid signature"),
        first,
        second,
    )

    result = handler.finalize_block(height=1, transactions=transactions)

    expected_ledger = LocalArtifactLedger()
    for transaction_index in (0, 5):
        expected_ledger, outcome = expected_ledger.append_transaction(
            ArtifactLedgerEntry(
                transaction=decode_transaction(transactions[transaction_index]),
                height=1,
                transaction_index=transaction_index,
            )
        )
        assert outcome is AppendOutcome.ACCEPTED

    assert result.state_hash == expected_ledger.state_hash()
    assert tuple(item.code for item in result.transaction_results) == (
        TransactionCode.ACCEPTED,
        TransactionCode.INVALID_TRANSACTION,
        TransactionCode.WRONG_CHAIN,
        TransactionCode.INVALID_SIGNATURE,
        TransactionCode.DUPLICATE,
        TransactionCode.ACCEPTED,
    )
    assert all(
        item.reason == "" if item.code is TransactionCode.ACCEPTED else bool(item.reason)
        for item in result.transaction_results
    )
    assert store.save_calls == 0
    assert store.snapshot is None
    assert handler.check_tx(first) == TransactionResult(code=TransactionCode.ACCEPTED)


def test_finalize_block_applies_every_artifact_in_one_transaction_atomically() -> None:
    handler, store = callback_handler()
    problem = signed_transaction("Problem").envelopes[0]
    area = signed_transaction("Area").envelopes[0]
    relation = sign_artifact(
        chain_id=CHAIN_ID,
        artifact=ContributionRelation(
            from_contribution=artifact_ref(problem),
            to_contribution=artifact_ref(area),
            kind=RelationKind.ABOUT,
            created_at=datetime(2026, 8, 25, 12, tzinfo=UTC),
        ),
        private_key=PRIVATE_KEY,
    )
    encoded = encode_transaction(
        sign_transaction(
            envelopes=(problem, relation, area),
            private_key=PRIVATE_KEY,
        )
    )

    result = handler.finalize_block(height=1, transactions=(encoded,))
    committed = handler.commit()

    assert result.transaction_results == (TransactionResult(code=TransactionCode.ACCEPTED),)
    assert len(committed) == 1
    assert len(committed[0].transaction.envelopes) == 3
    assert store.snapshot == ArtifactLedgerSnapshot(height=1, entries=committed)


def test_finalize_block_discards_an_entire_transaction_with_a_missing_endpoint() -> None:
    handler, store = callback_handler()
    problem = signed_transaction("Problem").envelopes[0]
    missing_area = signed_transaction("Missing area").envelopes[0]
    relation = sign_artifact(
        chain_id=CHAIN_ID,
        artifact=ContributionRelation(
            from_contribution=artifact_ref(problem),
            to_contribution=artifact_ref(missing_area),
            kind=RelationKind.ABOUT,
            created_at=datetime(2026, 8, 25, 12, tzinfo=UTC),
        ),
        private_key=PRIVATE_KEY,
    )
    encoded = encode_transaction(
        sign_transaction(envelopes=(problem, relation), private_key=PRIVATE_KEY)
    )

    result = handler.finalize_block(height=1, transactions=(encoded,))
    committed = handler.commit()

    assert len(result.transaction_results) == 1
    assert result.transaction_results[0].code is TransactionCode.MISSING_REFERENCE
    assert str(artifact_ref(missing_area)) in result.transaction_results[0].reason
    assert committed == ()
    assert store.snapshot == ArtifactLedgerSnapshot(height=1, entries=())


def test_commit_persists_then_promotes_pending_state() -> None:
    handler, store = callback_handler()
    encoded = transaction("First")
    handler.finalize_block(height=1, transactions=(encoded,))

    committed_entries = handler.commit()

    assert len(committed_entries) == 1
    assert committed_entries[0] == ArtifactLedgerEntry(
        transaction=decode_transaction(encoded),
        height=1,
        transaction_index=0,
    )
    assert store.snapshot == ArtifactLedgerSnapshot(height=1, entries=committed_entries)
    duplicate_check = handler.check_tx(encoded)
    assert duplicate_check.code is TransactionCode.DUPLICATE
    assert duplicate_check.reason


def test_empty_block_advances_committed_height_without_changing_state_hash() -> None:
    handler, store = callback_handler()
    empty_hash = LocalArtifactLedger().state_hash()

    result = handler.finalize_block(height=1, transactions=())

    assert result == FinalizeBlockResult(transaction_results=(), state_hash=empty_hash)
    assert handler.commit() == ()
    assert store.snapshot == ArtifactLedgerSnapshot(height=1, entries=())

    next_result = handler.finalize_block(height=2, transactions=())
    assert next_result.state_hash == empty_hash


def test_handler_enforces_finalize_and_commit_sequence() -> None:
    handler, _ = callback_handler()

    with pytest.raises(RuntimeError, match="no finalized block"):
        handler.commit()
    with pytest.raises(ValueError, match="immediately follow"):
        handler.finalize_block(height=2, transactions=())

    handler.finalize_block(height=1, transactions=())
    with pytest.raises(RuntimeError, match="already awaiting commit"):
        handler.finalize_block(height=1, transactions=())

    handler.commit()
    with pytest.raises(ValueError, match="immediately follow"):
        handler.finalize_block(height=1, transactions=())
    with pytest.raises(ValueError, match="immediately follow"):
        handler.finalize_block(height=3, transactions=())


@pytest.mark.parametrize("height", [0, -1, 1 << 63])
def test_finalize_block_rejects_height_outside_cometbft_range(height: int) -> None:
    handler, _ = callback_handler()

    with pytest.raises(ValueError, match="height"):
        handler.finalize_block(height=height, transactions=())


@pytest.mark.parametrize("height", [True, "1"])
def test_finalize_block_requires_an_integer_height(height: object) -> None:
    handler, _ = callback_handler()

    with pytest.raises(TypeError, match="height must be an integer"):
        handler.finalize_block(height=height, transactions=())  # type: ignore[arg-type]


def test_failed_persistence_preserves_pending_and_committed_state_for_retry() -> None:
    store = MemoryArtifactLedgerStore(failures_remaining=1)
    handler, _ = callback_handler(store)
    encoded = transaction("First")
    handler.finalize_block(height=1, transactions=(encoded,))

    with pytest.raises(OSError, match="persistence failed"):
        handler.commit()

    assert store.snapshot is None
    assert handler.check_tx(encoded) == TransactionResult(code=TransactionCode.ACCEPTED)
    with pytest.raises(RuntimeError, match="already awaiting commit"):
        handler.finalize_block(height=1, transactions=(encoded,))

    committed_entries = handler.commit()

    assert store.save_calls == 2
    assert store.snapshot == ArtifactLedgerSnapshot(height=1, entries=committed_entries)
    duplicate_check = handler.check_tx(encoded)
    assert duplicate_check.code is TransactionCode.DUPLICATE
    assert duplicate_check.reason


def test_handler_recovers_committed_state_from_store() -> None:
    handler, store = callback_handler()
    first = transaction("First")
    handler.finalize_block(height=1, transactions=(first,))
    handler.commit()

    recovered, _ = callback_handler(store)

    duplicate_check = recovered.check_tx(first)
    assert duplicate_check.code is TransactionCode.DUPLICATE
    assert duplicate_check.reason
    second = transaction("Second")
    result = recovered.finalize_block(height=2, transactions=(second,))
    assert result.transaction_results == (TransactionResult(code=TransactionCode.ACCEPTED),)
    newly_committed = recovered.commit()
    assert store.snapshot is not None
    assert store.snapshot.height == 2
    assert len(store.snapshot.entries) == 2
    assert len(newly_committed) == 1
    assert newly_committed[0].transaction == decode_transaction(second)


def test_uncommitted_block_can_be_reexecuted_after_restart() -> None:
    first_handler, store = callback_handler()
    transactions = (transaction("First"), transaction("Second"))
    first_result = first_handler.finalize_block(height=1, transactions=transactions)

    recovered, _ = callback_handler(store)
    replayed_result = recovered.finalize_block(height=1, transactions=transactions)

    assert replayed_result == first_result
    recovered.commit()
    assert store.snapshot is not None
    assert store.snapshot.height == 1


@pytest.mark.parametrize(
    "transaction",
    [
        signed_transaction("Wrong chain", chain_id="discovery-net-mainnet"),
        replace(signed_transaction("Invalid signature"), signature=bytes(64)),
    ],
)
def test_handler_rejects_invalid_stored_transactions(transaction: SignedTransaction) -> None:
    store = MemoryArtifactLedgerStore(
        snapshot=ArtifactLedgerSnapshot(
            height=1,
            entries=(
                ArtifactLedgerEntry(
                    transaction=transaction,
                    height=1,
                    transaction_index=0,
                ),
            ),
        )
    )

    with pytest.raises(ValueError, match="stored snapshot contains an invalid transaction"):
        callback_handler(store)


def test_handler_rejects_duplicate_artifacts_in_stored_state() -> None:
    transaction = signed_transaction("First")
    store = MemoryArtifactLedgerStore(
        snapshot=ArtifactLedgerSnapshot(
            height=1,
            entries=(
                ArtifactLedgerEntry(transaction=transaction, height=1, transaction_index=0),
                ArtifactLedgerEntry(transaction=transaction, height=1, transaction_index=1),
            ),
        )
    )

    with pytest.raises(ValueError, match="stored snapshot contains an invalid transaction"):
        callback_handler(store)


def test_separate_handlers_produce_identical_results_and_snapshots() -> None:
    first_handler, first_store = callback_handler()
    second_handler, second_store = callback_handler()
    transactions = (transaction("First"), b"invalid", transaction("Second"))

    first_result = first_handler.finalize_block(height=1, transactions=transactions)
    second_result = second_handler.finalize_block(height=1, transactions=transactions)
    first_handler.commit()
    second_handler.commit()

    assert first_result == second_result
    assert first_store.snapshot == second_store.snapshot


@pytest.mark.parametrize(
    ("height", "entries"),
    [
        (-1, ()),
        (1 << 63, ()),
        (
            0,
            (
                ArtifactLedgerEntry(
                    transaction=signed_transaction("First"),
                    height=1,
                    transaction_index=0,
                ),
            ),
        ),
    ],
)
def test_snapshot_rejects_invalid_height_or_future_entries(
    height: int,
    entries: tuple[ArtifactLedgerEntry, ...],
) -> None:
    with pytest.raises(ValueError):
        ArtifactLedgerSnapshot(height=height, entries=entries)


def test_snapshot_requires_integer_height_and_tuple_entries() -> None:
    with pytest.raises(TypeError, match="height must be an integer"):
        ArtifactLedgerSnapshot(height=True, entries=())
    with pytest.raises(TypeError, match="entries must be a tuple"):
        ArtifactLedgerSnapshot(height=0, entries=[])  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="ArtifactLedgerEntry"):
        ArtifactLedgerSnapshot(height=0, entries=(object(),))  # type: ignore[arg-type]
