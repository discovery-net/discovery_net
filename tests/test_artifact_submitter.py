import base64
import json
from datetime import UTC, datetime
from hashlib import sha256
from typing import cast
from unittest.mock import MagicMock, patch
from urllib.error import URLError
from urllib.request import Request

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from discovery_net.knowledge_graph import (
    Contribution,
    ContributionKind,
    ContributionRelation,
    LeanRole,
    LeanSpec,
    RelationKind,
    SourceFile,
)
from discovery_net.submission import (
    ArtifactSubmitter,
    BroadcastResponse,
    CometBFTRPCClient,
    IncomingRelation,
    OutgoingRelation,
    SubmissionError,
    TxOutcome,
)
from discovery_net.wire import (
    TRANSACTION_LIMITS,
    TransactionCode,
    artifact_ref,
    decode_payload,
    decode_transaction,
    sign_artifact,
    verify_transaction,
)

CHAIN_ID = "discovery-net-devnet"
PRIVATE_KEY = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
RPC_URL = "http://127.0.0.1:26657"
ARTIFACT = Contribution(
    kind=ContributionKind.CLAIM,
    title="Riemann hypothesis",
    body="All nontrivial zeros have real part one half.",
    created_at=datetime(2026, 8, 25, 12, tzinfo=UTC),
)
AREA_REF = artifact_ref(
    sign_artifact(
        chain_id=CHAIN_ID,
        artifact=Contribution(
            kind=ContributionKind.MATHEMATICAL_AREA,
            title="Number theory",
            body="The study of integers.",
            created_at=ARTIFACT.created_at,
        ),
        private_key=PRIVATE_KEY,
    )
)
RELATED_CLAIM_REF = artifact_ref(
    sign_artifact(
        chain_id=CHAIN_ID,
        artifact=Contribution(
            kind=ContributionKind.CLAIM,
            title="Equivalent formulation",
            body="The Riemann hypothesis is equivalent to the Li criterion.",
            created_at=ARTIFACT.created_at,
        ),
        private_key=PRIVATE_KEY,
    )
)


def test_submitter_atomically_broadcasts_a_contribution_and_both_relation_directions() -> None:
    captured_transaction: bytes | None = None

    def broadcast(
        _client: CometBFTRPCClient,
        transaction: bytes,
    ) -> BroadcastResponse:
        nonlocal captured_transaction
        captured_transaction = transaction
        return _response(transaction)

    with (
        patch.object(
            CometBFTRPCClient,
            "fetch_chain_id",
            autospec=True,
            return_value=CHAIN_ID,
        ),
        patch.object(CometBFTRPCClient, "broadcast_transaction", autospec=True) as rpc,
    ):
        rpc.side_effect = broadcast
        receipt = _submitter().submit_contribution(
            ARTIFACT,
            relations=(
                OutgoingRelation(kind=RelationKind.ABOUT, to_contribution=AREA_REF),
                IncomingRelation(from_contribution=RELATED_CLAIM_REF, kind=RelationKind.ABOUT),
            ),
        )

    assert captured_transaction is not None
    transaction = decode_transaction(captured_transaction)
    contribution_envelope, outgoing_envelope, incoming_envelope = transaction.envelopes
    contribution_ref = artifact_ref(contribution_envelope)
    assert transaction.chain_id == CHAIN_ID
    assert (
        decode_payload(contribution_envelope.payload_type, contribution_envelope.payload)
        == ARTIFACT
    )
    assert decode_payload(outgoing_envelope.payload_type, outgoing_envelope.payload) == (
        ContributionRelation(
            from_contribution=contribution_ref,
            to_contribution=AREA_REF,
            kind=RelationKind.ABOUT,
            created_at=ARTIFACT.created_at,
        )
    )
    assert decode_payload(incoming_envelope.payload_type, incoming_envelope.payload) == (
        ContributionRelation(
            from_contribution=RELATED_CLAIM_REF,
            to_contribution=contribution_ref,
            kind=RelationKind.ABOUT,
            created_at=ARTIFACT.created_at,
        )
    )
    assert verify_transaction(transaction)
    assert receipt.artifact_refs == tuple(
        artifact_ref(envelope) for envelope in transaction.envelopes
    )
    assert receipt.transaction_hash == sha256(captured_transaction).hexdigest().upper()
    assert receipt.check_tx == TxOutcome(code=TransactionCode.ACCEPTED)
    assert receipt.accepted


def test_submitter_broadcasts_a_post_hoc_relation_as_one_artifact_transaction() -> None:
    captured_transaction: bytes | None = None

    def broadcast(
        _client: CometBFTRPCClient,
        transaction: bytes,
    ) -> BroadcastResponse:
        nonlocal captured_transaction
        captured_transaction = transaction
        return _response(transaction)

    relation = ContributionRelation(
        from_contribution=RELATED_CLAIM_REF,
        to_contribution=AREA_REF,
        kind=RelationKind.ABOUT,
        created_at=ARTIFACT.created_at,
    )
    with (
        patch.object(CometBFTRPCClient, "fetch_chain_id", autospec=True, return_value=CHAIN_ID),
        patch.object(
            CometBFTRPCClient,
            "broadcast_transaction",
            autospec=True,
            side_effect=broadcast,
        ),
    ):
        receipt = _submitter().submit_relation(relation)

    assert captured_transaction is not None
    transaction = decode_transaction(captured_transaction)
    assert len(transaction.envelopes) == 1
    envelope = transaction.envelopes[0]
    assert decode_payload(envelope.payload_type, envelope.payload) == relation
    assert receipt.artifact_refs == (artifact_ref(envelope),)
    assert receipt.transaction_hash == sha256(captured_transaction).hexdigest().upper()
    assert receipt.check_tx == TxOutcome(code=TransactionCode.ACCEPTED)


def test_submitter_reports_a_rejected_check_tx_without_claiming_commitment() -> None:
    def reject(
        _client: CometBFTRPCClient,
        transaction: bytes,
    ) -> BroadcastResponse:
        return _response(
            transaction,
            check_tx_code=TransactionCode.WRONG_CHAIN,
            check_tx_log="wrong chain",
        )

    with (
        patch.object(CometBFTRPCClient, "fetch_chain_id", autospec=True, return_value=CHAIN_ID),
        patch.object(CometBFTRPCClient, "broadcast_transaction", autospec=True, side_effect=reject),
    ):
        receipt = _submitter().submit_contribution(ARTIFACT)

    assert receipt.check_tx == TxOutcome(code=TransactionCode.WRONG_CHAIN, log="wrong chain")
    assert not receipt.accepted


def test_rpc_client_rejects_a_response_for_another_transaction() -> None:
    wrong_broadcast = _http_response(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "result": {"hash": "0" * 64, "code": TransactionCode.ACCEPTED, "log": ""},
        }
    )
    with (
        patch("discovery_net.submission._cometbft_rpc.urlopen", return_value=wrong_broadcast),
        pytest.raises(SubmissionError, match="different transaction"),
    ):
        CometBFTRPCClient(url=RPC_URL).broadcast_transaction(b"canonical transaction")

    wrong_commit = _http_response(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "hash": "0" * 64,
                "tx_result": {"code": TransactionCode.ACCEPTED, "log": ""},
            },
        }
    )
    with (
        patch("discovery_net.submission._cometbft_rpc.urlopen", return_value=wrong_commit),
        pytest.raises(SubmissionError, match="different hash"),
    ):
        CometBFTRPCClient(url=RPC_URL).fetch_tx_outcome("A" * 64)


def test_submitter_rejects_too_many_artifacts_before_contacting_cometbft() -> None:
    relations = (OutgoingRelation(kind=RelationKind.ABOUT, to_contribution=AREA_REF),) * (
        TRANSACTION_LIMITS.maximum_artifacts
    )

    with (
        patch.object(CometBFTRPCClient, "fetch_chain_id", autospec=True) as fetch_chain_id,
        patch.object(CometBFTRPCClient, "broadcast_transaction", autospec=True) as broadcast,
        pytest.raises(SubmissionError, match="256 artifacts"),
    ):
        _submitter().submit_contribution(ARTIFACT, relations=relations)

    fetch_chain_id.assert_not_called()
    broadcast.assert_not_called()


def test_submitter_rejects_an_oversized_transaction_before_broadcast() -> None:
    oversized = Contribution(
        kind=ARTIFACT.kind,
        title=ARTIFACT.title,
        body="x" * TRANSACTION_LIMITS.maximum_encoded_bytes,
        created_at=ARTIFACT.created_at,
    )

    with (
        patch.object(
            CometBFTRPCClient,
            "fetch_chain_id",
            autospec=True,
            return_value=CHAIN_ID,
        ),
        patch.object(CometBFTRPCClient, "broadcast_transaction", autospec=True) as broadcast,
        pytest.raises(SubmissionError, match="encoded bytes"),
    ):
        _submitter().submit_contribution(oversized)

    broadcast.assert_not_called()


def test_rpc_client_encodes_broadcast_tx_sync_and_decodes_check_tx() -> None:
    transaction = b"canonical transaction"
    transaction_hash = sha256(transaction).hexdigest().upper()
    response = _http_response(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "hash": transaction_hash,
                "code": TransactionCode.INVALID_SIGNATURE,
                "log": "invalid signature",
            },
        }
    )

    with patch(
        "discovery_net.submission._cometbft_rpc.urlopen",
        return_value=response,
    ) as open_rpc:
        result = CometBFTRPCClient(url=RPC_URL).broadcast_transaction(transaction)

    request = cast(Request, open_rpc.call_args.args[0])
    assert request.data is not None
    assert json.loads(cast(bytes, request.data)) == {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "broadcast_tx_sync",
        "params": {"tx": base64.b64encode(transaction).decode("ascii")},
    }
    assert request.get_header("Content-type") == "application/json"
    assert result == BroadcastResponse(
        transaction_hash=transaction_hash,
        check_tx=TxOutcome(code=TransactionCode.INVALID_SIGNATURE, log="invalid signature"),
    )
    assert result.check_tx.code is TransactionCode.INVALID_SIGNATURE


def test_rpc_client_defaults_missing_broadcast_log_to_empty_string() -> None:
    transaction = b"accepted transaction"
    transaction_hash = sha256(transaction).hexdigest().upper()
    response = _http_response(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "result": {"hash": transaction_hash, "code": TransactionCode.ACCEPTED},
        }
    )

    with patch("discovery_net.submission._cometbft_rpc.urlopen", return_value=response):
        result = CometBFTRPCClient(url=RPC_URL).broadcast_transaction(transaction)

    assert result == BroadcastResponse(
        transaction_hash=transaction_hash,
        check_tx=TxOutcome(code=TransactionCode.ACCEPTED, log=""),
    )
    assert result.check_tx.code is TransactionCode.ACCEPTED


def test_rpc_client_discovers_the_active_chain() -> None:
    response = _http_response(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "node_info": {
                    "network": CHAIN_ID,
                    "moniker": "local-node",
                },
                "sync_info": {"catching_up": False},
            },
        }
    )

    with patch(
        "discovery_net.submission._cometbft_rpc.urlopen",
        return_value=response,
    ) as open_rpc:
        chain_id = CometBFTRPCClient(url=RPC_URL).fetch_chain_id()

    request = cast(Request, open_rpc.call_args.args[0])
    assert request.data is not None
    assert json.loads(cast(bytes, request.data)) == {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "status",
        "params": {},
    }
    assert chain_id == CHAIN_ID


def test_rpc_client_translates_transport_and_rpc_failures() -> None:
    client = CometBFTRPCClient(url=RPC_URL)
    with (
        patch(
            "discovery_net.submission._cometbft_rpc.urlopen",
            side_effect=URLError("offline"),
        ),
        pytest.raises(SubmissionError, match="could not be reached"),
    ):
        client.broadcast_transaction(b"transaction")

    response = _http_response(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "error": {"code": -32603, "message": "mempool unavailable"},
        }
    )
    with (
        patch(
            "discovery_net.submission._cometbft_rpc.urlopen",
            return_value=response,
        ),
        pytest.raises(SubmissionError, match="mempool unavailable"),
    ):
        client.broadcast_transaction(b"transaction")


def test_rpc_client_decodes_and_validates_committed_tx_outcomes() -> None:
    tx_hash = "A" * 64
    ok = _http_response(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "hash": tx_hash,
                "height": "7",
                "tx_result": {"code": TransactionCode.MISSING_REFERENCE, "log": "missing"},
            },
        }
    )
    with patch("discovery_net.submission._cometbft_rpc.urlopen", return_value=ok):
        committed = CometBFTRPCClient(url=RPC_URL).fetch_tx_outcome(tx_hash)
    assert committed == TxOutcome(code=TransactionCode.MISSING_REFERENCE, log="missing")
    assert committed is not None and committed.code is TransactionCode.MISSING_REFERENCE

    unknown_code = _http_response(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "result": {"hash": tx_hash, "tx_result": {"code": 99, "log": "future code"}},
        }
    )
    with patch("discovery_net.submission._cometbft_rpc.urlopen", return_value=unknown_code):
        future = CometBFTRPCClient(url=RPC_URL).fetch_tx_outcome(tx_hash)
    assert future == TxOutcome(code=99, log="future code")
    assert future is not None and type(future.code) is int

    bad_code = _http_response(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "result": {"hash": tx_hash, "height": "7", "tx_result": {"code": -1, "log": ""}},
        }
    )
    with (
        patch("discovery_net.submission._cometbft_rpc.urlopen", return_value=bad_code),
        pytest.raises(SubmissionError, match="invalid response"),
    ):
        CometBFTRPCClient(url=RPC_URL).fetch_tx_outcome(tx_hash)


def test_tx_outcome_validates_uint32_bounds() -> None:
    assert TxOutcome(code=TransactionCode.ACCEPTED).accepted
    assert not TxOutcome(code=TransactionCode.INVALID_TRANSACTION, log="rejected").accepted
    for invalid in (-1, 1 << 32, True):
        with pytest.raises(ValueError, match="unsigned 32-bit integer"):
            TxOutcome(code=invalid)


@pytest.mark.parametrize(
    "payload",
    (
        pytest.param(b"not-json", id="invalid-json"),
        pytest.param(
            json.dumps(
                {"jsonrpc": "2.0", "id": 2, "result": {"hash": "0" * 64, "code": 0}}
            ).encode(),
            id="wrong-response-id",
        ),
        pytest.param(
            json.dumps(
                {"jsonrpc": "2.0", "id": 1, "result": {"hash": "invalid", "code": 0}}
            ).encode(),
            id="invalid-transaction-hash",
        ),
        pytest.param(
            json.dumps(
                {"jsonrpc": "2.0", "id": 1, "result": {"hash": "0" * 64, "code": True}}
            ).encode(),
            id="invalid-check-tx-code",
        ),
        pytest.param(
            json.dumps({"jsonrpc": "2.0", "id": 1}).encode(),
            id="missing-outcome",
        ),
        pytest.param(
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": {"hash": "0" * 64, "code": 0},
                    "error": {"message": "ambiguous"},
                }
            ).encode(),
            id="multiple-outcomes",
        ),
    ),
)
def test_rpc_client_rejects_malformed_responses(payload: bytes) -> None:
    response = MagicMock()
    response.__enter__.return_value.read.return_value = payload
    with (
        patch(
            "discovery_net.submission._cometbft_rpc.urlopen",
            return_value=response,
        ),
        pytest.raises(SubmissionError, match="invalid response"),
    ):
        CometBFTRPCClient(url=RPC_URL).broadcast_transaction(b"transaction")


def test_submitter_signs_and_broadcasts_a_lean_contribution() -> None:
    lean_artifact = Contribution(
        kind=ContributionKind.PROOF,
        title="Formal Lean proof",
        body="Proves 1 + 1 = 2.",
        created_at=ARTIFACT.created_at,
        files=(
            SourceFile(
                path="SubmitDemo/Main.lean",
                content="theorem one_plus_one : 1 + 1 = 2 := rfl\n",
            ),
        ),
        lean=LeanSpec(
            toolchain="leanprover/lean4:v4.36.0",
            role=LeanRole.PROOF,
            entrypoint="SubmitDemo/Main.lean",
            declaration="one_plus_one",
            target=AREA_REF,
        ),
    )
    captured_transaction: bytes | None = None

    def broadcast(
        _client: CometBFTRPCClient,
        transaction: bytes,
    ) -> BroadcastResponse:
        nonlocal captured_transaction
        captured_transaction = transaction
        return _response(transaction)

    with (
        patch.object(
            CometBFTRPCClient,
            "fetch_chain_id",
            autospec=True,
            return_value=CHAIN_ID,
        ),
        patch.object(CometBFTRPCClient, "broadcast_transaction", autospec=True) as rpc,
    ):
        rpc.side_effect = broadcast
        receipt = _submitter().submit_contribution(
            lean_artifact,
            relations=(OutgoingRelation(kind=RelationKind.PROVES, to_contribution=AREA_REF),),
        )

    assert receipt.accepted
    assert captured_transaction is not None
    transaction = decode_transaction(captured_transaction)
    assert verify_transaction(transaction)
    decoded = decode_payload(
        transaction.envelopes[0].payload_type,
        transaction.envelopes[0].payload,
    )
    assert decoded == lean_artifact


def _submitter() -> ArtifactSubmitter:
    return ArtifactSubmitter(
        private_key=PRIVATE_KEY,
        cometbft_rpc_url=RPC_URL,
    )


def _response(
    transaction: bytes,
    *,
    check_tx_code: int = TransactionCode.ACCEPTED,
    check_tx_log: str = "",
) -> BroadcastResponse:
    return BroadcastResponse(
        transaction_hash=sha256(transaction).hexdigest().upper(),
        check_tx=TxOutcome(code=check_tx_code, log=check_tx_log),
    )


def _http_response(payload: object) -> MagicMock:
    response = MagicMock()
    response.__enter__.return_value.read.return_value = json.dumps(payload).encode()
    return response
