# Submits encoded transactions through CometBFT JSON-RPC.

from typing import cast, final
from urllib.error import HTTPError
from urllib.request import urlopen

from discovery_net.submission._broadcast_response import BroadcastResponse, CommittedTx
from discovery_net.submission._cometbft_rpc_messages import (
    _BroadcastRequest,
    _BroadcastRPCResponse,
    _RPCRequest,
    _StatusRequest,
    _StatusRPCResponse,
    _TxLookupRequest,
    _TxRPCResponse,
)
from discovery_net.submission.submission_error import SubmissionError

_RPC_TIMEOUT_SECONDS = 10


@final
class CometBFTRPCClient:
    """Sends encoded transactions to a local CometBFT RPC endpoint."""

    __slots__ = ("_url",)

    def __init__(self, *, url: str) -> None:
        self._url = url

    def broadcast_transaction(self, transaction: bytes) -> BroadcastResponse:
        """Broadcast transaction bytes and return CometBFT's immediate CheckTx result."""
        response = self._send(_BroadcastRequest.from_transaction(transaction))
        return _BroadcastRPCResponse.decode(response).outcome()

    def fetch_chain_id(self) -> str:
        """Return the chain identifier reported by the local CometBFT node."""
        response = self._send(_StatusRequest())
        return _StatusRPCResponse.decode(response).chain_id()

    def fetch_tx_outcome(self, transaction_hash: str) -> CommittedTx | None:
        """Return committed execution details for ``transaction_hash``, or ``None`` if pending."""
        response = self._send(_TxLookupRequest.from_hash(transaction_hash))
        return _TxRPCResponse.decode(response).committed_tx()

    def _send(self, message: _RPCRequest) -> bytes:
        request = message.to_http_request(self._url)
        try:
            with urlopen(request, timeout=_RPC_TIMEOUT_SECONDS) as response:
                return cast(bytes, response.read())
        except HTTPError as error:
            body = error.read()
            if b'"jsonrpc"' in body:
                return body
            raise SubmissionError(f"CometBFT RPC failed with HTTP {error.code}") from error
        except OSError as error:
            raise SubmissionError("CometBFT RPC could not be reached") from error


# Internal alias kept for existing submission callers and unit tests.
_CometBFTRPCClient = CometBFTRPCClient
