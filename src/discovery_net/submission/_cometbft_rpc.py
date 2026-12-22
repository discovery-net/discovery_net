"""CometBFT JSON-RPC client and wire message codecs for artifact submission."""

from __future__ import annotations

import base64
from hashlib import sha256
from typing import Final, Literal, Self, cast, final
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from pydantic import (
    BaseModel,
    ConfigDict,
    StrictInt,
    StrictStr,
    ValidationError,
    field_validator,
    model_validator,
)

from discovery_net.submission.models import (
    MAX_UINT32,
    BroadcastResponse,
    SubmissionError,
    TxOutcome,
    validate_tx_hash,
)
from discovery_net.wire import TransactionCode

_JSON_RPC_ID: Final[Literal[1]] = 1
_RPC_TIMEOUT_SECONDS: Final[int] = 10


class _RPCMessage(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)


class _RPCRequest(_RPCMessage):
    jsonrpc: Literal["2.0"] = "2.0"
    id: Literal[1] = _JSON_RPC_ID

    def to_http_request(self, url: str) -> Request:
        """Build the complete HTTP request for this JSON-RPC message."""
        return Request(
            url,
            data=self.model_dump_json().encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )


class _BroadcastParameters(_RPCMessage):
    tx: StrictStr


class _BroadcastRequest(_RPCRequest):
    """The JSON-RPC request that submits one encoded transaction."""

    method: Literal["broadcast_tx_sync"] = "broadcast_tx_sync"
    params: _BroadcastParameters

    @classmethod
    def from_transaction(cls, transaction: bytes) -> Self:
        """Create a request containing one base64-encoded transaction."""
        return cls(
            params=_BroadcastParameters(
                tx=base64.b64encode(transaction).decode("ascii"),
            )
        )


class _EmptyParameters(_RPCMessage):
    pass


class _StatusRequest(_RPCRequest):
    """The JSON-RPC request for the local CometBFT node's status."""

    method: Literal["status"] = "status"
    params: _EmptyParameters = _EmptyParameters()


class _TxLookupParameters(_RPCMessage):
    hash: StrictStr
    prove: Literal[False] = False


class _TxLookupRequest(_RPCRequest):
    """The JSON-RPC request that looks up one committed transaction by hash."""

    method: Literal["tx"] = "tx"
    params: _TxLookupParameters

    @classmethod
    def from_hash(cls, transaction_hash: str) -> Self:
        """Build a lookup request from a 64-character uppercase hex transaction hash."""
        raw_hash = bytes.fromhex(validate_tx_hash(transaction_hash))
        return cls(params=_TxLookupParameters(hash=base64.b64encode(raw_hash).decode("ascii")))


class _TxOutcomePayload(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True, strict=True)

    code: StrictInt
    log: StrictStr = ""

    @field_validator("code")
    @classmethod
    def validate_code(cls, value: int) -> int:
        if not 0 <= value <= MAX_UINT32:
            raise ValueError("ABCI code must be an unsigned 32-bit integer")
        return value

    def to_outcome(self) -> TxOutcome:
        """Translate this wire ABCI payload into a ``TxOutcome``."""
        code: int = TransactionCode(self.code) if self.code in TransactionCode else self.code
        return TxOutcome(code=code, log=self.log)


class _BroadcastResult(_TxOutcomePayload):
    hash: StrictStr

    @field_validator("hash")
    @classmethod
    def validate_hash(cls, value: str) -> str:
        return validate_tx_hash(value)


class _NodeInfo(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True, strict=True)

    network: StrictStr

    @field_validator("network")
    @classmethod
    def validate_network(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("network must not be blank")
        return value


class _StatusResult(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True, strict=True)

    node_info: _NodeInfo


class _TxResult(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True, strict=True)

    hash: StrictStr
    tx_result: _TxOutcomePayload

    @field_validator("hash")
    @classmethod
    def validate_hash(cls, value: str) -> str:
        return validate_tx_hash(value)


class _RPCError(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True, strict=True)

    code: StrictInt | None = None
    message: StrictStr | None = None
    data: StrictStr | None = None

    def is_tx_not_found(self) -> bool:
        """Return True when CometBFT reports that a queried transaction is not committed yet."""
        detail = f"{self.data or ''} {self.message or ''}".lower()
        return self.code == -32603 and "not found" in detail

    def raise_submission_error(self) -> None:
        """Raise the submission-layer representation of this RPC error."""
        if not self.message:
            raise SubmissionError("CometBFT RPC failed")
        raise SubmissionError(f"CometBFT RPC failed: {self.message}")


class _RPCResponse[ResultT](_RPCMessage):
    """A validated JSON-RPC 2.0 response envelope containing either a result or an error."""

    jsonrpc: Literal["2.0"]
    id: Literal[1]
    result: ResultT | None = None
    error: _RPCError | None = None

    @model_validator(mode="after")
    def require_one_outcome(self) -> Self:
        if (self.result is None) == (self.error is None):
            raise ValueError("response must contain exactly one outcome")
        return self

    @classmethod
    def decode(cls, data: bytes) -> Self:
        """Decode and validate one complete CometBFT JSON-RPC response."""
        try:
            return cls.model_validate_json(data)
        except ValidationError as error:
            raise SubmissionError("CometBFT RPC returned an invalid response") from error

    def require_result(self) -> ResultT:
        """Return the decoded result payload or raise the corresponding ``SubmissionError``."""
        if self.error is not None:
            self.error.raise_submission_error()
        if self.result is None:
            raise RuntimeError("validated response has no outcome")
        return self.result


@final
class CometBFTRPCClient:
    """Sends encoded transactions to a local CometBFT RPC endpoint."""

    __slots__ = ("_url",)

    def __init__(self, *, url: str) -> None:
        self._url = url

    def broadcast_transaction(self, transaction: bytes) -> BroadcastResponse:
        """Broadcast transaction bytes and return CometBFT's immediate CheckTx result."""
        response = self._send(_BroadcastRequest.from_transaction(transaction))
        result = _RPCResponse[_BroadcastResult].decode(response).require_result()
        expected_hash = sha256(transaction).hexdigest().upper()
        if result.hash != expected_hash:
            raise SubmissionError("CometBFT returned a hash for a different transaction")
        return BroadcastResponse(
            transaction_hash=result.hash,
            check_tx=result.to_outcome(),
        )

    def fetch_chain_id(self) -> str:
        """Return the chain identifier reported by the local CometBFT node."""
        response = self._send(_StatusRequest())
        return _RPCResponse[_StatusResult].decode(response).require_result().node_info.network

    def fetch_tx_outcome(self, transaction_hash: str) -> TxOutcome | None:
        """Return committed execution outcome for ``transaction_hash``, or ``None`` if pending."""
        response = self._send(_TxLookupRequest.from_hash(transaction_hash))
        decoded = _RPCResponse[_TxResult].decode(response)
        if decoded.error is not None and decoded.error.is_tx_not_found():
            return None
        result = decoded.require_result()
        if result.hash != transaction_hash:
            raise SubmissionError("CometBFT returned commit info for a different hash")
        return result.tx_result.to_outcome()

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
