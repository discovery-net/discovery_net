# Models the private JSON-RPC messages exchanged with CometBFT.

from __future__ import annotations

import base64
from typing import Final, Literal, Self
from urllib.request import Request

from pydantic import (
    BaseModel,
    ConfigDict,
    StrictInt,
    StrictStr,
    ValidationError,
    field_validator,
    model_validator,
)

from discovery_net.submission._broadcast_response import _BroadcastResponse, _CommittedTx
from discovery_net.submission.submission_error import SubmissionError

_JSON_RPC_ID: Final[Literal[1]] = 1
_MAX_UINT32 = (1 << 32) - 1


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


class _BroadcastResult(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True, strict=True)

    hash: StrictStr
    code: StrictInt
    log: StrictStr = ""

    @field_validator("hash")
    @classmethod
    def validate_hash(cls, value: str) -> str:
        if len(value) != 64 or any(character not in "0123456789ABCDEF" for character in value):
            raise ValueError("transaction hash must be 64 uppercase hexadecimal characters")
        return value

    @field_validator("code")
    @classmethod
    def validate_code(cls, value: int) -> int:
        if not 0 <= value <= _MAX_UINT32:
            raise ValueError("CheckTx code must be an unsigned 32-bit integer")
        return value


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


class _BroadcastRPCResponse(_RPCMessage):
    """A successful or failed JSON-RPC response to a transaction broadcast."""

    jsonrpc: Literal["2.0"]
    id: Literal[1]
    result: _BroadcastResult | None = None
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

    def outcome(self) -> _BroadcastResponse:
        """Translate the wire response into the submission-layer result."""
        if self.error is not None:
            self.error.raise_submission_error()
        if self.result is None:
            raise RuntimeError("validated response has no outcome")
        return _BroadcastResponse(
            transaction_hash=self.result.hash,
            check_tx_code=self.result.code,
            check_tx_log=self.result.log,
        )


class _NodeInfo(_RPCMessage):
    model_config = ConfigDict(extra="ignore", frozen=True, strict=True)

    network: StrictStr

    @field_validator("network")
    @classmethod
    def validate_network(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("network must not be blank")
        return value


class _StatusResult(_RPCMessage):
    model_config = ConfigDict(extra="ignore", frozen=True, strict=True)

    node_info: _NodeInfo


class _StatusRPCResponse(_RPCMessage):
    """A successful or failed JSON-RPC response to a status request."""

    jsonrpc: Literal["2.0"]
    id: Literal[1]
    result: _StatusResult | None = None
    error: _RPCError | None = None

    @model_validator(mode="after")
    def require_one_outcome(self) -> Self:
        if (self.result is None) == (self.error is None):
            raise ValueError("response must contain exactly one outcome")
        return self

    @classmethod
    def decode(cls, data: bytes) -> Self:
        """Decode and validate one complete CometBFT status response."""
        try:
            return cls.model_validate_json(data)
        except ValidationError as error:
            raise SubmissionError("CometBFT RPC returned an invalid response") from error

    def chain_id(self) -> str:
        """Return the active chain identifier reported by CometBFT."""
        if self.error is not None:
            self.error.raise_submission_error()
        if self.result is None:
            raise RuntimeError("validated response has no outcome")
        return self.result.node_info.network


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
        raw_hash = bytes.fromhex(transaction_hash)
        if len(raw_hash) != 32:
            raise ValueError("transaction hash must be 32 bytes")
        return cls(params=_TxLookupParameters(hash=base64.b64encode(raw_hash).decode("ascii")))


class _TxExecResult(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True, strict=True)

    code: StrictInt
    log: StrictStr = ""


class _TxResult(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True, strict=True)

    hash: StrictStr
    height: StrictStr
    tx_result: _TxExecResult

    @field_validator("height")
    @classmethod
    def validate_height(cls, value: str) -> str:
        if not value.isdecimal() or int(value) < 1:
            raise ValueError("transaction height must be a positive integer string")
        return value


class _TxRPCResponse(_RPCMessage):
    """A JSON-RPC response for a CometBFT committed-transaction lookup."""

    jsonrpc: Literal["2.0"]
    id: Literal[1]
    result: _TxResult | None = None
    error: _RPCError | None = None

    @model_validator(mode="after")
    def require_one_outcome(self) -> Self:
        if (self.result is None) == (self.error is None):
            raise ValueError("response must contain exactly one outcome")
        return self

    @classmethod
    def decode(cls, data: bytes) -> Self:
        """Decode and validate one complete CometBFT transaction-lookup response."""
        try:
            return cls.model_validate_json(data)
        except ValidationError as error:
            raise SubmissionError("CometBFT RPC returned an invalid response") from error

    def committed_tx(self) -> _CommittedTx | None:
        """Return committed execution details, or ``None`` if not yet indexed."""
        if self.error is not None:
            if self.error.is_tx_not_found():
                return None
            self.error.raise_submission_error()
        if self.result is None:
            raise RuntimeError("validated response has no outcome")
        return _CommittedTx(
            transaction_hash=self.result.hash,
            height=int(self.result.height),
            code=self.result.tx_result.code,
            log=self.result.tx_result.log,
        )
