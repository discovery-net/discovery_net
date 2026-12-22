# Defines the responses returned by CometBFT broadcast and tx-lookup calls.

from dataclasses import dataclass


@dataclass(frozen=True, slots=True, kw_only=True)
class BroadcastResponse:
    """The immediate response returned by a CometBFT broadcast call."""

    transaction_hash: str
    check_tx_code: int
    check_tx_log: str = ""


@dataclass(frozen=True, slots=True, kw_only=True)
class CommittedTx:
    """Execution outcome returned by CometBFT once a transaction commits."""

    transaction_hash: str
    height: int
    code: int
    log: str


# Internal aliases kept for existing submission callers and unit tests.
_BroadcastResponse = BroadcastResponse
_CommittedTx = CommittedTx
