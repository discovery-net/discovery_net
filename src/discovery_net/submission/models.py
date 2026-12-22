"""Domain models and shared validators for artifact submission."""

from dataclasses import dataclass
from typing import Final

from discovery_net.knowledge_graph import ArtifactRef, RelationKind
from discovery_net.wire import TransactionCode

MAX_UINT32: Final[int] = (1 << 32) - 1
_UPPER_HEX: Final[frozenset[str]] = frozenset("0123456789ABCDEF")


def validate_tx_hash(value: str) -> str:
    """Validate and return a 64-character uppercase hexadecimal transaction hash."""
    if len(value) != 64 or any(character not in _UPPER_HEX for character in value):
        raise ValueError("transaction_hash must be 64 uppercase hexadecimal characters")
    return value


class SubmissionError(RuntimeError):
    """Raised when a local CometBFT node cannot provide a valid broadcast response."""


@dataclass(frozen=True, slots=True, kw_only=True)
class TxOutcome:
    """Deterministic CometBFT ABCI transaction execution outcome."""

    code: int
    log: str = ""

    def __post_init__(self) -> None:
        if isinstance(self.code, bool) or not 0 <= self.code <= MAX_UINT32:
            raise ValueError("code must be an unsigned 32-bit integer")

    @property
    def accepted(self) -> bool:
        """Return whether ABCI accepted the transaction."""
        return self.code == TransactionCode.ACCEPTED


@dataclass(frozen=True, slots=True, kw_only=True)
class BroadcastResponse:
    """The immediate response returned by a CometBFT broadcast call."""

    transaction_hash: str
    check_tx: TxOutcome

    def __post_init__(self) -> None:
        validate_tx_hash(self.transaction_hash)


@dataclass(frozen=True, slots=True, kw_only=True)
class SubmissionReceipt:
    """Reports a local node's immediate response to an atomic transaction."""

    artifact_refs: tuple[ArtifactRef, ...]
    transaction_hash: str
    check_tx: TxOutcome

    def __post_init__(self) -> None:
        if not self.artifact_refs:
            raise ValueError("artifact_refs must not be empty")
        if any(not reference for reference in self.artifact_refs):
            raise ValueError("artifact_refs must contain nonblank references")
        validate_tx_hash(self.transaction_hash)

    @property
    def accepted(self) -> bool:
        """Return whether CheckTx accepted the transaction for broadcast."""
        return self.check_tx.accepted


@dataclass(frozen=True, slots=True, kw_only=True)
class IncomingRelation:
    """Places the new contribution at the destination of a relation."""

    from_contribution: ArtifactRef
    kind: RelationKind

    def __post_init__(self) -> None:
        if not self.from_contribution:
            raise ValueError("from_contribution must not be blank")


@dataclass(frozen=True, slots=True, kw_only=True)
class OutgoingRelation:
    """Places the new contribution at the source of a relation."""

    kind: RelationKind
    to_contribution: ArtifactRef

    def __post_init__(self) -> None:
        if not self.to_contribution:
            raise ValueError("to_contribution must not be blank")
