# Defines deterministic transitions over the node-local artifact ledger.

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from hashlib import sha256
from typing import Final, Protocol, final

from discovery_net.knowledge_graph import (
    ACYCLIC_RELATION_KINDS,
    ArtifactRef,
    Contribution,
    ContributionKind,
    ContributionRelation,
    RelationKind,
)
from discovery_net.wire import (
    CodecError,
    SignedEnvelope,
    SignedTransaction,
    artifact_ref,
    decode_payload,
    encode_transaction,
)

_LEDGER_HASH_DOMAIN: Final = b"discovery-net:artifact-ledger:\x00"
_EMPTY_LEDGER_HASH: Final = sha256(_LEDGER_HASH_DOMAIN).digest()
_MAX_INT64: Final = (1 << 63) - 1
_MAX_UINT64: Final = (1 << 64) - 1
_EMPTY_TARGETS: Final[frozenset[ArtifactRef]] = frozenset()


class AppendOutcome(StrEnum):
    """The outcome of appending a verified atomic transaction."""

    ACCEPTED = "accepted"
    DUPLICATE = "duplicate"


@dataclass(frozen=True, slots=True, kw_only=True)
class ArtifactLedgerEntry:
    """An atomic transaction paired with its consensus-assigned block position."""

    transaction: SignedTransaction
    height: int
    transaction_index: int

    def __post_init__(self) -> None:
        if not isinstance(self.transaction, SignedTransaction):
            raise TypeError("transaction must be a SignedTransaction")
        _require_integer(self.height, "height")
        if not 1 <= self.height <= _MAX_INT64:
            raise ValueError("height must be between 1 and the maximum signed 64-bit integer")
        _require_integer(self.transaction_index, "transaction_index")
        if not 0 <= self.transaction_index <= _MAX_UINT64:
            raise ValueError("transaction_index must be an unsigned 64-bit integer")


class ArtifactLedgerLookup(Protocol):
    """Looks up artifacts already recorded in committed ledger state."""

    def envelope_by_ref(self, artifact_ref: ArtifactRef) -> SignedEnvelope | None:
        """Return a committed artifact envelope by reference, if present."""
        ...

    def acyclic_relation_targets(
        self,
        source: ArtifactRef,
        kind: RelationKind,
    ) -> frozenset[ArtifactRef]:
        """Return committed target refs for an acyclic relation kind from source."""
        ...


@final
@dataclass(frozen=True, slots=True, init=False)
class LocalArtifactLedger(ArtifactLedgerLookup):
    """An immutable, ordered commitment to artifacts accepted by this node."""

    _entries: tuple[ArtifactLedgerEntry, ...] = field(repr=False)
    _envelopes_by_ref: dict[ArtifactRef, SignedEnvelope] = field(repr=False)
    _acyclic_targets: dict[tuple[ArtifactRef, RelationKind], frozenset[ArtifactRef]] = field(
        repr=False
    )
    _state_hash: bytes = field(repr=False)

    def __init__(self, *, entries: tuple[ArtifactLedgerEntry, ...] = ()) -> None:
        if not isinstance(entries, tuple):
            raise TypeError("entries must be a tuple")

        envelopes_by_ref: dict[ArtifactRef, SignedEnvelope] = {}
        acyclic_targets: dict[tuple[ArtifactRef, RelationKind], set[ArtifactRef]] = {}
        state_hash = _EMPTY_LEDGER_HASH
        previous_position: tuple[int, int] | None = None

        for entry in entries:
            if not isinstance(entry, ArtifactLedgerEntry):
                raise TypeError("entries must contain ArtifactLedgerEntry values")

            position = _position(entry)
            if previous_position is not None and position <= previous_position:
                raise ValueError("entries must be in increasing block position order")

            for envelope in entry.transaction.envelopes:
                reference = artifact_ref(envelope)
                if reference in envelopes_by_ref:
                    raise ValueError("entries must not contain duplicate artifacts")
                envelopes_by_ref[reference] = envelope
                _record_acyclic_envelope(envelope, acyclic_targets)
            state_hash = _advance_state_hash(state_hash, entry)
            previous_position = position

        object.__setattr__(self, "_entries", entries)
        object.__setattr__(self, "_envelopes_by_ref", envelopes_by_ref)
        object.__setattr__(
            self,
            "_acyclic_targets",
            {key: frozenset(targets) for key, targets in acyclic_targets.items()},
        )
        object.__setattr__(self, "_state_hash", state_hash)

    def contains(self, artifact_ref: ArtifactRef) -> bool:
        """Return whether an artifact has already been recorded."""
        return artifact_ref in self._envelopes_by_ref

    def envelope_by_ref(self, artifact_ref: ArtifactRef) -> SignedEnvelope | None:
        """Return a committed artifact envelope by reference, if present."""
        return self._envelopes_by_ref.get(artifact_ref)

    def acyclic_relation_targets(
        self,
        source: ArtifactRef,
        kind: RelationKind,
    ) -> frozenset[ArtifactRef]:
        """Return committed target refs for an acyclic relation kind from source."""
        return self._acyclic_targets.get((source, kind), _EMPTY_TARGETS)

    def append_transaction(
        self,
        entry: ArtifactLedgerEntry,
    ) -> tuple[LocalArtifactLedger, AppendOutcome]:
        """Return the ledger produced by atomically appending one transaction."""
        if not isinstance(entry, ArtifactLedgerEntry):
            raise TypeError("entry must be an ArtifactLedgerEntry")
        new_envelopes = {
            artifact_ref(envelope): envelope for envelope in entry.transaction.envelopes
        }
        if len(new_envelopes) != len(entry.transaction.envelopes):
            return self, AppendOutcome.DUPLICATE
        if any(reference in self._envelopes_by_ref for reference in new_envelopes):
            return self, AppendOutcome.DUPLICATE
        if self._entries and _position(entry) <= _position(self._entries[-1]):
            raise ValueError("entry must follow the current ledger position")
        delta_targets: dict[tuple[ArtifactRef, RelationKind], set[ArtifactRef]] = {}
        for envelope in entry.transaction.envelopes:
            _record_acyclic_envelope(envelope, delta_targets)
        if delta_targets:
            updated_acyclic = dict(self._acyclic_targets)
            for key, targets in delta_targets.items():
                updated_acyclic[key] = updated_acyclic.get(key, _EMPTY_TARGETS) | targets
        else:
            updated_acyclic = self._acyclic_targets
        return (
            self._from_state(
                entries=(*self._entries, entry),
                envelopes_by_ref=self._envelopes_by_ref | new_envelopes,
                acyclic_targets=updated_acyclic,
                state_hash=_advance_state_hash(self._state_hash, entry),
            ),
            AppendOutcome.ACCEPTED,
        )

    def entries(self) -> tuple[ArtifactLedgerEntry, ...]:
        """Return entries in canonical ledger order."""
        return self._entries

    def state_hash(self) -> bytes:
        """Return the deterministic hash of the current ledger state."""
        return self._state_hash

    @classmethod
    def _from_state(
        cls,
        *,
        entries: tuple[ArtifactLedgerEntry, ...],
        envelopes_by_ref: dict[ArtifactRef, SignedEnvelope],
        acyclic_targets: dict[tuple[ArtifactRef, RelationKind], frozenset[ArtifactRef]],
        state_hash: bytes,
    ) -> LocalArtifactLedger:
        ledger = object.__new__(cls)
        object.__setattr__(ledger, "_entries", entries)
        object.__setattr__(ledger, "_envelopes_by_ref", envelopes_by_ref)
        object.__setattr__(ledger, "_acyclic_targets", acyclic_targets)
        object.__setattr__(ledger, "_state_hash", state_hash)
        return ledger


def _record_acyclic_envelope(
    envelope: SignedEnvelope,
    acyclic_targets: dict[tuple[ArtifactRef, RelationKind], set[ArtifactRef]],
) -> None:
    try:
        decoded = decode_payload(envelope.payload_type, envelope.payload)
    except CodecError:
        return
    if isinstance(decoded, ContributionRelation):
        if decoded.kind not in ACYCLIC_RELATION_KINDS:
            return
        acyclic_targets.setdefault((decoded.from_contribution, decoded.kind), set()).add(
            decoded.to_contribution
        )
        return
    if (
        isinstance(decoded, Contribution)
        and decoded.kind is ContributionKind.DEFINITION
        and decoded.lean is not None
        and decoded.lean.dependencies
    ):
        source_ref = artifact_ref(envelope)
        acyclic_targets.setdefault((source_ref, RelationKind.USES_CONTEXT), set()).update(
            decoded.lean.dependencies
        )


def _require_integer(value: int, field_name: str) -> None:
    if not isinstance(value, int) or isinstance(value, bool):
        raise TypeError(f"{field_name} must be an integer")


def _position(entry: ArtifactLedgerEntry) -> tuple[int, int]:
    return entry.height, entry.transaction_index


def _advance_state_hash(previous_hash: bytes, entry: ArtifactLedgerEntry) -> bytes:
    transaction_hash = sha256(encode_transaction(entry.transaction)).digest()
    position = entry.height.to_bytes(8, "big") + entry.transaction_index.to_bytes(8, "big")
    return sha256(_LEDGER_HASH_DOMAIN + previous_hash + position + transaction_hash).digest()
