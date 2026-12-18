"""Define the contract for persisting committed artifact-ledger state."""

from dataclasses import dataclass
from typing import Protocol, runtime_checkable

from discovery_net.knowledge_graph import ArtifactRef, Contribution
from discovery_net.node.local_artifact_ledger import ArtifactLedgerEntry
from discovery_net.wire import artifact_ref, decode_payload


@dataclass(frozen=True, slots=True, kw_only=True)
class ArtifactLedgerSnapshot:
    """The ordered ledger entries persisted at a committed block height."""

    height: int
    entries: tuple[ArtifactLedgerEntry, ...]

    def __post_init__(self) -> None:
        if not isinstance(self.height, int) or isinstance(self.height, bool):
            raise TypeError("height must be an integer")
        if not 0 <= self.height <= (1 << 63) - 1:
            raise ValueError("height must be a nonnegative signed 64-bit integer")
        if not isinstance(self.entries, tuple):
            raise TypeError("entries must be a tuple")
        if any(not isinstance(entry, ArtifactLedgerEntry) for entry in self.entries):
            raise TypeError("entries must contain ArtifactLedgerEntry values")
        if any(entry.height > self.height for entry in self.entries):
            raise ValueError("entry height must not exceed snapshot height")

    def all_contributions(self) -> tuple[tuple[ArtifactRef, Contribution], ...]:
        """Decode once in ledger order, preserving the duplicate-reference check."""
        seen: set[ArtifactRef] = set()
        items = []
        envelopes = (e for entry in self.entries for e in entry.transaction.envelopes)
        for envelope in envelopes:
            ref = artifact_ref(envelope)
            if ref in seen:
                raise ValueError("snapshot must not contain duplicate artifacts")
            seen.add(ref)
            item = decode_payload(envelope.payload_type, envelope.payload)
            if isinstance(item, Contribution):
                items.append((ref, item))
        return tuple(items)


class ArtifactLedgerStore(Protocol):
    """Loads and atomically persists artifact-ledger snapshots."""

    def load(self) -> ArtifactLedgerSnapshot | None: ...

    def save(self, snapshot: ArtifactLedgerSnapshot) -> None: ...


@runtime_checkable
class IncrementalArtifactLedgerStore(ArtifactLedgerStore, Protocol):
    """Loads full snapshots for recovery and atomically appends committed blocks."""

    def append_block(
        self,
        *,
        height: int,
        new_entries: tuple[ArtifactLedgerEntry, ...],
        expected_committed_height: int | None = None,
    ) -> None: ...
