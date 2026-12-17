"""Defines the contract for persisting committed artifact-ledger state."""

from typing import Protocol, runtime_checkable

from discovery_net.ledger.reader import (
    ArtifactLedgerEntry as ArtifactLedgerEntry,
)
from discovery_net.ledger.reader import (
    ArtifactLedgerSnapshot as ArtifactLedgerSnapshot,
)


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
