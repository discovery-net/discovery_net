"""Read committed updates with a single SQLite snapshot."""

from __future__ import annotations

import sqlite3
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol, final

from discovery_net.node import ArtifactLedgerEntry
from discovery_net.node.store import queries
from discovery_net.node.store.queries import StoredArtifactLedgerEntry
from discovery_net.wire import decode_transaction


@dataclass(frozen=True, slots=True, kw_only=True)
class ArtifactLedgerUpdate:
    """New ledger entries together with the committed height they advance to."""

    height: int
    entries: tuple[ArtifactLedgerEntry, ...]

    def __post_init__(self) -> None:
        if not isinstance(self.height, int) or isinstance(self.height, bool):
            raise TypeError("height must be an integer")
        if self.height < 0:
            raise ValueError("height must be nonnegative")
        if not isinstance(self.entries, tuple):
            raise TypeError("entries must be a tuple")
        if any(not isinstance(entry, ArtifactLedgerEntry) for entry in self.entries):
            raise TypeError("entries must contain ArtifactLedgerEntry values")
        if any(entry.height > self.height for entry in self.entries):
            raise ValueError("entry height must not exceed the committed height")


class ArtifactLedgerReader(Protocol):
    """Reads newly committed artifact-ledger entries without mutation."""

    def updates_after(self, height: int) -> ArtifactLedgerUpdate: ...


@final
class SQLiteArtifactLedgerReader:
    """Reads committed artifact-ledger updates through a read-only connection."""

    __slots__ = ("_uri",)

    def __init__(self, *, path: Path) -> None:
        if not isinstance(path, Path):
            raise TypeError("path must be a Path")
        self._uri = f"{path.resolve().as_uri()}?mode=ro"

    def updates_after(self, height: int) -> ArtifactLedgerUpdate:
        """Load entries committed after a previously observed height."""
        if not isinstance(height, int) or isinstance(height, bool):
            raise TypeError("height must be an integer")
        if height < 0:
            raise ValueError("height must be nonnegative")
        with closing(self._connect()) as connection:
            connection.execute("BEGIN")
            try:
                committed_height = queries.select_committed_height(connection)
                if committed_height is None:
                    if queries.contains_entries(connection):
                        raise ValueError(
                            "artifact ledger database contains entries without committed state"
                        )
                    committed_height = 0
                entries = tuple(
                    _ledger_entry(entry)
                    for entry in queries.select_entries_after(connection, height)
                )
                return ArtifactLedgerUpdate(height=committed_height, entries=entries)
            except (TypeError, ValueError) as error:
                raise ValueError("artifact ledger database contains invalid state") from error
            finally:
                connection.execute("ROLLBACK")

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self._uri, uri=True, isolation_level=None)


def _ledger_entry(entry: StoredArtifactLedgerEntry) -> ArtifactLedgerEntry:
    return ArtifactLedgerEntry(
        transaction=decode_transaction(entry.transaction_bytes),
        height=entry.height,
        transaction_index=entry.transaction_index,
    )
