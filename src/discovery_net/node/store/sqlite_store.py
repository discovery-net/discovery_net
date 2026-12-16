# Persists committed artifact-ledger state in an embedded SQLite database.

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Final, final

from discovery_net.node.local_artifact_ledger import ArtifactLedgerEntry
from discovery_net.node.store import queries
from discovery_net.node.store.artifact_ledger_store import ArtifactLedgerSnapshot
from discovery_net.node.store.queries import StoredArtifactLedgerEntry
from discovery_net.wire import decode_transaction, encode_transaction

_BUSY_TIMEOUT_MS: Final = 5_000
_MAX_INT64: Final = (1 << 63) - 1


@final
class SQLiteArtifactLedgerStore:
    """Persists append-only artifact-ledger state transactionally in SQLite WAL mode."""

    __slots__ = ("_path",)

    def __init__(self, *, path: Path) -> None:
        if not isinstance(path, Path):
            raise TypeError("path must be a Path")

        path.parent.mkdir(parents=True, exist_ok=True)
        self._path = path
        connection = self._connect()
        try:
            connection.execute("PRAGMA journal_mode = WAL")
            connection.execute("BEGIN IMMEDIATE")
            queries.create_schema(connection)
            connection.execute("COMMIT")
        except BaseException:
            if connection.in_transaction:
                connection.execute("ROLLBACK")
            raise
        finally:
            connection.close()

    def load(self) -> ArtifactLedgerSnapshot | None:
        """Load the latest committed snapshot, or return none before the first commit."""
        with self._open_transaction() as connection:
            return _read_snapshot(connection)

    def append_block(
        self,
        *,
        height: int,
        new_entries: tuple[ArtifactLedgerEntry, ...],
        expected_committed_height: int | None = None,
    ) -> None:
        """Atomically persist only newly committed entries after checking the ledger head."""
        _require_nonnegative_int64(height, "height")
        if expected_committed_height is not None:
            _require_nonnegative_int64(expected_committed_height, "expected_committed_height")
        _validate_new_entries(height=height, new_entries=new_entries)
        stored_entries = tuple(_stored_entry(entry) for entry in new_entries)

        with self._open_transaction(immediate=True) as connection:
            committed_height = _read_checked_head(connection)
            if not _should_persist_block(
                committed_height=committed_height,
                height=height,
                new_entries=new_entries,
                expected_committed_height=expected_committed_height,
            ):
                return
            if stored_entries:
                queries.insert_entries(connection, stored_entries)
            queries.upsert_committed_height(connection, height)

    def save(self, snapshot: ArtifactLedgerSnapshot) -> None:
        """Atomically persist a snapshot that extends committed history."""
        if not isinstance(snapshot, ArtifactLedgerSnapshot):
            raise TypeError("snapshot must be an ArtifactLedgerSnapshot")

        with self._open_transaction(immediate=True) as connection:
            committed_height = _read_checked_head(connection)
            if committed_height is None:
                new_stored_entries = tuple(_stored_entry(entry) for entry in snapshot.entries)
            else:
                persisted_rows = queries.select_entries(connection)
                new_stored_entries = _new_stored_entries(
                    committed_height=committed_height,
                    persisted_rows=persisted_rows,
                    snapshot=snapshot,
                )
            if new_stored_entries:
                queries.insert_entries(connection, new_stored_entries)
            queries.upsert_committed_height(connection, snapshot.height)

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self._path, isolation_level=None)
        try:
            connection.execute(f"PRAGMA busy_timeout = {_BUSY_TIMEOUT_MS}")
            connection.execute("PRAGMA synchronous = FULL")
        except BaseException:
            connection.close()
            raise
        return connection

    @contextmanager
    def _open_transaction(
        self,
        *,
        immediate: bool = False,
    ) -> Iterator[sqlite3.Connection]:
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE" if immediate else "BEGIN")
            yield connection
            connection.execute("COMMIT")
        except BaseException:
            if connection.in_transaction:
                connection.execute("ROLLBACK")
            raise
        finally:
            connection.close()


def _read_checked_head(connection: sqlite3.Connection) -> int | None:
    committed_height = queries.select_committed_height(connection)
    max_entry_height = queries.select_max_entry_height(connection)
    if committed_height is None:
        if max_entry_height is not None:
            raise ValueError("artifact ledger database contains entries without committed state")
        return None
    if max_entry_height is not None and max_entry_height > committed_height:
        raise ValueError("artifact ledger database contains entries beyond committed height")
    return committed_height


def _should_persist_block(
    *,
    committed_height: int | None,
    height: int,
    new_entries: tuple[ArtifactLedgerEntry, ...],
    expected_committed_height: int | None,
) -> bool:
    actual_head = 0 if committed_height is None else committed_height
    if expected_committed_height is not None and actual_head != expected_committed_height:
        raise ValueError("committed height does not match expected head")
    if committed_height is None:
        return True
    if height < committed_height:
        raise ValueError("block height must not precede the committed height")
    if height == committed_height and new_entries:
        raise ValueError("block must not change an already committed height")
    if height == committed_height:
        return False
    if any(entry.height <= committed_height for entry in new_entries):
        raise ValueError("new entries must follow the committed height")
    return True


def _read_snapshot(connection: sqlite3.Connection) -> ArtifactLedgerSnapshot | None:
    committed_height = queries.select_committed_height(connection)
    if committed_height is None:
        if queries.contains_entries(connection):
            raise ValueError("artifact ledger database contains entries without committed state")
        return None

    try:
        entries = tuple(_ledger_entry(entry) for entry in queries.select_entries(connection))
        return ArtifactLedgerSnapshot(height=committed_height, entries=entries)
    except (TypeError, ValueError) as error:
        raise ValueError("artifact ledger database contains invalid state") from error


def _stored_entry(entry: ArtifactLedgerEntry) -> StoredArtifactLedgerEntry:
    return StoredArtifactLedgerEntry(
        height=entry.height,
        transaction_index=entry.transaction_index,
        transaction_bytes=encode_transaction(entry.transaction),
    )


def _ledger_entry(entry: StoredArtifactLedgerEntry) -> ArtifactLedgerEntry:
    return ArtifactLedgerEntry(
        transaction=decode_transaction(entry.transaction_bytes),
        height=entry.height,
        transaction_index=entry.transaction_index,
    )


def _require_nonnegative_int64(value: int, field_name: str) -> None:
    if not isinstance(value, int) or isinstance(value, bool):
        raise TypeError(f"{field_name} must be an integer")
    if not 0 <= value <= _MAX_INT64:
        raise ValueError(f"{field_name} must be a nonnegative signed 64-bit integer")


def _validate_new_entries(
    *,
    height: int,
    new_entries: tuple[ArtifactLedgerEntry, ...],
) -> None:
    if not isinstance(new_entries, tuple):
        raise TypeError("new_entries must be a tuple")
    previous_position: tuple[int, int] | None = None
    for entry in new_entries:
        if not isinstance(entry, ArtifactLedgerEntry):
            raise TypeError("new_entries must contain ArtifactLedgerEntry values")
        if entry.height > height:
            raise ValueError("entry height must not exceed block height")
        position = (entry.height, entry.transaction_index)
        if previous_position is not None and position <= previous_position:
            raise ValueError("new entries must be in increasing block position order")
        previous_position = position


def _new_stored_entries(
    *,
    committed_height: int,
    persisted_rows: tuple[StoredArtifactLedgerEntry, ...],
    snapshot: ArtifactLedgerSnapshot,
) -> tuple[StoredArtifactLedgerEntry, ...]:
    if snapshot.height < committed_height:
        raise ValueError("snapshot height must not precede the committed height")
    persisted_count = len(persisted_rows)
    if len(snapshot.entries) < persisted_count:
        raise ValueError("snapshot must not remove committed entries")

    for persisted_row, entry in zip(persisted_rows, snapshot.entries, strict=False):
        if _stored_entry(entry) != persisted_row:
            raise ValueError("snapshot must not replace committed entries")

    new_entries = snapshot.entries[persisted_count:]
    if snapshot.height == committed_height:
        if new_entries:
            raise ValueError("snapshot must not change an already committed height")
        return ()
    if any(entry.height <= committed_height for entry in new_entries):
        raise ValueError("new entries must follow the committed height")
    return tuple(_stored_entry(entry) for entry in new_entries)
