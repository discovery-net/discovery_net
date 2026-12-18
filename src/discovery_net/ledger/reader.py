"""Neutral read-only artifact-ledger models, identity checks, and SQLite access."""

from __future__ import annotations

import sqlite3
from contextlib import closing
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from typing import Final, Protocol, final

from discovery_net.knowledge_graph import ArtifactRef, Contribution
from discovery_net.wire import SignedTransaction, artifact_ref, decode_payload, decode_transaction

_MAX_INT64: Final = (1 << 63) - 1
_MAX_UINT64: Final = (1 << 64) - 1
_TRANSACTION_INDEX_BYTES: Final = 8


def _require_int(value: object, field_name: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise TypeError(f"{field_name} must be an integer")
    return value


@dataclass(frozen=True, slots=True, kw_only=True)
class ArtifactLedgerEntry:
    """An atomic transaction paired with its consensus-assigned block position."""

    transaction: SignedTransaction
    height: int
    transaction_index: int

    def __post_init__(self) -> None:
        if not isinstance(self.transaction, SignedTransaction):
            raise TypeError("transaction must be a SignedTransaction")
        _require_int(self.height, "height")
        if not 1 <= self.height <= _MAX_INT64:
            raise ValueError("height must be between 1 and the maximum signed 64-bit integer")
        _require_int(self.transaction_index, "transaction_index")
        if not 0 <= self.transaction_index <= _MAX_UINT64:
            raise ValueError("transaction_index must be an unsigned 64-bit integer")


@dataclass(frozen=True, slots=True, kw_only=True)
class ArtifactLedgerSnapshot:
    """The ordered ledger entries persisted at a committed block height."""

    height: int
    entries: tuple[ArtifactLedgerEntry, ...]

    def __post_init__(self) -> None:
        _require_int(self.height, "height")
        if not 0 <= self.height <= _MAX_INT64:
            raise ValueError("height must be a nonnegative signed 64-bit integer")
        if not isinstance(self.entries, tuple):
            raise TypeError("entries must be a tuple")
        if any(not isinstance(entry, ArtifactLedgerEntry) for entry in self.entries):
            raise TypeError("entries must contain ArtifactLedgerEntry values")
        if any(entry.height > self.height for entry in self.entries):
            raise ValueError("entry height must not exceed snapshot height")

    def all_contributions(self) -> tuple[tuple[ArtifactRef, Contribution], ...]:
        """Decode and return all committed contributions in snapshot order."""
        envelopes = (env for entry in self.entries for env in entry.transaction.envelopes)
        return tuple(
            (artifact_ref(envelope), payload)
            for envelope in envelopes
            if isinstance(
                (payload := decode_payload(envelope.payload_type, envelope.payload)), Contribution
            )
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class LedgerIdentity:
    """Cryptographic continuity marker for one committed SQLite ledger history."""

    committed_height: int
    entry_count: int
    first_tx_sha256: str | None
    head_tx_sha256: str | None

    def is_continuation_of(self, previous: LedgerIdentity) -> bool:
        """Return whether this identity extends `previous` without replacement or rollback."""
        if self.committed_height < previous.committed_height:
            return False
        if self.entry_count < previous.entry_count:
            return False
        if (
            previous.first_tx_sha256 is not None
            and self.first_tx_sha256 != previous.first_tx_sha256
        ):
            return False
        return (
            self.entry_count != previous.entry_count
            or self.head_tx_sha256 == previous.head_tx_sha256
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class ArtifactLedgerUpdate:
    """New ledger entries together with the committed height they advance to."""

    height: int
    entries: tuple[ArtifactLedgerEntry, ...]
    identity: LedgerIdentity | None = None
    reset_required: bool = False

    def __post_init__(self) -> None:
        _require_int(self.height, "height")
        if self.height < 0:
            raise ValueError("height must be nonnegative")
        if not isinstance(self.entries, tuple):
            raise TypeError("entries must be a tuple")
        if any(not isinstance(entry, ArtifactLedgerEntry) for entry in self.entries):
            raise TypeError("entries must contain ArtifactLedgerEntry values")
        if any(entry.height > self.height for entry in self.entries):
            raise ValueError("entry height must not exceed the committed height")


class ArtifactLedgerReader(Protocol):
    """Reads newly committed artifact-ledger entries without mutating storage."""

    def updates_after(self, height: int) -> ArtifactLedgerUpdate:
        """Return entries committed strictly after `height`."""
        ...


@final
class SQLiteArtifactLedgerReader:
    """Reads committed artifact-ledger snapshots and updates via a read-only SQLite URI."""

    __slots__ = ("_uri",)

    def __init__(self, *, path: Path) -> None:
        """Initialize a read-only reader bound to `path`.

        Args:
            path: Filesystem path to an existing SQLite artifact-ledger database.

        Raises:
            TypeError: If `path` is not a `Path`.
        """
        if not isinstance(path, Path):
            raise TypeError("path must be a Path")
        self._uri = f"{path.resolve().as_uri()}?mode=ro"

    def updates_after(self, height: int) -> ArtifactLedgerUpdate:
        """Load entries committed strictly after `height`.

        Args:
            height: Previously observed nonnegative block height.

        Returns:
            An `ArtifactLedgerUpdate` holding the committed height, decoded entries,
            and the current `LedgerIdentity`.

        Raises:
            TypeError: If `height` is not an integer.
            ValueError: If `height` is negative or persisted state is invalid.
        """
        _require_nonnegative_height(height)
        with closing(self._connect()) as connection:
            return self._read_update(connection, after_height=height)

    def updates_since(
        self,
        height: int,
        *,
        previous_identity: LedgerIdentity | None = None,
    ) -> ArtifactLedgerUpdate:
        """Load incremental updates, or a full reload when ledger continuity breaks.

        Args:
            height: Previously observed nonnegative block height.
            previous_identity: Continuity marker from the last observed snapshot.

        Returns:
            An incremental `ArtifactLedgerUpdate` when the history is continuous, or
            a full update from height 0 with `reset_required=True` on discontinuity.
        """
        _require_nonnegative_height(height)
        with closing(self._connect()) as connection:
            connection.execute("BEGIN")
            try:
                committed_height = _select_committed_height(connection)
                identity = _select_identity(connection, committed_height)
                discontinuous = _detect_discontinuity(
                    connection,
                    height=height,
                    identity=identity,
                    previous_identity=previous_identity,
                )
                query_height = 0 if discontinuous else height
                entries = _select_entries_after(connection, query_height)
                return ArtifactLedgerUpdate(
                    height=committed_height,
                    entries=entries,
                    identity=identity,
                    reset_required=discontinuous,
                )
            except (TypeError, ValueError) as error:
                raise ValueError("artifact ledger database contains invalid state") from error
            finally:
                connection.execute("ROLLBACK")

    def snapshot(self) -> ArtifactLedgerSnapshot:
        """Load the full committed snapshot from height 0."""
        update = self.updates_after(0)
        return ArtifactLedgerSnapshot(height=update.height, entries=update.entries)

    def read_identity(self) -> LedgerIdentity:
        """Read only the lightweight continuity identity without decoding transactions."""
        with closing(self._connect()) as connection:
            connection.execute("BEGIN")
            try:
                committed_height = _select_committed_height(connection)
                return _select_identity(connection, committed_height)
            except (TypeError, ValueError) as error:
                raise ValueError("artifact ledger database contains invalid state") from error
            finally:
                connection.execute("ROLLBACK")

    def _read_update(
        self,
        connection: sqlite3.Connection,
        *,
        after_height: int,
    ) -> ArtifactLedgerUpdate:
        connection.execute("BEGIN")
        try:
            committed_height = _select_committed_height(connection)
            identity = _select_identity(connection, committed_height)
            entries = _select_entries_after(connection, after_height)
            return ArtifactLedgerUpdate(
                height=committed_height,
                entries=entries,
                identity=identity,
            )
        except (TypeError, ValueError) as error:
            raise ValueError("artifact ledger database contains invalid state") from error
        finally:
            connection.execute("ROLLBACK")

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self._uri, uri=True, isolation_level=None)


def _require_nonnegative_height(height: int) -> None:
    _require_int(height, "height")
    if height < 0:
        raise ValueError("height must be nonnegative")


def _select_committed_height(connection: sqlite3.Connection) -> int:
    row = connection.execute(
        "SELECT committed_height FROM artifact_ledger_state WHERE singleton = 1"
    ).fetchone()
    if row is None:
        has_rows = connection.execute("SELECT 1 FROM artifact_ledger_entries LIMIT 1").fetchone()
        if has_rows is not None:
            raise ValueError("artifact ledger database contains entries without committed state")
        return 0
    if len(row) != 1:
        raise ValueError("committed state query returned an invalid row")
    return _require_int(row[0], "committed height")


def _select_identity(
    connection: sqlite3.Connection,
    committed_height: int,
) -> LedgerIdentity:
    count_row = connection.execute("SELECT COUNT(*) FROM artifact_ledger_entries").fetchone()
    entry_count = _require_int(count_row[0], "entry count") if count_row is not None else 0
    if entry_count == 0:
        return LedgerIdentity(
            committed_height=committed_height,
            entry_count=0,
            first_tx_sha256=None,
            head_tx_sha256=None,
        )
    first_row = connection.execute(
        """
        SELECT transaction_bytes FROM artifact_ledger_entries
        ORDER BY height ASC, transaction_index ASC LIMIT 1
        """
    ).fetchone()
    head_row = connection.execute(
        """
        SELECT transaction_bytes FROM artifact_ledger_entries
        ORDER BY height DESC, transaction_index DESC LIMIT 1
        """
    ).fetchone()
    first_bytes = _require_bytes(first_row[0], "first transaction") if first_row else b""
    head_bytes = _require_bytes(head_row[0], "head transaction") if head_row else b""
    return LedgerIdentity(
        committed_height=committed_height,
        entry_count=entry_count,
        first_tx_sha256=sha256(first_bytes).hexdigest(),
        head_tx_sha256=sha256(head_bytes).hexdigest(),
    )


def _detect_discontinuity(
    connection: sqlite3.Connection,
    *,
    height: int,
    identity: LedgerIdentity,
    previous_identity: LedgerIdentity | None,
) -> bool:
    if previous_identity is None:
        return False
    if not identity.is_continuation_of(previous_identity):
        return True
    if previous_identity.entry_count == 0 or previous_identity.head_tx_sha256 is None:
        return False
    prev_head_row = connection.execute(
        """
        SELECT transaction_bytes FROM artifact_ledger_entries
        WHERE height <= ?
        ORDER BY height DESC, transaction_index DESC LIMIT 1
        """,
        (height,),
    ).fetchone()
    if prev_head_row is None:
        return True
    prev_bytes = _require_bytes(prev_head_row[0], "previous head transaction")
    return sha256(prev_bytes).hexdigest() != previous_identity.head_tx_sha256


def _select_entries_after(
    connection: sqlite3.Connection,
    height: int,
) -> tuple[ArtifactLedgerEntry, ...]:
    rows = connection.execute(
        """
        SELECT height, transaction_index, transaction_bytes
        FROM artifact_ledger_entries
        WHERE height > ?
        ORDER BY height, transaction_index
        """,
        (height,),
    ).fetchall()
    return tuple(_decode_row(row) for row in rows)


def _decode_row(row: tuple[object, ...]) -> ArtifactLedgerEntry:
    if len(row) != 3:
        raise ValueError("artifact ledger entry query returned an invalid row")
    encoded_index = _require_bytes(row[1], "stored transaction index")
    if len(encoded_index) != _TRANSACTION_INDEX_BYTES:
        raise ValueError("stored transaction index must be eight bytes")
    return ArtifactLedgerEntry(
        transaction=decode_transaction(_require_bytes(row[2], "stored transaction")),
        height=_require_int(row[0], "stored entry height"),
        transaction_index=int.from_bytes(encoded_index, "big"),
    )


def _require_bytes(value: object, field_name: str) -> bytes:
    if not isinstance(value, bytes):
        raise TypeError(f"{field_name} must be bytes")
    return value
