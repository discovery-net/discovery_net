"""Transactional LRU and pin index backed by SQLite WAL for ``DiskCheckStore``.

Maintains sole ownership of the SQLite connection, in-memory LRU eviction order,
active pin counts, and deferred LRU updates synchronized atomically with the
SQLite ``blobs``, ``records``, and ``disputes`` tables via ``BEGIN IMMEDIATE``
transactions and rollback re-hydration.

Depends only on the Python standard library and ``verification_v2`` contracts.
"""

import sqlite3
from collections.abc import Callable, Sequence
from contextlib import suppress
from pathlib import Path
from typing import Final, TypeVar

from ..checking.backends import CheckKey, Dispute, Verdict
from ._accounting import _LogicalByteEstimator
from ._disk_schema import (
    _IndexedEntry,
    _StagedBundle,
    _StagedRecord,
    blob_byte_size,
    configure_connection,
    decode_dispute_row,
    decode_key,
    decode_record_row,
    delete_record_keys,
    flush_on_close,
    insert_record_sql,
    live_sha256s,
    upsert_blob_sql,
    validate_existing_db,
    verdict_columns,
)
from ._eviction import _UnpinnedLruPolicy

_T = TypeVar("_T")
_ESTIMATOR: Final[_LogicalByteEstimator] = _LogicalByteEstimator()


def _drop_unpinned_records(record_bytes: dict[CheckKey, int], keys: Sequence[CheckKey]) -> int:
    freed = 0
    for key in keys:
        freed += record_bytes.pop(key)
    return freed


class _DiskIndex:
    """In-memory LRU/pin index owning an exclusive SQLite WAL database connection."""

    __slots__ = (
        "_conn",
        "_dirty_lru",
        "_dispute_keys",
        "_evictable_bytes",
        "_eviction",
        "_lru_seq",
        "_max_bytes",
        "_max_entries",
        "_pins",
        "_record_bytes",
        "_used_bytes",
    )

    def __init__(self, conn: sqlite3.Connection, *, max_bytes: int, max_entries: int) -> None:
        self._conn = conn
        self._max_bytes = max_bytes
        self._max_entries = max_entries
        self._eviction = _UnpinnedLruPolicy()
        self._record_bytes: dict[CheckKey, int] = {}
        self._dispute_keys: set[CheckKey] = set()
        self._pins: dict[CheckKey, int] = {}
        self._dirty_lru: dict[CheckKey, int] = {}
        self._used_bytes = 0
        self._evictable_bytes = 0
        self._lru_seq = 0

    def blob_byte_size(self, sha256: str) -> int | None:
        return blob_byte_size(self._conn, sha256)

    def lookup(self, key: CheckKey) -> _IndexedEntry | None:
        if key in self._dispute_keys:
            row = self._conn.execute(
                "SELECT first_kind, first_instance, first_checked_type, first_cause, "
                "second_kind, second_instance, second_checked_type, second_cause "
                "FROM disputes WHERE check_key = ?",
                (key,),
            ).fetchone()
            if row is None:
                raise OSError("dispute index out of sync with sqlite")
            return decode_dispute_row(row)
        if key not in self._record_bytes:
            return None
        row = self._conn.execute(
            "SELECT kind, instance, checked_type, bundle_sha256, bundle_size, cause "
            "FROM records WHERE check_key = ?",
            (key,),
        ).fetchone()
        if row is None:
            raise OSError("record index out of sync with sqlite")
        return decode_record_row(key, row)

    def can_fit_new(self, logical_bytes: int | None) -> bool:
        if logical_bytes is None:
            return False
        entry_count = len(self._record_bytes) + len(self._dispute_keys)
        if entry_count >= self._max_entries and self._eviction.evictable_count == 0:
            return False
        return logical_bytes <= self._max_bytes - (self._used_bytes - self._evictable_bytes)

    def touch_record(self, key: CheckKey) -> None:
        self._lru_seq += 1
        self._eviction.touch_if_unpinned(key)
        self._dirty_lru[key] = self._lru_seq

    def acquire_pin(self, key: CheckKey) -> None:
        count = self._pins.get(key, 0)
        if count == 0:
            self._eviction.mark_pinned(key)
            self._evictable_bytes -= self._record_bytes[key]
        self._pins[key] = count + 1
        self._lru_seq += 1
        self._dirty_lru[key] = self._lru_seq

    def release_pin(self, key: CheckKey) -> tuple[str, ...]:
        count = self._pins[key] - 1
        if count > 0:
            self._pins[key] = count
            return ()
        del self._pins[key]
        size = self._record_bytes.get(key)
        if size is None:
            return ()
        self._eviction.mark_unpinned(key)
        self._evictable_bytes += size
        self._lru_seq += 1
        self._dirty_lru[key] = self._lru_seq
        return self.evict_excess()

    def insert_record(
        self, key: CheckKey, staged: _StagedRecord, logical_bytes: int
    ) -> tuple[str, ...]:
        victims = self._plan_victims(extra_bytes=logical_bytes, extra_entries=1)
        seq = self._lru_seq + 1
        for victim in victims:
            self._dirty_lru.pop(victim, None)

        def _op() -> tuple[str, ...]:
            if isinstance(staged, _StagedBundle):
                upsert_blob_sql(self._conn, staged.sha256, staged.bundle_size)
            zero_refs = delete_record_keys(self._conn, victims)
            insert_record_sql(self._conn, key, staged, seq)
            return zero_refs

        zero_refs = self._commit_tx(_op)
        freed = _drop_unpinned_records(self._record_bytes, victims)
        self._record_bytes[key] = logical_bytes
        self._eviction.add_unpinned(key)
        self._used_bytes += logical_bytes - freed
        self._evictable_bytes += logical_bytes - freed
        self._lru_seq = seq
        return zero_refs

    def promote_dispute(
        self, key: CheckKey, existing: Verdict, incoming: Verdict
    ) -> tuple[Dispute, tuple[str, ...]]:
        dispute = Dispute(existing, incoming)
        dispute_bytes = _ESTIMATOR.dispute_bytes(key, dispute)
        existing_bytes = self._record_bytes[key]
        was_unpinned = key not in self._pins
        if was_unpinned:
            self._eviction.remove(key)
        victims = self._plan_victims(extra_bytes=dispute_bytes - existing_bytes, extra_entries=0)
        for dropped in (key, *victims):
            self._dirty_lru.pop(dropped, None)

        def _op() -> tuple[str, ...]:
            zero_refs = delete_record_keys(self._conn, [key, *victims])
            self._conn.execute(
                "INSERT INTO disputes (check_key, first_kind, first_instance, first_checked_type, "
                "first_cause, second_kind, second_instance, second_checked_type, second_cause) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (key, *verdict_columns(existing), *verdict_columns(incoming)),
            )
            return zero_refs

        zero_refs = self._commit_tx(_op)
        del self._record_bytes[key]
        if was_unpinned:
            self._evictable_bytes -= existing_bytes
        freed = _drop_unpinned_records(self._record_bytes, victims)
        self._dispute_keys.add(key)
        self._used_bytes += dispute_bytes - existing_bytes - freed
        self._evictable_bytes -= freed
        return dispute, zero_refs

    def purge_corrupt_blob(self, sha256: str) -> bool:
        rows = self._conn.execute(
            "SELECT check_key FROM records WHERE bundle_sha256 = ?", (sha256,)
        ).fetchall()
        unpinned = [key for (raw,) in rows if (key := decode_key(raw)) not in self._pins]
        if not unpinned:
            return False
        for key in unpinned:
            self._dirty_lru.pop(key, None)
        zero_refs = self._commit_tx(lambda: delete_record_keys(self._conn, unpinned))
        for key in unpinned:
            self._eviction.remove(key)
        freed = _drop_unpinned_records(self._record_bytes, unpinned)
        self._used_bytes -= freed
        self._evictable_bytes -= freed
        return sha256 in zero_refs

    def evict_excess(self) -> tuple[str, ...]:
        victims = self._plan_victims(extra_bytes=0, extra_entries=0)
        if not victims:
            return ()
        for victim in victims:
            self._dirty_lru.pop(victim, None)
        zero_refs = self._commit_tx(lambda: delete_record_keys(self._conn, victims))
        freed = _drop_unpinned_records(self._record_bytes, victims)
        self._used_bytes -= freed
        self._evictable_bytes -= freed
        return zero_refs

    def close(self, *, flush: bool = True) -> None:
        try:
            if flush:
                flush_on_close(self._conn, self._dirty_lru)
        finally:
            with suppress(sqlite3.Error):
                self._conn.close()

    def hydrate(self) -> None:
        self._eviction = _UnpinnedLruPolicy()
        self._record_bytes.clear()
        self._dispute_keys.clear()
        self._dirty_lru.clear()
        self._used_bytes = 0
        self._evictable_bytes = 0
        self._lru_seq = 0
        for row in self._conn.execute(
            "SELECT check_key, kind, instance, checked_type, bundle_sha256, "
            "bundle_size, cause, last_used_seq FROM records ORDER BY last_used_seq ASC"
        ).fetchall():
            key, seq = decode_key(row[0]), row[7]
            if isinstance(seq, bool) or not isinstance(seq, int) or seq <= 0:
                raise OSError("corrupt last_used_seq in check store")
            entry = decode_record_row(key, row[1:7])
            self._record_bytes[key] = entry.logical_bytes
            self._used_bytes += entry.logical_bytes
            self._lru_seq = max(self._lru_seq, seq)
            if key not in self._pins:
                self._eviction.add_unpinned(key)
                self._evictable_bytes += entry.logical_bytes
        for row in self._conn.execute(
            "SELECT check_key, first_kind, first_instance, first_checked_type, first_cause, "
            "second_kind, second_instance, second_checked_type, second_cause FROM disputes"
        ).fetchall():
            key = decode_key(row[0])
            self._dispute_keys.add(key)
            self._used_bytes += _ESTIMATOR.dispute_bytes(key, decode_dispute_row(row[1:]))

    def _plan_victims(self, *, extra_bytes: int, extra_entries: int) -> list[CheckKey]:
        victims: list[CheckKey] = []
        projected_bytes = self._used_bytes + extra_bytes
        projected_entries = len(self._record_bytes) + len(self._dispute_keys) + extra_entries
        while (
            projected_entries > self._max_entries or projected_bytes > self._max_bytes
        ) and self._eviction.evictable_count > 0:
            victim = self._eviction.pop_oldest()
            victims.append(victim)
            projected_bytes -= self._record_bytes[victim]
            projected_entries -= 1
        return victims

    def _commit_tx(self, op: Callable[[], _T]) -> _T:
        try:
            self._conn.execute("BEGIN IMMEDIATE")
            result = op()
            if self._dirty_lru:
                self._conn.executemany(
                    "UPDATE records SET last_used_seq = ? WHERE check_key = ?",
                    [(seq, key) for key, seq in self._dirty_lru.items()],
                )
            self._conn.execute("COMMIT")
        except BaseException:
            with suppress(sqlite3.Error):
                self._conn.execute("ROLLBACK")
            self.hydrate()
            raise
        self._dirty_lru.clear()
        return result


def open_disk_index(
    db_path: Path, *, max_bytes: int, max_entries: int
) -> tuple[_DiskIndex, tuple[str, ...], frozenset[str]]:
    """Opens, validates, hydrates, and compacts the SQLite index for ``DiskCheckStore``."""
    existed = db_path.exists()
    if not existed and (
        (db_path.parent / "index.sqlite3-wal").exists()
        or (db_path.parent / "index.sqlite3-shm").exists()
    ):
        raise OSError("orphan SQLite WAL/SHM file found without index.sqlite3")
    conn = sqlite3.connect(str(db_path), isolation_level=None, check_same_thread=False)
    try:
        configure_connection(conn, fresh=not existed)
        if existed:
            validate_existing_db(conn)
        index = _DiskIndex(conn, max_bytes=max_bytes, max_entries=max_entries)
        index.hydrate()
        evicted = index.evict_excess()
        live = live_sha256s(conn)
    except sqlite3.DatabaseError as err:
        conn.close()
        raise OSError(f"corrupt check store database: {err}") from err
    except BaseException:
        conn.close()
        raise
    return index, evicted, live
