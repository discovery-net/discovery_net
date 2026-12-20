"""Bounded, thread-safe in-memory implementation of ``CheckStore``."""

from __future__ import annotations

from contextlib import AbstractContextManager
from threading import Lock
from types import TracebackType
from typing import Final

from ..budget import Budget
from ..checking.backends import CheckKey, Dispute, Record, verdict_of
from ._accounting import _LogicalByteEstimator, _SizeEstimator
from ._eviction import _EvictionPolicy, _UnpinnedLruPolicy

_DEFAULT_MAX_BYTES: Final[int] = 64 * 1024 * 1024
_DEFAULT_MAX_ENTRIES: Final[int] = 65_536


def _validate_positive_int(value: int, name: str) -> int:
    if isinstance(value, bool) or value <= 0:
        raise ValueError(f"{name} must be a positive int")
    return value


class _Pin:
    __slots__ = ("_active", "_budget", "_closed", "_key", "_store")

    def __init__(self, store: MemoryCheckStore, key: CheckKey, budget: Budget) -> None:
        self._store = store
        self._key = key
        self._budget: Budget | None = budget
        self._active = False
        self._closed = False

    def __enter__(self) -> Record | Dispute | None:
        with self._store._lock:
            budget = self._budget
            if self._closed or budget is None:
                raise RuntimeError("pin context manager cannot be re-entered")
            self._budget = None
        # Never call Budget while holding _store._lock (avoids lock-order cycles).
        budget.charge(1)
        with self._store._lock:
            if self._closed:
                raise RuntimeError("pin context manager was closed during entry")
            value, active = self._store._pin_locked(self._key)
            self._active = active
            return value

    def __exit__(
        self,
        _exc_type: type[BaseException] | None,
        _exc_value: BaseException | None,
        _traceback: TracebackType | None,
    ) -> None:
        with self._store._lock:
            self._closed = True
            self._budget = None
            if not self._active:
                return
            self._active = False
            self._store._release_pin_locked(self._key)


class MemoryCheckStore:
    """Bounded, thread-safe in-memory implementation of ``CheckStore``.

    Retains ``CheckedBundle`` and ``Rejected`` records within ``max_bytes`` and
    ``max_entries`` ceilings using pin-protected least-recently-used eviction,
    and preserves any contradicting commit as a terminal, non-evictable
    ``Dispute``.
    """

    __slots__ = (
        "_disputes",
        "_estimator",
        "_evictable_bytes",
        "_eviction",
        "_lock",
        "_max_bytes",
        "_max_entries",
        "_pin_counts",
        "_records",
        "_used_bytes",
    )

    def __init__(
        self,
        *,
        max_bytes: int = _DEFAULT_MAX_BYTES,
        max_entries: int = _DEFAULT_MAX_ENTRIES,
    ) -> None:
        """Initializes an empty bounded store.

        Args:
            max_bytes: Positive logical byte ceiling across retained entries.
            max_entries: Positive maximum number of retained keys (records + disputes).

        Raises:
            ValueError: If ``max_bytes`` or ``max_entries`` is not a positive ``int``.
        """
        self._max_bytes = _validate_positive_int(max_bytes, "max_bytes")
        self._max_entries = _validate_positive_int(max_entries, "max_entries")
        self._estimator: _SizeEstimator = _LogicalByteEstimator()
        self._eviction: _EvictionPolicy = _UnpinnedLruPolicy()
        self._lock: Lock = Lock()
        self._records: dict[CheckKey, tuple[Record, int]] = {}
        self._disputes: dict[CheckKey, tuple[Dispute, int]] = {}
        self._pin_counts: dict[CheckKey, int] = {}
        self._used_bytes = 0
        self._evictable_bytes = 0

    def pin(
        self, key: CheckKey, *, budget: Budget
    ) -> AbstractContextManager[Record | Dispute | None]:
        """Looks up ``key`` and protects any existing entry from eviction until exit.

        Returns a single-use context manager that charges ``budget`` on entry
        and yields the retained ``Record``, ``Dispute``, or ``None``. Exiting
        the context manager never charges ``budget`` or raises ``BudgetExceeded``.

        Raises:
            BudgetExceeded: Upon entering, if ``budget`` cannot cover the lookup.
            RuntimeError: Upon entering a context manager that was already entered or closed.
        """
        return _Pin(self, key, budget)

    def commit(self, key: CheckKey, record: Record, *, budget: Budget) -> Record | Dispute:
        """Atomically stores ``record`` or records a ``Dispute`` on contradiction.

        Matching verdicts preserve the originally stored record. Oversized new
        entries or entries committed while capacity is fully pinned or disputed
        are returned unchanged without evicting existing entries.

        Raises:
            BudgetExceeded: If ``budget`` cannot cover the commit.
        """
        # Charge before taking _lock so Budget and store locks never nest.
        budget.charge(1)
        with self._lock:
            return self._commit_locked(key, record)

    def _commit_locked(self, key: CheckKey, record: Record) -> Record | Dispute:
        dispute_entry = self._disputes.get(key)
        if dispute_entry is not None:
            return dispute_entry[0]
        record_entry = self._records.get(key)
        if record_entry is not None:
            existing, existing_bytes = record_entry
            if verdict_of(existing) == verdict_of(record):
                self._eviction.touch_if_unpinned(key)
                return existing
            return self._promote_dispute_locked(key, existing, existing_bytes, record)
        return self._insert_record_locked(key, record)

    def _pin_locked(self, key: CheckKey) -> tuple[Record | Dispute | None, bool]:
        dispute_entry = self._disputes.get(key)
        if dispute_entry is not None:
            return dispute_entry[0], False
        record_entry = self._records.get(key)
        if record_entry is None:
            return None, False
        record, size = record_entry
        count = self._pin_counts.get(key, 0)
        if count == 0:
            self._eviction.mark_pinned(key)
            self._evictable_bytes -= size
        self._pin_counts[key] = count + 1
        return record, True

    def _release_pin_locked(self, key: CheckKey) -> None:
        count = self._pin_counts[key] - 1
        if count > 0:
            self._pin_counts[key] = count
            return
        del self._pin_counts[key]
        record_entry = self._records.get(key)
        if record_entry is None:
            return
        _, size = record_entry
        self._eviction.mark_unpinned(key)
        self._evictable_bytes += size
        self._evict_excess_bytes_locked()

    def _promote_dispute_locked(
        self,
        key: CheckKey,
        existing: Record,
        existing_bytes: int,
        incoming: Record,
    ) -> Dispute:
        dispute = Dispute(verdict_of(existing), verdict_of(incoming))
        dispute_bytes = self._estimator.dispute_bytes(key, dispute)
        del self._records[key]
        if key not in self._pin_counts:
            self._eviction.remove(key)
            self._evictable_bytes -= existing_bytes
        self._disputes[key] = (dispute, dispute_bytes)
        self._used_bytes += dispute_bytes - existing_bytes
        self._evict_excess_bytes_locked()
        return dispute

    def _insert_record_locked(self, key: CheckKey, record: Record) -> Record:
        entry_count = len(self._records) + len(self._disputes)
        if entry_count >= self._max_entries and self._eviction.evictable_count == 0:
            return record
        limit = self._max_bytes - (self._used_bytes - self._evictable_bytes)
        entry_bytes = self._estimator.record_bytes_within(key, record, limit)
        if entry_bytes is None:
            return record
        if entry_count >= self._max_entries:
            self._evict_one_locked()
        while self._used_bytes + entry_bytes > self._max_bytes:
            self._evict_one_locked()
        self._records[key] = (record, entry_bytes)
        self._eviction.add_unpinned(key)
        self._used_bytes += entry_bytes
        self._evictable_bytes += entry_bytes
        return record

    def _evict_one_locked(self) -> None:
        victim = self._eviction.pop_oldest()
        _, victim_bytes = self._records.pop(victim)
        self._used_bytes -= victim_bytes
        self._evictable_bytes -= victim_bytes

    def _evict_excess_bytes_locked(self) -> None:
        while self._used_bytes > self._max_bytes and self._eviction.evictable_count > 0:
            self._evict_one_locked()
