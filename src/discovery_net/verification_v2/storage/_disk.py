"""Persistent, POSIX-hardened disk implementation of ``checking.backends.CheckStore``.

Stores conclusive ``CheckedBundle`` and ``Rejected`` records and terminal
``Dispute`` markers under a private directory backed by a SQLite WAL metadata
index and SHA-256 content-addressed blob files. Active pins keep records safe
from eviction until exit without holding file descriptors across caller blocks,
and ``Budget`` operations are always executed outside internal store locks.

Depends only on the Python standard library and ``verification_v2`` contracts.
"""

import os
import sqlite3
import weakref
from contextlib import AbstractContextManager, suppress
from pathlib import Path
from threading import Lock
from types import TracebackType
from typing import Final

from ..budget import Budget
from ..checking.backends import Bundle, CheckedBundle, CheckKey, Dispute, Record
from ._accounting import validate_positive_int
from ._disk_blobs import (
    _BlobCorruptError,
    prepare_storage_root,
    read_verified_fd,
    tighten_sqlite_permissions,
)
from ._disk_commit import _DiskState, _Handles, _ReadJob, commit_record
from ._disk_index import open_disk_index
from ._disk_schema import _IndexedBundle, _IndexedRejected

_DEFAULT_DISK_MAX_BYTES: Final[int] = 1024 * 1024 * 1024
_DEFAULT_MAX_ENTRIES: Final[int] = 65_536


def _close_handles(handles: _Handles) -> None:
    conn = handles.conn
    handles.conn = None
    if conn is not None:
        with suppress(sqlite3.Error):
            conn.close()
    lock_fd = handles.lock_fd
    handles.lock_fd = None
    if lock_fd is not None:
        with suppress(OSError):
            os.close(lock_fd)


def _open_bundle_for_pin_locked(state: _DiskState, entry: _IndexedBundle) -> _ReadJob | None:
    try:
        fd, blob_id = state.blobs.open_for_read(entry.sha256, entry.bundle_size)
    except _BlobCorruptError:
        if state.index.purge_corrupt_blob(entry.sha256):
            state.blobs.unlink_blob(entry.sha256)
        return None
    return _ReadJob(fd, entry.checked, entry.sha256, entry.bundle_size, blob_id)


class _DiskPin:
    """Single-use pin context manager for ``DiskCheckStore``."""

    __slots__ = ("_active", "_budget", "_closed", "_key", "_state")

    def __init__(self, state: _DiskState, key: CheckKey, budget: Budget) -> None:
        self._state = state
        self._key = key
        self._budget: Budget | None = budget
        self._active = False
        self._closed = False

    def __enter__(self) -> Record | Dispute | None:
        with self._state.lock:
            self._state.require_open_locked()
            budget = self._budget
            if self._closed or budget is None:
                raise RuntimeError("pin context manager cannot be re-entered")
            self._budget = None
        # Never call Budget while holding _state.lock (avoids lock-order cycles).
        budget.charge(1)
        immediate, job = self._prepare_lookup()
        if job is None:
            return immediate
        try:
            bundle = read_verified_fd(job.fd, job.sha256, job.size, budget)
        except _BlobCorruptError:
            self._state.purge_corrupt_blob(job.sha256, expected_id=job.blob_id)
            return None
        return self._finalize_bundle_pin(job, bundle)

    def _prepare_lookup(self) -> tuple[Record | Dispute | None, _ReadJob | None]:
        with self._state.lock:
            if self._closed:
                raise RuntimeError("pin context manager was closed during entry")
            self._state.require_open_locked()
            entry = self._state.index.lookup(self._key)
            match entry:
                case None | Dispute():
                    return entry, None
                case _IndexedRejected(rejected=rejected):
                    self._state.index.acquire_pin(self._key)
                    self._active = True
                    return rejected, None
                case _IndexedBundle():
                    return None, _open_bundle_for_pin_locked(self._state, entry)

    def _finalize_bundle_pin(self, job: _ReadJob, bundle: Bundle) -> Record | Dispute | None:
        with self._state.lock:
            if self._closed:
                raise RuntimeError("pin context manager was closed during entry")
            self._state.require_open_locked()
            current = self._state.index.lookup(self._key)
            match current:
                case Dispute():
                    return current
                case _IndexedBundle(checked=cur_c, sha256=cur_sha) if (
                    cur_sha == job.sha256 and cur_c == job.checked
                ):
                    self._state.index.acquire_pin(self._key)
                    self._active = True
                    return CheckedBundle(job.checked, bundle)
                case _:
                    return None

    def __exit__(
        self,
        _exc_type: type[BaseException] | None,
        _exc_value: BaseException | None,
        _traceback: TracebackType | None,
    ) -> None:
        with self._state.lock:
            self._closed = True
            self._budget = None
            if not self._active:
                return
            self._active = False
            if not self._state.closed:
                unlinks = self._state.index.release_pin(self._key)
                self._state.blobs.unlink_blobs(unlinks)


class DiskCheckStore:
    """Bounded, thread-safe, persistent disk implementation of ``CheckStore``.

    Retains conclusive ``CheckedBundle`` and ``Rejected`` records across process
    restarts within ``max_bytes`` and ``max_entries`` ceilings using pin-protected
    LRU eviction, and persists contradicting commits as terminal, non-evictable
    ``Dispute`` markers.

    Only one live ``DiskCheckStore`` instance may open a given ``root`` directory
    at a time. Call ``close()`` (or use a ``with`` block) when finished to flush
    LRU state and release the exclusive lock.
    """

    __slots__ = ("__weakref__", "_finalizer", "_lock", "_state")

    def __init__(
        self,
        root: Path | str,
        *,
        max_bytes: int = _DEFAULT_DISK_MAX_BYTES,
        max_entries: int = _DEFAULT_MAX_ENTRIES,
    ) -> None:
        """Opens or initializes a persistent check store rooted at ``root``.

        Raises:
            ValueError: If limits, ``root``, or the on-disk schema version are invalid.
            BlockingIOError: If another handle holds the exclusive lock on ``root``.
            OSError: If ``root`` or its metadata fails security or integrity checks.
        """
        validated_bytes = validate_positive_int("max_bytes", max_bytes)
        validated_entries = validate_positive_int("max_entries", max_entries)
        blobs, lock_fd = prepare_storage_root(root)
        conn: sqlite3.Connection | None = None
        try:
            index, conn, evicted, live = open_disk_index(
                blobs.db_path, max_bytes=validated_bytes, max_entries=validated_entries
            )
            tighten_sqlite_permissions(blobs.root)
            blobs.unlink_blobs(evicted)
            blobs.sweep_orphans(live)
        except BaseException:
            _close_handles(_Handles(conn=conn, lock_fd=lock_fd))
            raise
        self._lock = Lock()
        handles = _Handles(conn=conn, lock_fd=lock_fd)
        self._state = _DiskState(self._lock, blobs, index, handles, validated_bytes)
        self._finalizer = weakref.finalize(self, _close_handles, handles)

    def __enter__(self) -> "DiskCheckStore":
        """Returns this open store for scoped ``with`` management."""
        with self._lock:
            self._state.require_open_locked()
        return self

    def __exit__(
        self,
        _exc_type: type[BaseException] | None,
        _exc_value: BaseException | None,
        _traceback: TracebackType | None,
    ) -> None:
        """Flushes metadata and releases the database connection and lock."""
        self.close()

    def close(self) -> None:
        """Flushes pending LRU updates, closes SQLite, and releases the directory lock.

        Idempotent. Subsequent ``pin()`` or ``commit()`` calls raise ``RuntimeError``.
        """
        with self._lock:
            if self._state.closed:
                return
            self._state.closed = True
            try:
                self._state.index.flush_and_checkpoint()
            finally:
                _close_handles(self._state.handles)
        self._finalizer.detach()

    def pin(
        self, key: CheckKey, *, budget: Budget
    ) -> AbstractContextManager[Record | Dispute | None]:
        """Looks up ``key`` and protects any existing entry from eviction until exit.

        Returns a single-use context manager that charges ``budget`` and verifies
        any retained replay bundle on entry. Exiting never charges ``budget`` or
        raises ``BudgetExceeded``.

        Raises:
            BudgetExceeded: Upon entering, if ``budget`` cannot cover the lookup or read.
            RuntimeError: Upon entering if already entered, closed, or store is closed.
        """
        return _DiskPin(self._state, key, budget)

    def commit(self, key: CheckKey, record: Record, *, budget: Budget) -> Record | Dispute:
        """Atomically persists ``record`` or records a durable ``Dispute`` on contradiction.

        Matching verdicts preserve the originally stored record. Oversized new
        entries or entries committed while capacity is fully pinned or disputed
        are returned unchanged without writing blobs or evicting existing entries.

        Raises:
            BudgetExceeded: If ``budget`` cannot cover hashing, verification, or staging.
            RuntimeError: If the store has been closed.
        """
        return commit_record(self._state, key, record, budget=budget)
