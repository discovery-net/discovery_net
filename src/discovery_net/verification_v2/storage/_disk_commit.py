"""Multi-phase commit, CAS verification, and corrupt-blob healing for ``DiskCheckStore``.

Keeps all ``Budget`` hashing, verification, and staging I/O outside ``_DiskState.lock``
while keeping every SQLite mutation and post-commit blob unlink strictly inside the lock
to prevent ABA unlinks of newly published content-addressed blobs.

Depends only on the Python standard library and ``verification_v2`` contracts.
"""

import os
import sqlite3
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from threading import Lock
from typing import Final

from ..budget import Budget
from ..checking.backends import Bundle, CheckedBundle, CheckKey, Dispute, Record, verdict_of
from ..models import Checked, Rejected
from ._accounting import _LogicalByteEstimator
from ._disk_blobs import (
    _BlobCorruptError,
    _BlobStore,
    hash_bundle,
    read_verified_fd,
    verify_blob_fd,
)
from ._disk_index import _DiskIndex
from ._disk_schema import (
    _IndexedBundle,
    _IndexedEntry,
    _IndexedRejected,
    blob_row_exists,
    blob_row_matches,
)

_ESTIMATOR: Final[_LogicalByteEstimator] = _LogicalByteEstimator()


@dataclass(slots=True)
class _Handles:
    conn: sqlite3.Connection | None
    lock_fd: int | None


@dataclass(frozen=True, slots=True)
class _ReadJob:
    fd: int
    checked: Checked
    sha256: str
    size: int
    blob_id: tuple[int, int]


@dataclass(frozen=True, slots=True)
class _PendingBundle:
    key: CheckKey
    record: CheckedBundle
    logical_bytes: int
    sha256: str


@dataclass(slots=True)
class _DiskState:
    """Shared lock-guarded state coordinating ``_DiskPin`` and commit phases."""

    lock: Lock
    blobs: _BlobStore
    index: _DiskIndex
    handles: _Handles
    max_bytes: int
    closed: bool = False

    def require_open_locked(self) -> None:
        if self.closed:
            raise RuntimeError("DiskCheckStore is closed")

    def purge_corrupt_blob(
        self,
        sha256: str,
        *,
        expected_id: tuple[int, int] | None = None,
        pinned_key: CheckKey | None = None,
    ) -> bool:
        with self.lock:
            if self.closed or _blob_was_replaced_locked(self, sha256, expected_id):
                return False
            if self.index.purge_corrupt_blob(sha256):
                self.blobs.unlink_blob(sha256)
            if pinned_key is None:
                return False
            cur = self.index.lookup(pinned_key)
            return isinstance(cur, _IndexedBundle) and cur.sha256 == sha256


def _blob_was_replaced_locked(
    state: _DiskState, sha256: str, expected_id: tuple[int, int] | None
) -> bool:
    if expected_id is None:
        return False
    current_id = state.blobs.current_blob_identity(sha256)
    return current_id is not None and current_id != expected_id


def _unlink_quietly(path: Path) -> None:
    with suppress(FileNotFoundError):
        os.unlink(path)


def _open_matching_bundle_locked(
    state: _DiskState, key: CheckKey, entry: _IndexedBundle
) -> tuple[Record | Dispute | None, _ReadJob | None, str | None]:
    try:
        fd, blob_id = state.blobs.open_for_read(entry.sha256, entry.bundle_size)
        return None, _ReadJob(fd, entry.checked, entry.sha256, entry.bundle_size, blob_id), None
    except _BlobCorruptError:
        if state.index.purge_corrupt_blob(entry.sha256):
            state.blobs.unlink_blob(entry.sha256)
        if state.index.lookup(key) is None:
            return None, None, None
        return None, None, entry.sha256


def _resolve_existing_locked(
    state: _DiskState, key: CheckKey, entry: _IndexedEntry, record: Record
) -> tuple[Record | Dispute | None, _ReadJob | None, str | None]:
    incoming = verdict_of(record)
    match entry:
        case Dispute():
            return entry, None, None
        case _IndexedRejected(rejected=existing):
            if existing == incoming:
                state.index.touch_record(key)
                return existing, None, None
            dispute, unlinks = state.index.promote_dispute(key, existing, incoming)
            state.blobs.unlink_blobs(unlinks)
            return dispute, None, None
        case _IndexedBundle(checked=existing_c):
            if existing_c != incoming:
                dispute, unlinks = state.index.promote_dispute(key, existing_c, incoming)
                state.blobs.unlink_blobs(unlinks)
                return dispute, None, None
            return _open_matching_bundle_locked(state, key, entry)


def _inspect_commit_locked(
    state: _DiskState, key: CheckKey, record: Record, est_bytes: int | None
) -> tuple[Record | Dispute | None, _ReadJob | None, str | None]:
    with state.lock:
        state.require_open_locked()
        entry = state.index.lookup(key)
        if entry is not None:
            return _resolve_existing_locked(state, key, entry, record)
        if est_bytes is None or not state.index.can_fit_new(est_bytes):
            return record, None, None
        if isinstance(record, Rejected):
            unlinks = state.index.insert_record(key, record, est_bytes, None)
            state.blobs.unlink_blobs(unlinks)
            return record, None, None
        return None, None, None


def _finish_matching_bundle(
    state: _DiskState, key: CheckKey, job: _ReadJob, bundle: Bundle
) -> Record | Dispute:
    with state.lock:
        state.require_open_locked()
        current = state.index.lookup(key)
        if isinstance(current, Dispute):
            return current
        if (
            isinstance(current, _IndexedBundle)
            and current.checked == job.checked
            and current.sha256 == job.sha256
        ):
            state.index.touch_record(key)
        return CheckedBundle(job.checked, bundle)


def _publish_pinned_heal_locked(
    state: _DiskState, key: CheckKey, expected_sha: str, record: CheckedBundle, tmp_path: Path
) -> tuple[Record | Dispute | None, bool]:
    with state.lock:
        state.require_open_locked()
        current = state.index.lookup(key)
        if isinstance(current, Dispute):
            return current, True
        if (
            isinstance(current, _IndexedBundle)
            and current.checked == record.checked
            and current.sha256 == expected_sha
        ):
            state.blobs.publish_blob(tmp_path, expected_sha)
            state.index.touch_record(key)
            return CheckedBundle(current.checked, record.bundle), False
        return None, True


def _heal_pinned_matching_bundle(
    state: _DiskState, key: CheckKey, expected_sha: str, record: Record, budget: Budget
) -> Record | Dispute | None:
    if not isinstance(record, CheckedBundle) or hash_bundle(record.bundle, budget) != expected_sha:
        return record
    tmp_path = state.blobs.stage_blob(expected_sha, record.bundle, budget)
    remove_tmp = True
    try:
        outcome, remove_tmp = _publish_pinned_heal_locked(
            state, key, expected_sha, record, tmp_path
        )
    finally:
        if remove_tmp:
            _unlink_quietly(tmp_path)
    return outcome


def _read_matching_or_heal(
    state: _DiskState, key: CheckKey, job: _ReadJob, record: Record, budget: Budget
) -> Record | Dispute | None:
    try:
        bundle = read_verified_fd(job.fd, job.sha256, job.size, budget)
    except _BlobCorruptError:
        if state.purge_corrupt_blob(job.sha256, expected_id=job.blob_id, pinned_key=key):
            return _heal_pinned_matching_bundle(state, key, job.sha256, record, budget)
        return None
    return _finish_matching_bundle(state, key, job, bundle)


def _commit_existing_step(
    state: _DiskState, key: CheckKey, record: Record, est_bytes: int | None, budget: Budget
) -> tuple[bool, Record | Dispute | None]:
    result, job, heal_sha = _inspect_commit_locked(state, key, record, est_bytes)
    if heal_sha is not None:
        healed = _heal_pinned_matching_bundle(state, key, heal_sha, record, budget)
        return healed is not None, healed
    if job is None:
        return True, result
    outcome = _read_matching_or_heal(state, key, job, record, budget)
    return outcome is not None, outcome


def _commit_existing_or_rejected(
    state: _DiskState, key: CheckKey, record: Record, est_bytes: int | None, budget: Budget
) -> Record | Dispute | None:
    while True:
        done, outcome = _commit_existing_step(state, key, record, est_bytes, budget)
        if done:
            return outcome


def _open_cas_candidate_locked(
    state: _DiskState, pending: _PendingBundle
) -> tuple[str, tuple[int, tuple[int, int]] | None]:
    with state.lock:
        state.require_open_locked()
        if state.index.lookup(pending.key) is not None:
            return "retry", None
        if not state.index.can_fit_new(pending.logical_bytes):
            return "done", None
        conn, bsize = state.handles.conn, len(pending.record.bundle)
        if conn is None or not blob_row_matches(conn, pending.sha256, bsize):
            return "stage", None
        try:
            return "verify", state.blobs.open_for_read(pending.sha256, bsize)
        except _BlobCorruptError:
            return "stage", None


def _commit_verified_cas_locked(
    state: _DiskState, pending: _PendingBundle, expected_id: tuple[int, int]
) -> str:
    with state.lock:
        state.require_open_locked()
        if state.index.lookup(pending.key) is not None:
            return "retry"
        if not state.index.can_fit_new(pending.logical_bytes):
            return "done"
        conn, bsize = state.handles.conn, len(pending.record.bundle)
        if (
            conn is None
            or not blob_row_matches(conn, pending.sha256, bsize)
            or state.blobs.current_blob_identity(pending.sha256) != expected_id
        ):
            return "stage"
        unlinks = state.index.insert_record(
            pending.key, pending.record, pending.logical_bytes, pending.sha256
        )
        state.blobs.unlink_blobs(unlinks)
        return "done"


def _insert_published_locked(state: _DiskState, pending: _PendingBundle, tmp_path: Path) -> None:
    conn = state.handles.conn
    had_row = conn is not None and blob_row_exists(conn, pending.sha256)
    state.blobs.publish_blob(tmp_path, pending.sha256)
    try:
        unlinks = state.index.insert_record(
            pending.key, pending.record, pending.logical_bytes, pending.sha256
        )
    except BaseException:
        if not had_row:
            state.blobs.unlink_blob(pending.sha256)
        raise
    state.blobs.unlink_blobs(unlinks)


def _commit_staged_locked(
    state: _DiskState, pending: _PendingBundle, tmp_path: Path
) -> tuple[str, bool]:
    with state.lock:
        state.require_open_locked()
        if state.index.lookup(pending.key) is not None:
            return "retry", True
        if not state.index.can_fit_new(pending.logical_bytes):
            return "done", True
        _insert_published_locked(state, pending, tmp_path)
        return "done", False


def _stage_and_commit_bundle(state: _DiskState, pending: _PendingBundle, budget: Budget) -> str:
    tmp_path = state.blobs.stage_blob(pending.sha256, pending.record.bundle, budget)
    remove_tmp = True
    try:
        status, remove_tmp = _commit_staged_locked(state, pending, tmp_path)
    finally:
        if remove_tmp:
            _unlink_quietly(tmp_path)
    return status


def _try_cas_or_stage_step(state: _DiskState, pending: _PendingBundle, budget: Budget) -> str:
    status, opened = _open_cas_candidate_locked(state, pending)
    if status == "verify" and opened is not None:
        fd, blob_id = opened
        if verify_blob_fd(fd, pending.sha256, len(pending.record.bundle), budget):
            status = _commit_verified_cas_locked(state, pending, blob_id)
        else:
            status = "stage"
    if status == "stage":
        return _stage_and_commit_bundle(state, pending, budget)
    return status


def _commit_new_bundle(
    state: _DiskState, key: CheckKey, record: CheckedBundle, est_bytes: int, budget: Budget
) -> Record | Dispute:
    pending = _PendingBundle(key, record, est_bytes, hash_bundle(record.bundle, budget))
    while True:
        status = _try_cas_or_stage_step(state, pending, budget)
        if status == "done":
            return record
        outcome = _commit_existing_or_rejected(state, key, record, est_bytes, budget)
        if outcome is not None:
            return outcome


def commit_record(
    state: _DiskState, key: CheckKey, record: Record, *, budget: Budget
) -> Record | Dispute:
    """Executes the full lock-ordered commit protocol for ``DiskCheckStore``."""
    with state.lock:
        state.require_open_locked()
    budget.charge(1)
    est_bytes = _ESTIMATOR.record_bytes_within(key, record, state.max_bytes)
    outcome = _commit_existing_or_rejected(state, key, record, est_bytes, budget)
    if outcome is not None:
        return outcome
    if isinstance(record, CheckedBundle) and est_bytes is not None:
        return _commit_new_bundle(state, key, record, est_bytes, budget)
    return record
