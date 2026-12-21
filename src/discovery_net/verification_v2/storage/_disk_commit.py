"""Multi-phase commit, CAS verification, and corrupt-blob healing for ``DiskCheckStore``.

Keeps all ``Budget`` hashing, verification, and staging I/O outside ``_DiskState.lock``
while keeping every SQLite mutation and post-commit blob unlink strictly inside the lock
to prevent ABA unlinks of newly published content-addressed blobs.

Depends only on the Python standard library and ``verification_v2`` contracts.
"""

import os
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from threading import Lock
from typing import Final, assert_never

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
from ._disk_schema import _IndexedBundle, _IndexedEntry, _IndexedRejected, _StagedBundle

_ESTIMATOR: Final[_LogicalByteEstimator] = _LogicalByteEstimator()


@dataclass(slots=True)
class _StoreResources:
    """Raw SQLite index and flock handle closed on explicit close() or _DiskState GC."""

    index: _DiskIndex | None
    lock_fd: int | None

    def close(self, *, flush: bool) -> None:
        index, self.index = self.index, None
        lock_fd, self.lock_fd = self.lock_fd, None
        try:
            if index is not None:
                index.close(flush=flush)
        finally:
            self._close_lock(lock_fd)

    @staticmethod
    def _close_lock(lock_fd: int | None) -> None:
        if lock_fd is None:
            return
        with suppress(OSError):
            os.close(lock_fd)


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
    staged: _StagedBundle
    logical_bytes: int


@dataclass(frozen=True, slots=True)
class _InspectResolved:
    outcome: Record | Dispute


@dataclass(frozen=True, slots=True)
class _InspectReadBundle:
    job: _ReadJob


@dataclass(frozen=True, slots=True)
class _InspectHealPinned:
    sha256: str


@dataclass(frozen=True, slots=True)
class _InspectStageNew:
    pass


@dataclass(frozen=True, slots=True)
class _CommitDone:
    pass


@dataclass(frozen=True, slots=True)
class _CommitRetry:
    pass


@dataclass(frozen=True, slots=True)
class _CasStage:
    pass


@dataclass(frozen=True, slots=True)
class _CasVerify:
    fd: int
    blob_id: tuple[int, int]


type _InspectStep = _InspectResolved | _InspectReadBundle | _InspectHealPinned | _InspectStageNew
type _CommitOutcome = _CommitDone | _CommitRetry
type _CasStep = _CommitDone | _CommitRetry | _CasStage | _CasVerify

_INSPECT_STAGE_NEW: Final[_InspectStageNew] = _InspectStageNew()
_COMMIT_DONE: Final[_CommitDone] = _CommitDone()
_COMMIT_RETRY: Final[_CommitRetry] = _CommitRetry()
_CAS_STAGE: Final[_CasStage] = _CasStage()


@dataclass(slots=True, weakref_slot=True)
class _DiskState:
    """Shared lock-guarded state coordinating ``_DiskPin`` and commit phases."""

    lock: Lock
    blobs: _BlobStore
    index: _DiskIndex
    resources: _StoreResources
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
) -> _InspectStep:
    try:
        fd, blob_id = state.blobs.open_for_read(entry.sha256, entry.bundle_size)
        return _InspectReadBundle(
            _ReadJob(fd, entry.checked, entry.sha256, entry.bundle_size, blob_id)
        )
    except _BlobCorruptError:
        if state.index.purge_corrupt_blob(entry.sha256):
            state.blobs.unlink_blob(entry.sha256)
        if state.index.lookup(key) is None:
            return _INSPECT_STAGE_NEW
        return _InspectHealPinned(entry.sha256)


def _resolve_existing_locked(
    state: _DiskState, key: CheckKey, entry: _IndexedEntry, record: Record
) -> _InspectStep:
    incoming = verdict_of(record)
    match entry:
        case Dispute():
            return _InspectResolved(entry)
        case _IndexedRejected(rejected=existing):
            if existing == incoming:
                state.index.touch_record(key)
                return _InspectResolved(existing)
            dispute, unlinks = state.index.promote_dispute(key, existing, incoming)
            state.blobs.unlink_blobs(unlinks)
            return _InspectResolved(dispute)
        case _IndexedBundle(checked=existing_c):
            if existing_c != incoming:
                dispute, unlinks = state.index.promote_dispute(key, existing_c, incoming)
                state.blobs.unlink_blobs(unlinks)
                return _InspectResolved(dispute)
            return _open_matching_bundle_locked(state, key, entry)


def _inspect_commit_locked(
    state: _DiskState, key: CheckKey, record: Record, est_bytes: int | None
) -> _InspectStep:
    with state.lock:
        state.require_open_locked()
        entry = state.index.lookup(key)
        if entry is not None:
            return _resolve_existing_locked(state, key, entry, record)
        if est_bytes is None or not state.index.can_fit_new(est_bytes):
            return _InspectResolved(record)
        if isinstance(record, Rejected):
            unlinks = state.index.insert_record(key, record, est_bytes)
            state.blobs.unlink_blobs(unlinks)
            return _InspectResolved(record)
        return _INSPECT_STAGE_NEW


def _finish_matching_bundle(
    state: _DiskState, key: CheckKey, job: _ReadJob, bundle: Bundle
) -> Record | Dispute:
    with state.lock:
        state.require_open_locked()
        current = state.index.lookup(key)
        match current:
            case Dispute():
                return current
            case _IndexedBundle(checked=cur_c, sha256=cur_sha) if (
                cur_c == job.checked and cur_sha == job.sha256
            ):
                state.index.touch_record(key)
            case _:
                pass
        return CheckedBundle(job.checked, bundle)


def _publish_pinned_heal_locked(
    state: _DiskState, key: CheckKey, expected_sha: str, record: CheckedBundle, tmp_path: Path
) -> tuple[Record | Dispute | None, bool]:
    with state.lock:
        state.require_open_locked()
        current = state.index.lookup(key)
        match current:
            case Dispute():
                return current, True
            case _IndexedBundle(checked=cur_c, sha256=cur_sha) if (
                cur_c == record.checked and cur_sha == expected_sha
            ):
                state.blobs.publish_blob(tmp_path, expected_sha)
                state.index.touch_record(key)
                return CheckedBundle(cur_c, record.bundle), False
            case _:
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
    step = _inspect_commit_locked(state, key, record, est_bytes)
    match step:
        case _InspectResolved(outcome=outcome):
            return True, outcome
        case _InspectStageNew():
            return True, None
        case _InspectHealPinned(sha256=sha256):
            healed = _heal_pinned_matching_bundle(state, key, sha256, record, budget)
            return healed is not None, healed
        case _InspectReadBundle(job=job):
            read_out = _read_matching_or_heal(state, key, job, record, budget)
            return read_out is not None, read_out
        case _:
            assert_never(step)


def _commit_existing_or_rejected(
    state: _DiskState, key: CheckKey, record: Record, est_bytes: int | None, budget: Budget
) -> Record | Dispute | None:
    retries = 0
    while True:
        if retries > 0:
            budget.charge(1)
        done, outcome = _commit_existing_step(state, key, record, est_bytes, budget)
        if done:
            return outcome
        retries += 1


def _open_cas_candidate_locked(state: _DiskState, pending: _PendingBundle) -> _CasStep:
    with state.lock:
        state.require_open_locked()
        if state.index.lookup(pending.key) is not None:
            return _COMMIT_RETRY
        if not state.index.can_fit_new(pending.logical_bytes):
            return _COMMIT_DONE
        if state.index.blob_byte_size(pending.staged.sha256) != pending.staged.bundle_size:
            return _CAS_STAGE
        try:
            fd, blob_id = state.blobs.open_for_read(
                pending.staged.sha256, pending.staged.bundle_size
            )
            return _CasVerify(fd, blob_id)
        except _BlobCorruptError:
            return _CAS_STAGE


def _commit_verified_cas_locked(
    state: _DiskState, pending: _PendingBundle, expected_id: tuple[int, int]
) -> _CommitOutcome | _CasStage:
    with state.lock:
        state.require_open_locked()
        if state.index.lookup(pending.key) is not None:
            return _COMMIT_RETRY
        if not state.index.can_fit_new(pending.logical_bytes):
            return _COMMIT_DONE
        if (
            state.index.blob_byte_size(pending.staged.sha256) != pending.staged.bundle_size
            or state.blobs.current_blob_identity(pending.staged.sha256) != expected_id
        ):
            return _CAS_STAGE
        unlinks = state.index.insert_record(pending.key, pending.staged, pending.logical_bytes)
        state.blobs.unlink_blobs(unlinks)
        return _COMMIT_DONE


def _insert_published_locked(state: _DiskState, pending: _PendingBundle, tmp_path: Path) -> None:
    had_row = state.index.blob_byte_size(pending.staged.sha256) is not None
    state.blobs.publish_blob(tmp_path, pending.staged.sha256)
    try:
        unlinks = state.index.insert_record(pending.key, pending.staged, pending.logical_bytes)
    except BaseException:
        if not had_row:
            state.blobs.unlink_blob(pending.staged.sha256)
        raise
    state.blobs.unlink_blobs(unlinks)


def _commit_staged_locked(
    state: _DiskState, pending: _PendingBundle, tmp_path: Path
) -> tuple[_CommitOutcome, bool]:
    with state.lock:
        state.require_open_locked()
        if state.index.lookup(pending.key) is not None:
            return _COMMIT_RETRY, True
        if not state.index.can_fit_new(pending.logical_bytes):
            return _COMMIT_DONE, True
        _insert_published_locked(state, pending, tmp_path)
        return _COMMIT_DONE, False


def _stage_and_commit_bundle(
    state: _DiskState, pending: _PendingBundle, budget: Budget
) -> _CommitOutcome:
    tmp_path = state.blobs.stage_blob(pending.staged.sha256, pending.record.bundle, budget)
    remove_tmp = True
    try:
        status, remove_tmp = _commit_staged_locked(state, pending, tmp_path)
    finally:
        if remove_tmp:
            _unlink_quietly(tmp_path)
    return status


def _try_cas_or_stage_step(
    state: _DiskState, pending: _PendingBundle, budget: Budget
) -> _CommitOutcome:
    step = _open_cas_candidate_locked(state, pending)
    match step:
        case _CommitDone() | _CommitRetry():
            return step
        case _CasStage():
            return _stage_and_commit_bundle(state, pending, budget)
        case _CasVerify(fd=fd, blob_id=blob_id):
            if not verify_blob_fd(fd, pending.staged.sha256, pending.staged.bundle_size, budget):
                return _stage_and_commit_bundle(state, pending, budget)
            verified = _commit_verified_cas_locked(state, pending, blob_id)
            return (
                _stage_and_commit_bundle(state, pending, budget)
                if isinstance(verified, _CasStage)
                else verified
            )
        case _:
            assert_never(step)


def _commit_new_bundle(
    state: _DiskState, key: CheckKey, record: CheckedBundle, est_bytes: int, budget: Budget
) -> Record | Dispute:
    sha256 = hash_bundle(record.bundle, budget)
    pending = _PendingBundle(
        key, record, _StagedBundle(record.checked, len(record.bundle), sha256), est_bytes
    )
    while True:
        budget.check()  # Prevents unbounded spin on empty Bundle(b"") under contention.
        if isinstance(_try_cas_or_stage_step(state, pending, budget), _CommitDone):
            return record
        budget.charge(1)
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
