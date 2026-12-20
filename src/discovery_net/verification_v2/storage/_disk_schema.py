"""SQLite DDL, startup integrity validation, and untrusted row codecs for ``DiskCheckStore``.

Separates the low-level SQLite format, PRAGMA configuration, schema checks, and
row encoding/decoding boundary from ``_DiskIndex``'s transactional LRU and pin
state machine.

Depends only on the Python standard library and ``verification_v2`` contracts.
"""

import re
import sqlite3
from collections.abc import Sequence
from contextlib import suppress
from dataclasses import dataclass
from typing import Final, assert_never

from ..checking.backends import CheckedBundle, CheckKey, Dispute, Record, Verdict
from ..models import Checked, Rejected

_APP_ID: Final[int] = 0x444E4353
_SCHEMA_VERSION: Final[int] = 1
_KIND_CHECKED: Final[int] = 1
_KIND_REJECTED: Final[int] = 2
_REQUIRED_TABLES: Final[frozenset[str]] = frozenset({"blobs", "records", "disputes"})
_SHA256_RE: Final[re.Pattern[str]] = re.compile(r"^[0-9a-f]{64}$")

_SCHEMA_SQL: Final[tuple[str, ...]] = (
    (
        "CREATE TABLE blobs ("
        "sha256 TEXT PRIMARY KEY NOT NULL CHECK ("
        "typeof(sha256) = 'text' AND length(sha256) = 64 AND sha256 NOT GLOB '*[^0-9a-f]*'), "
        "byte_size INTEGER NOT NULL CHECK (typeof(byte_size) = 'integer' AND byte_size >= 0), "
        "ref_count INTEGER NOT NULL CHECK (typeof(ref_count) = 'integer' AND ref_count > 0)"
        ") WITHOUT ROWID"
    ),
    (
        "CREATE TABLE records ("
        "check_key BLOB PRIMARY KEY NOT NULL CHECK (typeof(check_key) = 'blob'), "
        "kind INTEGER NOT NULL CHECK (kind IN (1, 2)), "
        "instance BLOB, checked_type BLOB, "
        "bundle_sha256 TEXT REFERENCES blobs(sha256) ON DELETE RESTRICT, "
        "bundle_size INTEGER, cause TEXT, "
        "last_used_seq INTEGER NOT NULL CHECK ("
        "typeof(last_used_seq) = 'integer' AND last_used_seq > 0), "
        "CHECK ((kind = 1 AND typeof(instance) = 'blob' AND typeof(checked_type) = 'blob' "
        "AND typeof(bundle_sha256) = 'text' AND typeof(bundle_size) = 'integer' "
        "AND bundle_size >= 0 AND cause IS NULL) OR "
        "(kind = 2 AND instance IS NULL AND checked_type IS NULL "
        "AND bundle_sha256 IS NULL AND bundle_size IS NULL AND typeof(cause) = 'text'))"
        ") WITHOUT ROWID"
    ),
    "CREATE INDEX idx_records_lru ON records(last_used_seq)",
    "CREATE INDEX idx_records_blob ON records(bundle_sha256) WHERE bundle_sha256 IS NOT NULL",
    (
        "CREATE TABLE disputes ("
        "check_key BLOB PRIMARY KEY NOT NULL CHECK (typeof(check_key) = 'blob'), "
        "first_kind INTEGER NOT NULL CHECK (first_kind IN (1, 2)), "
        "first_instance BLOB, first_checked_type BLOB, first_cause TEXT, "
        "second_kind INTEGER NOT NULL CHECK (second_kind IN (1, 2)), "
        "second_instance BLOB, second_checked_type BLOB, second_cause TEXT, "
        "CHECK ((first_kind = 1 AND typeof(first_instance) = 'blob' "
        "AND typeof(first_checked_type) = 'blob' AND first_cause IS NULL) OR "
        "(first_kind = 2 AND first_instance IS NULL AND first_checked_type IS NULL "
        "AND typeof(first_cause) = 'text')), "
        "CHECK ((second_kind = 1 AND typeof(second_instance) = 'blob' "
        "AND typeof(second_checked_type) = 'blob' AND second_cause IS NULL) OR "
        "(second_kind = 2 AND second_instance IS NULL AND second_checked_type IS NULL "
        "AND typeof(second_cause) = 'text'))"
        ") WITHOUT ROWID"
    ),
)


@dataclass(frozen=True, slots=True)
class _IndexedBundle:
    checked: Checked
    sha256: str
    bundle_size: int
    logical_bytes: int


@dataclass(frozen=True, slots=True)
class _IndexedRejected:
    rejected: Rejected
    logical_bytes: int


type _IndexedEntry = _IndexedBundle | _IndexedRejected | Dispute


# lint-reason: untrusted SQLite row boundary
def _decode_verdict(kind: object, inst: object, ctype: object, cause: object) -> Verdict:
    if isinstance(kind, bool) or not isinstance(kind, int):
        raise OSError("corrupt verdict kind in check store")
    if kind == _KIND_CHECKED:
        if isinstance(inst, bytes) and isinstance(ctype, bytes) and cause is None:
            return Checked(inst, ctype)
        raise OSError("corrupt Checked verdict row in check store")
    if kind == _KIND_REJECTED:
        if isinstance(cause, str) and inst is None and ctype is None:
            return Rejected(cause)
        raise OSError("corrupt Rejected verdict row in check store")
    raise OSError(f"unknown verdict kind in check store: {kind}")


def decode_record_row(key: CheckKey, row: tuple[object, ...]) -> _IndexedBundle | _IndexedRejected:
    """Validates and decodes one ``records`` row into a typed indexed entry."""
    kind, inst, ctype, sha256, bsize, cause = row
    verdict = _decode_verdict(kind, inst, ctype, cause)
    match verdict:
        case Checked() as checked:
            if not isinstance(sha256, str) or not _SHA256_RE.fullmatch(sha256):
                raise OSError("corrupt CheckedBundle sha256 in check store")
            if isinstance(bsize, bool) or not isinstance(bsize, int) or bsize < 0:
                raise OSError("corrupt CheckedBundle bundle_size in check store")
            logical = len(key) + len(checked.instance) + len(checked.checked_type) + bsize
            return _IndexedBundle(checked, sha256, bsize, logical)
        case Rejected() as rej:
            if sha256 is not None or bsize is not None:
                raise OSError("corrupt Rejected row has non-null blob columns")
            cause_bytes = len(rej.cause) if rej.cause.isascii() else len(rej.cause.encode("utf-8"))
            return _IndexedRejected(rej, len(key) + cause_bytes)
        case _:
            assert_never(verdict)


def decode_dispute_row(row: tuple[object, ...]) -> Dispute:
    """Validates and decodes one ``disputes`` row into a ``Dispute``."""
    fk, fi, ft, fc, sk, si, st, sc = row
    first = _decode_verdict(fk, fi, ft, fc)
    second = _decode_verdict(sk, si, st, sc)
    if first == second:
        raise OSError("corrupt Dispute row with identical verdicts")
    return Dispute(first, second)


def decode_key(raw: object) -> CheckKey:  # lint-reason: untrusted SQLite row boundary
    """Validates and decodes a ``check_key`` column from SQLite."""
    if not isinstance(raw, bytes):
        raise OSError("corrupt check_key column in check store")
    return CheckKey(raw)


def _pragma_int(conn: sqlite3.Connection, name: str) -> int:
    row = conn.execute(f"PRAGMA {name}").fetchone()
    if row is None or isinstance(row[0], bool) or not isinstance(row[0], int):
        raise OSError(f"unexpected PRAGMA {name} result")
    return row[0]


def configure_connection(conn: sqlite3.Connection, *, fresh: bool) -> None:
    """Applies safety PRAGMAs and initializes or verifies the database header."""
    conn.execute("PRAGMA busy_timeout = 5000")
    conn.execute("PRAGMA trusted_schema = OFF")
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA temp_store = MEMORY")
    if fresh:
        conn.execute("PRAGMA auto_vacuum = INCREMENTAL")
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA synchronous = FULL")
        conn.execute("BEGIN IMMEDIATE")
        for ddl in _SCHEMA_SQL:
            conn.execute(ddl)
        conn.execute(f"PRAGMA application_id = {_APP_ID}")
        conn.execute(f"PRAGMA user_version = {_SCHEMA_VERSION}")
        conn.execute("COMMIT")
        return
    if conn.execute("PRAGMA quick_check").fetchall() != [("ok",)]:
        raise OSError("check store sqlite integrity check failed")
    app_id, version = _pragma_int(conn, "application_id"), _pragma_int(conn, "user_version")
    if app_id != _APP_ID or version != _SCHEMA_VERSION:
        raise ValueError(
            f"unsupported check store schema (application_id={app_id:#x}, user_version={version})"
        )
    conn.execute("PRAGMA journal_mode = WAL")
    conn.execute("PRAGMA synchronous = FULL")


def validate_existing_db(conn: sqlite3.Connection) -> None:
    """Verifies tables, foreign keys, blob refcounts, sizes, and key disjointness."""
    tables = {
        row[0]
        for row in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()
    }
    if not _REQUIRED_TABLES.issubset(tables):
        raise ValueError("check store database is missing required tables")
    if conn.execute("PRAGMA foreign_key_check").fetchall():
        raise OSError("check store foreign key check failed")
    bad_ref = conn.execute(
        "SELECT 1 FROM blobs b WHERE b.ref_count <= 0 OR b.byte_size < 0 "
        "OR b.ref_count != (SELECT COUNT(*) FROM records r WHERE r.bundle_sha256 = b.sha256) "
        "LIMIT 1"
    ).fetchone()
    if bad_ref is not None:
        raise OSError("check store blob ref_count inconsistency detected")
    bad_size = conn.execute(
        "SELECT 1 FROM records r JOIN blobs b ON r.bundle_sha256 = b.sha256 "
        "WHERE r.bundle_size != b.byte_size LIMIT 1"
    ).fetchone()
    if bad_size is not None:
        raise OSError("check store bundle_size mismatch detected")
    if conn.execute(
        "SELECT 1 FROM records r INNER JOIN disputes d ON r.check_key = d.check_key LIMIT 1"
    ).fetchone():
        raise OSError("check store key appears in both records and disputes")


def verdict_columns(verdict: Verdict) -> tuple[int, bytes | None, bytes | None, str | None]:
    """Encodes a ``Verdict`` into its four SQLite table columns."""
    match verdict:
        case Checked(instance=inst, checked_type=ctype):
            return _KIND_CHECKED, inst, ctype, None
        case Rejected(cause=cause):
            return _KIND_REJECTED, None, None, cause
        case _:
            assert_never(verdict)


def delete_record_keys(conn: sqlite3.Connection, keys: Sequence[CheckKey]) -> tuple[str, ...]:
    """Deletes ``records`` rows, updates ``blobs.ref_count``, and returns zero-ref digests."""
    decrements: dict[str, int] = {}
    for key in keys:
        row = conn.execute(
            "SELECT bundle_sha256 FROM records WHERE check_key = ?", (key,)
        ).fetchone()
        if row is not None and isinstance(row[0], str):
            decrements[row[0]] = decrements.get(row[0], 0) + 1
        conn.execute("DELETE FROM records WHERE check_key = ?", (key,))
    zero_refs: list[str] = []
    for sha256, dec in decrements.items():
        row = conn.execute("SELECT ref_count FROM blobs WHERE sha256 = ?", (sha256,)).fetchone()
        if row is None:
            continue
        cur = row[0]
        if isinstance(cur, bool) or not isinstance(cur, int):
            raise OSError("corrupt blob ref_count")
        if cur <= dec:
            conn.execute("DELETE FROM blobs WHERE sha256 = ?", (sha256,))
            zero_refs.append(sha256)
        else:
            conn.execute(
                "UPDATE blobs SET ref_count = ref_count - ? WHERE sha256 = ?", (dec, sha256)
            )
    return tuple(zero_refs)


def insert_record_sql(
    conn: sqlite3.Connection, key: CheckKey, record: Record, sha256: str | None, seq: int
) -> None:
    """Inserts one ``CheckedBundle`` or ``Rejected`` row into ``records``."""
    match record:
        case CheckedBundle(checked=checked, bundle=bundle):
            if sha256 is None:
                raise ValueError("CheckedBundle insert requires sha256")
            conn.execute(
                "INSERT INTO records (check_key, kind, instance, checked_type, "
                "bundle_sha256, bundle_size, cause, last_used_seq) "
                "VALUES (?, ?, ?, ?, ?, ?, NULL, ?)",
                (
                    key,
                    _KIND_CHECKED,
                    checked.instance,
                    checked.checked_type,
                    sha256,
                    len(bundle),
                    seq,
                ),
            )
        case Rejected(cause=cause):
            conn.execute(
                "INSERT INTO records (check_key, kind, instance, checked_type, "
                "bundle_sha256, bundle_size, cause, last_used_seq) "
                "VALUES (?, ?, NULL, NULL, NULL, NULL, ?, ?)",
                (key, _KIND_REJECTED, cause, seq),
            )
        case _:
            assert_never(record)


def upsert_blob_sql(conn: sqlite3.Connection, sha256: str, byte_size: int) -> None:
    """Inserts a new ``blobs`` row or increments ``ref_count`` on an existing digest."""
    existing = conn.execute("SELECT byte_size FROM blobs WHERE sha256 = ?", (sha256,)).fetchone()
    if existing is not None and existing[0] != byte_size:
        raise OSError("blob digest size conflict in check store")
    conn.execute(
        "INSERT INTO blobs (sha256, byte_size, ref_count) VALUES (?, ?, 1) "
        "ON CONFLICT(sha256) DO UPDATE SET ref_count = ref_count + 1",
        (sha256, byte_size),
    )


def blob_row_matches(conn: sqlite3.Connection, sha256: str, expected_size: int) -> bool:
    """Returns whether ``blobs`` currently tracks ``sha256`` with ``expected_size``."""
    row = conn.execute("SELECT byte_size FROM blobs WHERE sha256 = ?", (sha256,)).fetchone()
    return row is not None and row[0] == expected_size


def blob_row_exists(conn: sqlite3.Connection, sha256: str) -> bool:
    """Returns whether ``blobs`` currently contains any row for ``sha256``."""
    return conn.execute("SELECT 1 FROM blobs WHERE sha256 = ?", (sha256,)).fetchone() is not None


def live_sha256s(conn: sqlite3.Connection) -> frozenset[str]:
    """Returns every validated SHA-256 digest currently referenced in ``blobs``."""
    result: set[str] = set()
    for (sha,) in conn.execute("SELECT sha256 FROM blobs").fetchall():
        if not isinstance(sha, str) or not _SHA256_RE.fullmatch(sha):
            raise OSError("corrupt sha256 in blobs table")
        result.add(sha)
    return frozenset(result)


def _rollback_quietly(conn: sqlite3.Connection) -> None:
    with suppress(sqlite3.Error):
        conn.execute("ROLLBACK")


def flush_on_close(conn: sqlite3.Connection, dirty_lru: dict[CheckKey, int]) -> None:
    """Best-effort flushes deferred LRU sequence numbers and truncates the WAL."""
    if dirty_lru:
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.executemany(
                "UPDATE records SET last_used_seq = ? WHERE check_key = ?",
                [(seq, key) for key, seq in dirty_lru.items()],
            )
            conn.execute("COMMIT")
            dirty_lru.clear()
        except sqlite3.Error:
            _rollback_quietly(conn)
    with suppress(sqlite3.Error):
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
