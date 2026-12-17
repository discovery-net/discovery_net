"""Single-flight writes for bundles, snapshot evidence and diagnostic attempts."""

from __future__ import annotations

import fcntl
import sqlite3
import tempfile
import time
from collections.abc import Iterator
from contextlib import closing, contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

from discovery_net.knowledge_graph import LeanRole

from ..artifacts import _VerifiedNode
from ..certificates import Certificate, FailureKind, VerificationResult, _UnverifiableError
from ..local import Inputs
from . import blobs
from .reader import CODEC, FILE, RESULT, Scope

_SCHEMA = """
CREATE TABLE IF NOT EXISTS bundles(id TEXT PRIMARY KEY,body BLOB,sha TEXT,manifest TEXT,
leaf INTEGER);
CREATE TABLE IF NOT EXISTS blobs(digest TEXT PRIMARY KEY,body BLOB);
CREATE TABLE IF NOT EXISTS files(id TEXT,path TEXT,digest TEXT,PRIMARY KEY(id,path));
CREATE INDEX IF NOT EXISTS content ON files(digest);
CREATE TABLE IF NOT EXISTS evidence(snap TEXT,env TEXT,ref TEXT,target TEXT,body BLOB,sha TEXT,
 PRIMARY KEY(snap,env,ref));
CREATE INDEX IF NOT EXISTS witnesses ON evidence(snap,env,target);
CREATE TABLE IF NOT EXISTS attempts(snap TEXT,env TEXT,ref TEXT,policy TEXT,body BLOB);
CREATE INDEX IF NOT EXISTS recent ON attempts(snap,env,ref);
CREATE TABLE IF NOT EXISTS current_scope(id INTEGER PRIMARY KEY,snap TEXT,env TEXT);
CREATE TABLE IF NOT EXISTS builds(id TEXT PRIMARY KEY,sha TEXT,body BLOB);
PRAGMA user_version=3;
"""


@dataclass(frozen=True)
class CachePolicy:
    directory: Path
    byte_limit: int = 512 << 20
    records: int = 50000

    def __post_init__(self) -> None:
        if self.byte_limit < 1 or self.records < 1:
            raise ValueError("positive cache capacity required")


class Store:
    def __init__(self, policy: CachePolicy) -> None:
        self.policy = policy
        policy.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.path = policy.directory / FILE
        with self.connection() as db:
            if db.execute("PRAGMA user_version").fetchone()[0] not in (0, 3):
                raise ValueError("incompatible verifier cache schema")
            db.executescript(_SCHEMA)

    @contextmanager
    def connection(self) -> Iterator[sqlite3.Connection]:
        with closing(sqlite3.connect(self.path, timeout=5)) as db, db:
            yield db

    @contextmanager
    def owner(self, key: str, end: float) -> Iterator[None]:
        """Bound lock metadata via striping. Hold only one stripe at a time."""
        with (self.path.parent / ("lock-" + key[:2])).open("ab") as lock:
            _acquire_flock(lock, end)
            yield

    def load(
        self, key: str, root: Path, modules: tuple[str, ...], inputs: Inputs, cap: int
    ) -> _VerifiedNode | None:
        with self.connection() as db:
            db.execute("BEGIN")
            row = db.execute("SELECT body,sha,manifest FROM bundles WHERE id=?", (key,)).fetchone()
            if not row or blobs.digest(row[0] + row[2].encode()) != row[1]:
                return None
            cert = CODEC.validate_json(row[0])
            target = blobs.RestoreTarget(Path(tempfile.mkdtemp(dir=root)), modules, cap)
            files = blobs.restore(db, key, row[2], target)
            if files is None:
                return None
            return blobs.reconstruct(cert, target, files, inputs)

    def save(self, key: str, node: _VerifiedNode, cert: Certificate, leaf: bool) -> None:
        body = CODEC.dump_json(cert)
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            manifest = blobs.save(db, key, node)
            sha = blobs.digest(body + manifest.encode())
            low = leaf and node.role in (LeanRole.PROOF, LeanRole.REFUTATION)
            db.execute(
                "INSERT OR REPLACE INTO bundles VALUES (?,?,?,?,?)", (key, body, sha, manifest, low)
            )
            blobs.trim(db, self.policy.byte_limit, self.policy.records)

    def publish(
        self, scope: Scope, rows: tuple[Certificate, ...], result: VerificationResult, policy: str
    ) -> None:
        """Publish the entire check atomically. Never reuse an attempt as a certificate."""
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            _write_evidence_rows(db, scope, rows)
            db.execute(
                "INSERT INTO attempts VALUES (?,?,?,?,?)",
                (
                    scope.snapshot,
                    scope.environment,
                    result.artifact_ref,
                    policy,
                    RESULT.dump_json(result),
                ),
            )
            db.execute(
                "INSERT OR REPLACE INTO current_scope VALUES (1,?,?)",
                (scope.snapshot, scope.environment),
            )
            for table in ("evidence", "attempts"):
                db.execute(
                    f"DELETE FROM {table} WHERE rowid IN (SELECT rowid FROM {table} "
                    "ORDER BY rowid DESC LIMIT -1 OFFSET ?)",
                    (self.policy.records,),
                )


def _acquire_flock(lock: BinaryIO, end: float) -> None:
    while True:
        if time.monotonic() >= end:
            raise _UnverifiableError("cache wait expired", FailureKind.BUDGET_EXHAUSTED)
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return
        except BlockingIOError:
            time.sleep(0.005)


def _write_evidence_rows(
    db: sqlite3.Connection, scope: Scope, rows: tuple[Certificate, ...]
) -> None:
    snap, env = scope.snapshot, scope.environment
    for cert in rows:
        if cert.environment != env:
            raise ValueError("mixed evidence")
        body = CODEC.dump_json(cert)
        db.execute(
            "INSERT OR REPLACE INTO evidence VALUES (?,?,?,?,?,?)",
            (snap, env, cert.ref, cert.target, body, blobs.digest(body)),
        )
