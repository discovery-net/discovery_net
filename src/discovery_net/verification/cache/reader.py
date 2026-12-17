"""Read only one named certificate cohort under a single SQLite transaction."""

import sqlite3
from collections.abc import Iterable
from contextlib import closing
from dataclasses import dataclass, replace
from pathlib import Path

from pydantic import TypeAdapter

from discovery_net.knowledge_graph import ArtifactRef as Ref

from ..certificates import Certificate, VerificationResult
from ..evaluation import evaluate
from .blobs import digest

FILE = "lean-v3.sqlite"
CODEC = TypeAdapter(Certificate)
RESULT = TypeAdapter(VerificationResult)


@dataclass(frozen=True)
class Scope:
    snapshot: str
    environment: str


@dataclass(frozen=True)
class Batch:
    scope: Scope | None
    results: dict[Ref, VerificationResult]
    error: str | None = None


def _load_ref_evidence(
    db: sqlite3.Connection, scope: Scope, ref: Ref, evidence: dict[Ref, Certificate]
) -> list[Ref]:
    discovered: list[Ref] = []
    for body, sha in db.execute(
        """SELECT body,sha FROM evidence WHERE snap=? AND env=?
         AND (ref=? OR target=?)""",
        (scope.snapshot, scope.environment, ref, ref),
    ):
        if digest(body) != sha:
            raise ValueError("damaged certificate")
        cert = CODEC.validate_json(body)
        if cert.environment != scope.environment:
            raise ValueError("wrong environment")
        evidence[cert.ref] = cert
        discovered.extend(cert.premises)
        if cert.target:
            discovered.append(cert.target)
    return discovered


def _rows(db: sqlite3.Connection, scope: Scope, refs: tuple[Ref, ...]) -> dict[Ref, Certificate]:
    visited: set[Ref] = set()
    queue = list(refs)
    evidence: dict[Ref, Certificate] = {}
    while queue:
        ref = queue.pop()
        if ref in visited:
            continue
        visited.add(ref)
        queue.extend(_load_ref_evidence(db, scope, ref, evidence))
    return evidence


def _attempt(db: sqlite3.Connection, scope: Scope, ref: Ref) -> VerificationResult | None:
    row = db.execute(
        "SELECT body FROM attempts WHERE snap=? AND env=? AND ref=? ORDER BY rowid DESC LIMIT 1",
        (scope.snapshot, scope.environment, ref),
    ).fetchone()
    return RESULT.validate_json(row[0]) if row else None


def _evaluate_requested(
    db: sqlite3.Connection,
    scope: Scope,
    requested: tuple[Ref, ...],
    rows: dict[Ref, Certificate],
) -> dict[Ref, VerificationResult]:
    results: dict[Ref, VerificationResult] = {}
    for ref in requested:
        if ref in rows:
            results[ref] = replace(evaluate(ref, rows.values()), search_complete=False)
        elif (attempt := _attempt(db, scope, ref)) and attempt.status.value in (
            "unverifiable",
            "failed",
        ):
            results[ref] = attempt
    return results


def _read_open_batch(
    db: sqlite3.Connection, requested: tuple[Ref, ...], scope: Scope | None
) -> Batch:
    db.execute("BEGIN")
    if db.execute("PRAGMA user_version").fetchone()[0] != 3:
        return Batch(scope, {}, "incompatible cache")
    resolved = scope
    if resolved is None:
        active = db.execute("SELECT snap,env FROM current_scope").fetchone()
        if not active:
            return Batch(None, {})
        resolved = Scope(*active)
    rows = _rows(db, resolved, requested)
    return Batch(resolved, _evaluate_requested(db, resolved, requested, rows))


def read(directory: Path, refs: Iterable[Ref], scope: Scope | None = None) -> Batch:
    """Missing rows are pending. Incompatible or unreadable stores have a batch error."""
    path = directory / FILE
    requested = tuple(dict.fromkeys(refs))
    if not path.exists():
        return Batch(scope, {})
    try:
        with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
            return _read_open_batch(db, requested, scope)
    except (sqlite3.Error, OSError, ValueError, TypeError):
        return Batch(scope, {}, "unavailable or damaged cache")
