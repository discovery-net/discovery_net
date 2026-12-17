"""Transactional manifests. Private copies outlive eviction of the shared rows."""

import hashlib
import json
import sqlite3
from collections.abc import Sequence
from pathlib import Path

from ..artifacts import _OleanEntry, _VerifiedNode
from ..certificates import Certificate


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _manifest(files: Sequence[tuple[str, str]]) -> str:
    return digest(json.dumps(sorted(files)).encode())


def _paths(node: _VerifiedNode) -> list[tuple[str, Path, str]]:
    files = []
    for e in node.self_oleans:
        name = e.module.replace(".", "/") + ".olean"
        files.append((name, e.path, e.sha256))
        files.extend((name + s, path, d) for s, path, d in e.sidecars)
    if seal := node.sealed_entrypoint_olean:
        files.append(("@sealed.olean", seal.path, seal.sha256))
    return files


def save(db: sqlite3.Connection, key: str, node: _VerifiedNode) -> str:
    paths = _paths(node)
    db.execute("DELETE FROM files WHERE id=?", (key,))
    for name, path, sha in paths:
        data = path.read_bytes()
        if digest(data) != sha:
            raise OSError("changed compiled module")
        db.execute("INSERT OR REPLACE INTO blobs VALUES (?,?)", (sha, data))
        db.execute("INSERT INTO files VALUES (?,?,?)", (key, name, sha))
    return _manifest([(name, d) for name, _, d in paths])


def restore(
    db: sqlite3.Connection, key: str, manifest: str, root: Path, modules: tuple[str, ...], cap: int
) -> dict[str, str] | None:
    names = {m.replace(".", "/") + ".olean" for m in modules}
    allowed = {n + s for n in names for s in ("", ".server", ".private")} | {"@sealed.olean"}
    entries = db.execute("SELECT path,digest FROM files WHERE id=?", (key,)).fetchall()
    if _manifest(entries) != manifest or not names <= dict(entries).keys() <= allowed:
        return None
    for name, sha in entries:
        row = db.execute(
            "SELECT body FROM blobs WHERE digest=? AND length(body)<=?", (sha, cap)
        ).fetchone()
        if not row or digest(row[0]) != sha:
            return None
        cap -= len(row[0])
        path = root / name
        if not path.resolve().is_relative_to(root):
            return None
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(row[0])
    return dict(entries)


def reconstruct(
    cert: Certificate,
    root: Path,
    files: dict[str, str],
    modules: tuple[str, ...],
    deps: tuple[_OleanEntry, ...],
    names: frozenset[str],
) -> _VerifiedNode | None:
    own = []
    for module in modules:
        name = module.replace(".", "/") + ".olean"
        side = tuple(
            (s, root / (name + s), files[name + s])
            for s in (".server", ".private")
            if name + s in files
        )
        own.append(_OleanEntry(module, root / name, files[name], side))
    sealed = None
    if "@sealed.olean" in files:
        sealed = _OleanEntry(modules[-1], root / "@sealed.olean", files["@sealed.olean"])
    if (cert.role.value == "statement") != bool(sealed):
        return None
    return _VerifiedNode(
        cert.role, cert.declaration, tuple(own), deps, sealed, cert.axioms, cert.premises, names
    )


def trim(db: sqlite3.Connection, limit: int, records: int) -> None:
    """Drop oldest bundles and orphan blobs. SQLite reuses free pages."""
    db.execute(
        "DELETE FROM bundles WHERE rowid IN "
        "(SELECT rowid FROM bundles ORDER BY rowid DESC LIMIT -1 OFFSET ?)",
        (records,),
    )
    db.execute("DELETE FROM files WHERE id NOT IN (SELECT id FROM bundles)")
    _sweep(db)
    while db.execute("SELECT coalesce(sum(length(body)),0) FROM blobs").fetchone()[0] > limit:
        key = db.execute("SELECT id FROM bundles ORDER BY leaf DESC,rowid LIMIT 1").fetchone()[0]
        db.execute("DELETE FROM bundles WHERE id=?", (key,))
        db.execute("DELETE FROM files WHERE id=?", (key,))
        _sweep(db)


def _sweep(db: sqlite3.Connection) -> None:
    db.execute("DELETE FROM blobs WHERE digest NOT IN (SELECT digest FROM files)")
