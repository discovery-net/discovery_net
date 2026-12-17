"""Cache keys, trusted build reuse and per-artifact ownership."""

from __future__ import annotations

import hashlib
import json
import platform
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING

from discovery_net.wire import encode_payload

from .._checker_source import load_checker_lean_source
from ..artifacts import _file_sha256, _VerifiedNode
from ..closure import Input
from ..compiler import _order_artifact_lean_files, _path_to_module
from ..local import Inputs, Session
from ..lookup import ContributionLookup
from .blobs import digest
from .certificates import Store

if TYPE_CHECKING:
    from .._mathlib import MathlibInstallation


def fingerprint(version: str, lib: Path, exe: str, mathlib: MathlibInstallation | None) -> str:
    """Fingerprint trusted, operator-provisioned installations once per verifier."""
    h = hashlib.sha256()
    for x in (
        "v3|-j1|autoImplicit=false|relaxedAutoImplicit=false|native-O1",
        version,
        platform.system(),
        platform.machine(),
        str(lib),
        _file_sha256(Path(exe)),
        load_checker_lean_source(),
    ):
        h.update(x.encode() + b"\0")
    if mathlib:
        for path in mathlib.libraries:
            h.update(str(path).encode())
            for p in sorted(path.rglob("*.olean*")):
                if p.is_file():
                    h.update(str(p.relative_to(path)).encode() + _file_sha256(p).encode())
    return h.hexdigest()


def checker(
    store: Store, key: str, root: Path, end: float, build: Callable[[], Path | None]
) -> Path | None:
    """Restore a private executable only from a trusted operator-owned cache."""
    with store.owner(key, end):
        with store.connection() as db:
            row = db.execute("SELECT sha,body FROM builds WHERE id=?", (key,)).fetchone()
        if row and digest(row[1]) == row[0]:
            dest = root / "checker"
            dest.write_bytes(row[1])
            dest.chmod(0o700)
            return dest
        path = build()
        if path and path.stat().st_size <= 32 << 20:
            data = path.read_bytes()
            with store.connection() as db:
                db.execute(
                    "INSERT OR REPLACE INTO builds VALUES (?,?,?)", (key, digest(data), data)
                )
                db.execute(
                    "DELETE FROM builds WHERE rowid NOT IN "
                    "(SELECT rowid FROM builds ORDER BY rowid DESC LIMIT 2)"
                )
        return path


def snapshot(lookup: ContributionLookup, guard: Callable[[], None]) -> str:
    if token := getattr(lookup, "snapshot_key", None):
        return str(token)
    h = hashlib.sha256()
    for ref, item in sorted(lookup.all_contributions(), key=lambda x: x[0]):
        guard()
        h.update(ref.encode() + b"\0" + hashlib.sha256(encode_payload(item)[1]).digest())
    return h.hexdigest()


def cached(
    store: Store,
    session: Session,
    node: Input,
    inputs: Inputs,
    compile_one: Callable[[], _VerifiedNode],
    leaf: bool,
    cap: int,
) -> _VerifiedNode:
    parents = [session.keys[r] for r in node.parents]
    key = digest(
        json.dumps(
            [session.environment, node.ref, digest(encode_payload(node.item)[1]), parents]
        ).encode()
    )
    session.keys[node.ref] = key
    paths = _order_artifact_lean_files(
        lean_files=tuple(f for f in node.item.files if f.path.endswith(".lean")),
        entrypoint=node.spec.entrypoint,
    )
    modules = tuple(map(_path_to_module, paths))
    with store.owner(key, session.deadline):
        result = store.load(key, session.root / "trusted_oleans", modules, inputs, cap)
        if result:
            return result
        result = compile_one()
        session.record(node.ref, result)
        store.save(key, result, session.evidence[node.ref], leaf)
        return result
