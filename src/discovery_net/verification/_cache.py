# Hardened persistent local cache for Lean certificates, `.olean` blobs, and compiled checkers.

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import shutil
import sqlite3
import time
import types
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final, final

from discovery_net.knowledge_graph import ArtifactRef, ContributionKind, LeanRole
from discovery_net.verification._certificates import LocalArtifactCertificate, LocalStatus
from discovery_net.verification._mathlib import MATHLIB_REVISIONS, MathlibInstallation
from discovery_net.verification._process_limits import (
    FailureKind,
    OleanSizeLimitError,
    stream_file_sha256,
)

_fcntl: types.ModuleType | None
try:
    import fcntl as _fcntl_module
except ImportError:  # pragma: no cover - Windows
    _fcntl = None
else:
    _fcntl = _fcntl_module

CACHE_SCHEMA_VERSION: Final = "v1"
DEFAULT_MAX_BLOB_STORE_BYTES: Final = 2 * 1024 * 1024 * 1024
_PROBATIONARY_RATIO: Final = 0.25

CACHEABLE_NEGATIVE_FAILURE_KINDS: Final = frozenset(
    {
        FailureKind.TIMEOUT,
        FailureKind.OOM_KILL,
        FailureKind.OUTPUT_LIMIT,
        FailureKind.FILE_SIZE_LIMIT,
        FailureKind.OLEAN_SIZE_LIMIT,
        FailureKind.CLOSURE_LIMIT,
    }
)


@dataclass(frozen=True, slots=True)
class CachedOleanFile:
    """Serializable manifest entry for one cached `.olean` + optional sidecars."""

    module: str
    sha256: str
    size_bytes: int
    sidecars: tuple[tuple[str, str, int], ...] = ()

    def to_dict(self) -> dict[str, object]:
        return {
            "module": self.module,
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
            "sidecars": [
                {"suffix": suffix, "sha256": digest, "size_bytes": size}
                for suffix, digest, size in self.sidecars
            ],
        }

    @staticmethod
    def from_dict(data: dict[str, object]) -> CachedOleanFile:
        raw_sidecars = data.get("sidecars")
        sidecars: list[tuple[str, str, int]] = []
        if isinstance(raw_sidecars, list):
            for item in raw_sidecars:
                if isinstance(item, dict):
                    sidecars.append(
                        (
                            str(item["suffix"]),
                            str(item["sha256"]),
                            int(str(item["size_bytes"])),
                        )
                    )
        return CachedOleanFile(
            module=str(data["module"]),
            sha256=str(data["sha256"]),
            size_bytes=int(str(data["size_bytes"])),
            sidecars=tuple(sidecars),
        )


@dataclass(frozen=True, slots=True)
class CachedArtifactRecord:
    """Certificate metadata plus optional `.olean` manifests stored in SQLite."""

    certificate: LocalArtifactCertificate
    self_oleans: tuple[CachedOleanFile, ...]
    sealed_entrypoint_olean: CachedOleanFile | None


def mathlib_env_fingerprint(
    lean_version: str,
    mathlib: MathlibInstallation | None,
) -> str:
    """Hash Mathlib revision plus present library directories/roots to avoid partial-cache drift."""
    if mathlib is None:
        return "no-mathlib"
    payload = {
        "revision": MATHLIB_REVISIONS.get(lean_version, ""),
        "roots": sorted(mathlib.reserved_roots),
        "library_names": sorted(lib.parent.parent.parent.name for lib in mathlib.libraries),
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def compute_env_key(
    *,
    artifact_ref: ArtifactRef,
    lean_version: str,
    lean_cli_flags: tuple[str, ...],
    mathlib_fingerprint: str,
    checker_source_sha256: str,
    upstream_env_keys: tuple[str, ...],
) -> str:
    """Return a deterministic content-addressed key for one artifact's local check."""
    payload = {
        "schema": CACHE_SCHEMA_VERSION,
        "artifact_ref": str(artifact_ref),
        "lean_version": lean_version,
        "lean_cli_flags": list(lean_cli_flags),
        "mathlib_fingerprint": mathlib_fingerprint,
        "checker_source_sha256": checker_source_sha256,
        "upstream_env_keys": sorted(upstream_env_keys),
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def compute_resource_policy_hash(
    *,
    timeout_seconds: float,
    memory_max_bytes: int,
    max_output_bytes: int,
    max_olean_bytes: int,
    max_artifact_olean_bytes: int,
    max_closure_nodes: int,
    max_closure_olean_bytes: int,
    checker_max_heartbeats: int,
) -> str:
    """Hash operator-tunable resource limits for budget-scoped negative caching."""
    payload = {
        "timeout_seconds": round(float(timeout_seconds), 6),
        "memory_max_bytes": memory_max_bytes,
        "max_output_bytes": max_output_bytes,
        "max_olean_bytes": max_olean_bytes,
        "max_artifact_olean_bytes": max_artifact_olean_bytes,
        "max_closure_nodes": max_closure_nodes,
        "max_closure_olean_bytes": max_closure_olean_bytes,
        "checker_max_heartbeats": checker_max_heartbeats,
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def compute_checker_cache_key(
    *,
    lean_version: str,
    checker_source_sha256: str,
    checker_runner_sha256: str,
    build_mode: str,
) -> str:
    payload = {
        "schema": CACHE_SCHEMA_VERSION,
        "lean_version": lean_version,
        "checker_source_sha256": checker_source_sha256,
        "checker_runner_sha256": checker_runner_sha256,
        "build_mode": build_mode,
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


@final
class PersistentVerificationCache:
    """Durable local cache separating SQLite certificate rows from SLRU `.olean` blobs."""

    __slots__ = (
        "_blobs_dir",
        "_checkers_dir",
        "_db_path",
        "_locks_dir",
        "_max_blob_store_bytes",
        "_root_dir",
    )

    def __init__(
        self,
        root_dir: Path,
        *,
        max_blob_store_bytes: int = DEFAULT_MAX_BLOB_STORE_BYTES,
    ) -> None:
        if (
            isinstance(max_blob_store_bytes, bool)
            or not isinstance(max_blob_store_bytes, int)
            or max_blob_store_bytes <= 0
        ):
            raise ValueError("max_blob_store_bytes must be a positive integer")
        self._root_dir = root_dir.resolve()
        self._blobs_dir = self._root_dir / "blobs" / "sha256"
        self._checkers_dir = self._root_dir / "checkers"
        self._locks_dir = self._root_dir / "locks"
        self._db_path = self._root_dir / "certs.sqlite3"
        self._max_blob_store_bytes = max_blob_store_bytes

        self._blobs_dir.mkdir(parents=True, exist_ok=True)
        self._checkers_dir.mkdir(parents=True, exist_ok=True)
        self._locks_dir.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @property
    def root_dir(self) -> Path:
        return self._root_dir

    @property
    def db_path(self) -> Path:
        return self._db_path

    @contextlib.contextmanager
    def single_flight_lock(self, key: str) -> Iterator[None]:
        """Acquire an inter-process `flock` for `key` to avoid duplicate work."""
        safe = "".join(ch for ch in key if ch.isalnum())[:64] or "default"
        lock_path = self._locks_dir / f"{safe}.lock"
        with lock_path.open("a+b") as handle:
            if _fcntl is not None:
                _fcntl.flock(handle.fileno(), _fcntl.LOCK_EX)
            try:
                yield
            finally:
                if _fcntl is not None:
                    with contextlib.suppress(OSError):
                        _fcntl.flock(handle.fileno(), _fcntl.LOCK_UN)

    def checker_dir_for(self, checker_key: str) -> Path:
        return self._checkers_dir / checker_key

    def blob_path(self, sha256: str) -> Path:
        return self._blobs_dir / sha256[:2] / sha256

    def put_blob(self, src_path: Path, *, sha256: str, size_bytes: int, pinned: bool) -> Path:
        """Atomically persist a read-only (`0o444`) `.olean` blob and enforce SLRU quota."""
        dest = self.blob_path(sha256)
        dest.parent.mkdir(parents=True, exist_ok=True)
        if not dest.is_file():
            tmp_path = dest.with_name(f".{sha256}.tmp.{os.getpid()}")
            try:
                with src_path.open("rb") as reader, tmp_path.open("wb") as writer:
                    shutil.copyfileobj(reader, writer, length=64 * 1024)
                    writer.flush()
                    os.fsync(writer.fileno())
                os.chmod(tmp_path, 0o444)
                os.replace(tmp_path, dest)
            except Exception:
                with contextlib.suppress(OSError):
                    tmp_path.unlink(missing_ok=True)
                raise

        now = time.time()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT segment, pinned FROM blobs WHERE sha256 = ?",
                (sha256,),
            ).fetchone()
            if row is None:
                segment = "protected" if pinned else "probationary"
                conn.execute(
                    "INSERT INTO blobs(sha256, size_bytes, segment, last_access, pinned) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (sha256, size_bytes, segment, now, 1 if pinned else 0),
                )
            else:
                new_pinned = 1 if (pinned or bool(row[1])) else 0
                new_segment = "protected" if new_pinned else str(row[0])
                conn.execute(
                    "UPDATE blobs SET last_access = ?, segment = ?, pinned = ? WHERE sha256 = ?",
                    (now, new_segment, new_pinned, sha256),
                )
            self._evict_slru_locked(conn)
            conn.commit()
        return dest

    def get_verified_blob(self, sha256: str, *, max_bytes: int | None = None) -> Path | None:
        """Return blob path after SHA-256 verification and SLRU promotion, or None on miss."""
        path = self.blob_path(sha256)
        if not path.is_file() or path.is_symlink():
            return None
        try:
            actual_sha256, _ = stream_file_sha256(path, max_bytes=max_bytes)
        except (OSError, OleanSizeLimitError):
            return None
        if actual_sha256 != sha256:
            # Corrupted blob: quarantine/delete and force clean recompilation.
            with contextlib.suppress(OSError):
                os.chmod(path, 0o644)
                path.unlink(missing_ok=True)
            with self._connect() as conn:
                conn.execute("DELETE FROM blobs WHERE sha256 = ?", (sha256,))
                conn.commit()
            return None

        # Promote from probationary -> protected on cache hit.
        now = time.time()
        with self._connect() as conn:
            conn.execute(
                "UPDATE blobs SET segment = 'protected', last_access = ? WHERE sha256 = ?",
                (now, sha256),
            )
            self._evict_slru_locked(conn)
            conn.commit()
        return path

    def put_certificate(
        self,
        *,
        env_key: str,
        certificate: LocalArtifactCertificate,
        self_oleans: tuple[CachedOleanFile, ...] = (),
        sealed_entrypoint_olean: CachedOleanFile | None = None,
    ) -> None:
        """Persist a deterministic positive (`LOCALLY_VALID`) or semantic `FAILED` certificate."""
        now = time.time()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO certificates(
                    env_key, artifact_ref, local_status, contribution_kind, role, declaration,
                    target, axioms_json, transitive_assumptions_json,
                    olean_manifest_json, sealed_manifest_json, reason, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    env_key,
                    str(certificate.artifact_ref),
                    str(certificate.local_status),
                    str(certificate.contribution_kind) if certificate.contribution_kind else None,
                    str(certificate.role) if certificate.role else None,
                    certificate.declaration,
                    str(certificate.target) if certificate.target else None,
                    json.dumps(list(certificate.axioms)),
                    json.dumps([str(ref) for ref in certificate.transitive_assumptions]),
                    json.dumps([entry.to_dict() for entry in self_oleans]),
                    (
                        json.dumps(sealed_entrypoint_olean.to_dict())
                        if sealed_entrypoint_olean is not None
                        else None
                    ),
                    certificate.reason,
                    now,
                ),
            )
            conn.commit()

    def get_certificate(self, env_key: str) -> CachedArtifactRecord | None:
        """Look up a cached certificate by exact `env_key`."""
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT artifact_ref, local_status, contribution_kind, role, declaration, target,
                       axioms_json, transitive_assumptions_json,
                       olean_manifest_json, sealed_manifest_json, reason
                FROM certificates WHERE env_key = ?
                """,
                (env_key,),
            ).fetchone()
        if row is None:
            return None
        return _decode_certificate_row(env_key, row)

    def put_negative(
        self,
        *,
        env_key: str,
        resource_policy_hash: str,
        artifact_ref: ArtifactRef,
        contribution_kind: ContributionKind | None,
        role: LeanRole | None,
        declaration: str | None,
        target: ArtifactRef | None,
        failure_kind: FailureKind,
        reason: str,
    ) -> None:
        """Cache an artifact's resource-budget failure scoped to `resource_policy_hash`."""
        if failure_kind not in CACHEABLE_NEGATIVE_FAILURE_KINDS:
            return
        now = time.time()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO negative_cache(
                    env_key, resource_policy_hash, artifact_ref, contribution_kind,
                    role, declaration, target, failure_kind, reason, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    env_key,
                    resource_policy_hash,
                    str(artifact_ref),
                    str(contribution_kind) if contribution_kind else None,
                    str(role) if role else None,
                    declaration,
                    str(target) if target else None,
                    str(failure_kind),
                    reason,
                    now,
                ),
            )
            conn.commit()

    def get_negative(
        self,
        *,
        env_key: str,
        resource_policy_hash: str,
    ) -> LocalArtifactCertificate | None:
        """Look up a cached budget-scoped resource failure for `(env_key, resource_policy_hash)`."""
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT artifact_ref, contribution_kind, role, declaration, target,
                       failure_kind, reason
                FROM negative_cache
                WHERE env_key = ? AND resource_policy_hash = ?
                """,
                (env_key, resource_policy_hash),
            ).fetchone()
        if row is None:
            return None
        return LocalArtifactCertificate(
            artifact_ref=ArtifactRef(str(row[0])),
            local_status=LocalStatus.UNVERIFIABLE,
            contribution_kind=ContributionKind(str(row[1])) if row[1] is not None else None,
            role=LeanRole(str(row[2])) if row[2] is not None else None,
            declaration=str(row[3]) if row[3] is not None else None,
            target=ArtifactRef(str(row[4])) if row[4] is not None else None,
            failure_kind=FailureKind(str(row[5])),
            reason=str(row[6]),
            env_key=env_key,
        )

    def latest_certificates_by_artifact(
        self,
        artifact_refs: Sequence[ArtifactRef] | None = None,
    ) -> dict[ArtifactRef, LocalArtifactCertificate]:
        """Return latest cached positive/failed/negative certificates for read-only views."""
        results: dict[ArtifactRef, LocalArtifactCertificate] = {}
        with self._connect() as conn:
            if artifact_refs is None:
                cert_rows = conn.execute(
                    """
                    SELECT env_key, artifact_ref, local_status, contribution_kind, role,
                           declaration, target, axioms_json, transitive_assumptions_json,
                           olean_manifest_json, sealed_manifest_json, reason
                    FROM certificates
                    ORDER BY created_at ASC
                    """
                ).fetchall()
                neg_rows = conn.execute(
                    """
                    SELECT env_key, artifact_ref, contribution_kind, role, declaration,
                           target, failure_kind, reason
                    FROM negative_cache
                    ORDER BY created_at ASC
                    """
                ).fetchall()
            else:
                if not artifact_refs:
                    return {}
                placeholders = ",".join("?" for _ in artifact_refs)
                params = [str(ref) for ref in artifact_refs]
                cert_rows = conn.execute(
                    f"""
                    SELECT env_key, artifact_ref, local_status, contribution_kind, role,
                           declaration, target, axioms_json, transitive_assumptions_json,
                           olean_manifest_json, sealed_manifest_json, reason
                    FROM certificates
                    WHERE artifact_ref IN ({placeholders})
                    ORDER BY created_at ASC
                    """,
                    params,
                ).fetchall()
                neg_rows = conn.execute(
                    f"""
                    SELECT env_key, artifact_ref, contribution_kind, role, declaration,
                           target, failure_kind, reason
                    FROM negative_cache
                    WHERE artifact_ref IN ({placeholders})
                    ORDER BY created_at ASC
                    """,
                    params,
                ).fetchall()

        for row in neg_rows:
            ref = ArtifactRef(str(row[1]))
            results[ref] = LocalArtifactCertificate(
                artifact_ref=ref,
                local_status=LocalStatus.UNVERIFIABLE,
                contribution_kind=ContributionKind(str(row[2])) if row[2] is not None else None,
                role=LeanRole(str(row[3])) if row[3] is not None else None,
                declaration=str(row[4]) if row[4] is not None else None,
                target=ArtifactRef(str(row[5])) if row[5] is not None else None,
                failure_kind=FailureKind(str(row[6])),
                reason=str(row[7]),
                env_key=str(row[0]),
            )
        # Positive/semantic certificates always override older negative timeouts for the same ref.
        for row in cert_rows:
            record = _decode_certificate_row(str(row[0]), row[1:])
            results[record.certificate.artifact_ref] = record.certificate
        return results

    def blob_store_stats(self) -> tuple[int, int]:
        """Return `(blob_count, total_blob_bytes)` tracked in the SLRU blob store."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT COUNT(*), COALESCE(SUM(size_bytes), 0) FROM blobs"
            ).fetchone()
        assert row is not None
        return int(row[0]), int(row[1])

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self._db_path, timeout=5.0)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA busy_timeout=5000")
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS certificates (
                    env_key TEXT PRIMARY KEY,
                    artifact_ref TEXT NOT NULL,
                    local_status TEXT NOT NULL,
                    contribution_kind TEXT,
                    role TEXT,
                    declaration TEXT,
                    target TEXT,
                    axioms_json TEXT NOT NULL,
                    transitive_assumptions_json TEXT NOT NULL,
                    olean_manifest_json TEXT NOT NULL,
                    sealed_manifest_json TEXT,
                    reason TEXT,
                    created_at REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_certs_artifact_ref
                    ON certificates(artifact_ref);

                CREATE TABLE IF NOT EXISTS negative_cache (
                    env_key TEXT NOT NULL,
                    resource_policy_hash TEXT NOT NULL,
                    artifact_ref TEXT NOT NULL,
                    contribution_kind TEXT,
                    role TEXT,
                    declaration TEXT,
                    target TEXT,
                    failure_kind TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    PRIMARY KEY (env_key, resource_policy_hash)
                );
                CREATE INDEX IF NOT EXISTS idx_neg_artifact_ref
                    ON negative_cache(artifact_ref);

                CREATE TABLE IF NOT EXISTS blobs (
                    sha256 TEXT PRIMARY KEY,
                    size_bytes INTEGER NOT NULL,
                    segment TEXT NOT NULL,
                    last_access REAL NOT NULL,
                    pinned INTEGER NOT NULL DEFAULT 0
                );
                CREATE INDEX IF NOT EXISTS idx_blobs_segment_access
                    ON blobs(segment, last_access);
                """
            )
            conn.commit()

    def _evict_slru_locked(self, conn: sqlite3.Connection) -> None:
        """Enforce 2-segment SLRU (25% probationary / 75% protected) blob budget."""
        protected_cap = int(self._max_blob_store_bytes * (1.0 - _PROBATIONARY_RATIO))

        # Demote oldest protected blobs if protected tier exceeds 75% cap.
        prot_total = int(
            conn.execute(
                "SELECT COALESCE(SUM(size_bytes), 0) FROM blobs WHERE segment = 'protected'"
            ).fetchone()[0]
        )
        if prot_total > protected_cap:
            rows = conn.execute(
                "SELECT sha256, size_bytes FROM blobs "
                "WHERE segment = 'protected' ORDER BY pinned ASC, last_access ASC"
            ).fetchall()
            for sha, size in rows:
                if prot_total <= protected_cap:
                    break
                conn.execute("UPDATE blobs SET segment = 'probationary' WHERE sha256 = ?", (sha,))
                prot_total -= int(size)

        # Evict oldest probationary blobs (then protected if needed) until total <= max cap.
        total = int(conn.execute("SELECT COALESCE(SUM(size_bytes), 0) FROM blobs").fetchone()[0])
        if total <= self._max_blob_store_bytes:
            return
        candidates = conn.execute(
            "SELECT sha256, size_bytes FROM blobs "
            "ORDER BY CASE segment WHEN 'probationary' THEN 0 ELSE 1 END ASC, "
            "pinned ASC, last_access ASC"
        ).fetchall()
        for sha, size in candidates:
            if total <= self._max_blob_store_bytes:
                break
            blob_file = self.blob_path(str(sha))
            with contextlib.suppress(OSError):
                if blob_file.exists():
                    os.chmod(blob_file, 0o644)
                    blob_file.unlink(missing_ok=True)
            conn.execute("DELETE FROM blobs WHERE sha256 = ?", (sha,))
            total -= int(size)


def _decode_certificate_row(
    env_key: str,
    row: tuple[object, ...],
) -> CachedArtifactRecord:
    raw_axioms = json.loads(str(row[6]))
    raw_assumptions = json.loads(str(row[7]))
    raw_oleans = json.loads(str(row[8]))
    raw_sealed = json.loads(str(row[9])) if row[9] is not None else None
    cert = LocalArtifactCertificate(
        artifact_ref=ArtifactRef(str(row[0])),
        local_status=LocalStatus(str(row[1])),
        contribution_kind=ContributionKind(str(row[2])) if row[2] is not None else None,
        role=LeanRole(str(row[3])) if row[3] is not None else None,
        declaration=str(row[4]) if row[4] is not None else None,
        target=ArtifactRef(str(row[5])) if row[5] is not None else None,
        axioms=tuple(str(item) for item in raw_axioms) if isinstance(raw_axioms, list) else (),
        transitive_assumptions=(
            tuple(ArtifactRef(str(item)) for item in raw_assumptions)
            if isinstance(raw_assumptions, list)
            else ()
        ),
        reason=str(row[10]) if row[10] is not None else None,
        env_key=env_key,
    )
    self_oleans = (
        tuple(CachedOleanFile.from_dict(item) for item in raw_oleans if isinstance(item, dict))
        if isinstance(raw_oleans, list)
        else ()
    )
    sealed_olean = CachedOleanFile.from_dict(raw_sealed) if isinstance(raw_sealed, dict) else None
    return CachedArtifactRecord(
        certificate=cert,
        self_oleans=self_oleans,
        sealed_entrypoint_olean=sealed_olean,
    )
