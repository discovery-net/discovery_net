"""Ephemeral ``0o700`` workspace staging, ``O_NOFOLLOW`` I/O, and checker JSON codecs.

Provides ``_Workspace`` (isolated per-check temp directory with read-only trees
and guaranteed write-bit restoration on exit), ``O_NOFOLLOW`` regular-file
readers with magic/size bounds, streaming ``type_repr`` hashing, and strict
request/response codecs for ``_discovery_verify.lean``.
"""

import contextlib
import hashlib
import json
import os
import shutil
import stat
import tempfile
from dataclasses import dataclass
from pathlib import Path
from types import TracebackType
from typing import Final, Self

from ..budget import Budget
from ..models import Incomplete, Rejected
from ._bundle import MIN_OLEAN_BYTES, OLEAN_MAGIC, ArtifactRole, ProofMode

_STREAM_CHUNK_BYTES: Final[int] = 64 * 1024
_MAX_CHECKER_RESPONSE_BYTES: Final[int] = 1 * 1024 * 1024
_MAX_TYPE_REPR_BYTES: Final[int] = 64 * 1024 * 1024
_O_NOFOLLOW: Final[int] = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK: Final[int] = getattr(os, "O_NONBLOCK", 0)
_MAX_JSON_INT_DIGITS: Final[int] = 20

_REJECTED_CODES: Final[frozenset[str]] = frozenset(
    {
        "invalid_module",
        "forbidden_extension",
        "disallowed_import",
        "unsafe_constant",
        "partial_constant",
        "opaque_or_quot",
        "duplicate_constant",
        "conflicting_module",
        "kernel_replay_failed",
        "unknown_constant",
        "sorry_detected",
        "disallowed_axiom",
        "unexpected_axiom_declaration",
        "declaration_not_found",
        "invalid_declaration_kind",
        "unresolved_metavariables",
        "not_a_prop",
        "universe_mismatch",
        "type_mismatch",
        "kernel_check_failed",
    }
)


class _UntrustedFileError(Exception):
    """Raised when reading an untrusted output violates safety, magic, or size caps."""

    __slots__ = ("cause", "is_limit")

    def __init__(self, cause: str, *, is_limit: bool) -> None:
        self.cause = cause
        self.is_limit = is_limit
        super().__init__(cause)


@dataclass(frozen=True, slots=True)
class _CheckerAccepted:
    """Marker indicating the trusted Lean kernel checker returned ``ok: true``."""


@dataclass(frozen=True, slots=True)
class _TargetClosure:
    """Staged dependency and self ``.olean`` entries for a proof/refutation target."""

    dep_oleans: tuple[tuple[str, Path], ...]
    self_oleans: tuple[tuple[str, Path], ...]
    declaration: str


@dataclass(frozen=True, slots=True)
class _StagedClosure:
    """Validated and staged upstream closure for one artifact check."""

    dep_oleans: tuple[tuple[str, Path], ...]
    allowed_assumptions: tuple[str, ...]
    dep_instances: tuple[str, ...]
    assumption_instances: tuple[str, ...]
    target: _TargetClosure | None


@dataclass(frozen=True, slots=True)
class _CheckerIO:
    """Filesystem output and search paths passed to the Lean kernel checker."""

    response_path: Path
    type_repr_path: Path
    sealed_out_path: Path | None
    verified_olean_dirs: tuple[Path, ...]


@dataclass(frozen=True, slots=True)
class _CheckerRequestSpec:
    """Typed parameters for building a Lean kernel checker JSON request."""

    role: ArtifactRole
    mode: ProofMode | None
    sysroot: Path
    closure: _StagedClosure
    self_oleans: tuple[tuple[str, Path], ...]
    entrypoint_module: str
    declaration: str | None
    io: _CheckerIO
    max_heartbeats: int
    max_rec_depth: int


def _mkdir_0700(path: Path) -> None:
    if path.exists():
        return
    missing: list[Path] = []
    cur = path
    while not cur.exists():
        missing.append(cur)
        if cur.parent == cur:
            break
        cur = cur.parent
    for part in reversed(missing):
        part.mkdir(mode=0o700, exist_ok=True)
        os.chmod(part, 0o700)


def write_new_file(path: Path, data: bytes | memoryview) -> None:
    """Writes ``data`` to a brand-new ``0o600`` regular file using ``O_EXCL | O_NOFOLLOW``."""
    _mkdir_0700(path.parent)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW, 0o600)
    try:
        view = memoryview(data)
        written = 0
        while written < len(view):
            written += os.write(fd, view[written:])
    finally:
        os.close(fd)


def _chmod_if_not_symlink(target: Path, mode: int) -> None:
    if target.is_symlink():
        return
    with contextlib.suppress(OSError):
        os.chmod(target, mode)


def _chmod_readonly_files(base: Path, filenames: list[str], preserve_executable: bool) -> None:
    for name in filenames:
        fpath = base / name
        if fpath.is_symlink():
            continue
        mode = 0o555 if preserve_executable and (fpath.stat().st_mode & 0o111) else 0o444
        os.chmod(fpath, mode)


def set_tree_readonly(root: Path, *, preserve_executable: bool = False) -> None:
    """Makes all regular files and directories under ``root`` read-only without following links."""
    if not root.exists():
        return
    for dirpath, _dirnames, filenames in os.walk(root, topdown=False, followlinks=False):
        base = Path(dirpath)
        _chmod_readonly_files(base, filenames, preserve_executable)
        os.chmod(base, 0o555)


def set_tree_writable(root: Path) -> None:
    """Restores owner write bits across ``root`` so ``rmtree`` succeeds cleanly."""
    if not root.exists():
        return
    with contextlib.suppress(OSError):
        os.chmod(root, 0o700)
    for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        base = Path(dirpath)
        with contextlib.suppress(OSError):
            os.chmod(base, 0o700)
        for name in dirnames:
            _chmod_if_not_symlink(base / name, 0o700)
        for name in filenames:
            _chmod_if_not_symlink(base / name, 0o600)


def _open_regular_nofollow(path: Path, root_dir: Path) -> tuple[int, int]:
    try:
        fd = os.open(path, os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK)
    except OSError as err:
        raise _UntrustedFileError("invalid_module", is_limit=False) from err
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or not path.resolve().is_relative_to(root_dir.resolve()):
            raise _UntrustedFileError("invalid_module", is_limit=False)
    except BaseException:
        os.close(fd)
        raise
    return fd, st.st_size


def _read_fd_chunks(fd: int, max_bytes: int, budget: Budget) -> bytearray:
    buf = bytearray()
    while True:
        budget.charge(1)
        chunk = os.read(fd, _STREAM_CHUNK_BYTES)
        if not chunk:
            return buf
        if len(buf) + len(chunk) > max_bytes:
            raise _UntrustedFileError("olean_size_limit", is_limit=True)
        buf.extend(chunk)


def read_untrusted_file_nofollow(
    path: Path,
    *,
    root_dir: Path,
    max_bytes: int,
    budget: Budget,
    require_olean_magic: bool = False,
) -> bytes:
    """Reads a regular file under ``root_dir`` via ``O_NOFOLLOW`` with hard size and magic caps."""
    budget.check()
    fd, st_size = _open_regular_nofollow(path, root_dir)
    try:
        if st_size > max_bytes:
            raise _UntrustedFileError("olean_size_limit", is_limit=True)
        with budget.reserve(st_size):
            buf = _read_fd_chunks(fd, max_bytes, budget)
        if require_olean_magic and (len(buf) < MIN_OLEAN_BYTES or buf[:5] != OLEAN_MAGIC):
            raise _UntrustedFileError("invalid_module", is_limit=False)
        return bytes(buf)
    finally:
        os.close(fd)


def _hash_fd_chunks(fd: int, prefix: bytes, budget: Budget) -> bytes:
    hasher = hashlib.sha256(prefix)
    total = 0
    while True:
        budget.charge(1)
        chunk = os.read(fd, _STREAM_CHUNK_BYTES)
        if not chunk:
            return hasher.digest()
        total += len(chunk)
        if total > _MAX_TYPE_REPR_BYTES:
            raise _UntrustedFileError("output_limit", is_limit=True)
        hasher.update(chunk)


def stream_type_repr_digest(path: Path, *, root_dir: Path, prefix: bytes, budget: Budget) -> bytes:
    """Streams ``type_repr`` output through SHA-256 via ``O_NOFOLLOW`` without full buffering."""
    budget.check()
    fd, st_size = _open_regular_nofollow(path, root_dir)
    try:
        if st_size > _MAX_TYPE_REPR_BYTES:
            raise _UntrustedFileError("output_limit", is_limit=True)
        return _hash_fd_chunks(fd, prefix, budget)
    finally:
        os.close(fd)


class _Workspace:
    """Context manager owning an isolated ``0o700`` directory tree for one check."""

    __slots__ = (
        "_base_dir",
        "checker_work",
        "out",
        "ro_deps",
        "ro_self",
        "ro_src",
        "root",
        "sealed_staging",
        "target_deps",
        "target_self",
    )

    def __init__(self, base_dir: Path | None = None) -> None:
        self._base_dir = base_dir
        self.root = Path()
        self.ro_src = Path()
        self.ro_deps = Path()
        self.ro_self = Path()
        self.out = Path()
        self.target_deps = Path()
        self.target_self = Path()
        self.sealed_staging = Path()
        self.checker_work = Path()

    @property
    def home(self) -> Path:
        return self.root / "home"

    @property
    def tmp(self) -> Path:
        return self.root / "tmp"

    def __enter__(self) -> Self:
        raw = tempfile.mkdtemp(
            prefix="dn_v2_ws_",
            dir=str(self._base_dir) if self._base_dir is not None else None,
        )
        root = Path(raw).resolve()
        os.chmod(root, 0o700)
        self.root = root
        self.ro_src = root / "ro_src"
        self.ro_deps = root / "ro_deps"
        self.ro_self = root / "ro_self"
        self.out = root / "out"
        self.target_deps = root / "target_deps"
        self.target_self = root / "target_self"
        self.sealed_staging = root / "sealed_staging"
        self.checker_work = root / "checker_work"
        for sub in (
            self.ro_src,
            self.ro_deps,
            self.ro_self,
            self.out,
            self.target_deps,
            self.target_self,
            self.sealed_staging,
            self.checker_work,
            self.home,
            self.tmp,
        ):
            sub.mkdir(mode=0o700)
            os.chmod(sub, 0o700)
        return self

    def __exit__(
        self,
        _exc_type: type[BaseException] | None,
        _exc_val: BaseException | None,
        _exc_tb: TracebackType | None,
    ) -> None:
        if self.root != Path():
            set_tree_writable(self.root)
            shutil.rmtree(self.root, ignore_errors=True)


def _olean_json(entries: tuple[tuple[str, Path], ...]) -> list[dict[str, str]]:
    return [{"module": mod, "path": str(path)} for mod, path in entries]


def _statement_fields(spec: _CheckerRequestSpec) -> dict[str, object]:
    helpers = tuple(item for item in spec.self_oleans if item[0] != spec.entrypoint_module)
    entry = next(item for item in spec.self_oleans if item[0] == spec.entrypoint_module)
    return {
        "command": "verify_and_seal_statement",
        "statement_kind": spec.role,
        "helper_oleans": _olean_json(helpers),
        "entrypoint_olean": {"module": entry[0], "path": str(entry[1])},
        "declaration": spec.declaration or "",
        "sealed_out_path": str(spec.io.sealed_out_path),
        "verified_olean_dirs": [str(p) for p in spec.io.verified_olean_dirs],
    }


def _proof_fields(spec: _CheckerRequestSpec) -> dict[str, object]:
    fields: dict[str, object] = {
        "command": "verify_proof",
        "self_oleans": _olean_json(spec.self_oleans),
        "entrypoint_module": spec.entrypoint_module,
        "declaration": spec.declaration or "",
        "mode": spec.mode or "standalone",
    }
    if spec.closure.target is not None:
        fields["target"] = {
            "dep_oleans": _olean_json(spec.closure.target.dep_oleans),
            "self_oleans": _olean_json(spec.closure.target.self_oleans),
            "declaration": spec.closure.target.declaration,
        }
    return fields


def build_checker_request(spec: _CheckerRequestSpec) -> dict[str, object]:
    """Builds the canonical JSON request payload for ``_discovery_verify.lean``."""
    base: dict[str, object] = {
        "sysroot": str(spec.sysroot),
        "dep_oleans": _olean_json(spec.closure.dep_oleans),
        "allowed_assumptions": list(spec.closure.allowed_assumptions),
        "response_path": str(spec.io.response_path),
        "type_repr_out_path": str(spec.io.type_repr_path),
        "max_heartbeats": spec.max_heartbeats,
        "max_rec_depth": spec.max_rec_depth,
        "mathlib": False,
    }
    if spec.role == "definition":
        base["command"] = "verify_context"
        base["self_oleans"] = _olean_json(spec.self_oleans)
        return base
    extra = _statement_fields(spec) if spec.role in {"claim", "axiom"} else _proof_fields(spec)
    base.update(extra)
    return base


def _parse_bounded_response_int(token: str) -> int:
    if len(token) > _MAX_JSON_INT_DIGITS:
        raise ValueError("integer literal too large")
    return int(token)


def parse_checker_response(
    response_path: Path, *, root_dir: Path, budget: Budget
) -> _CheckerAccepted | Rejected | Incomplete:
    """Reads and strictly validates the Lean kernel checker response JSON file."""
    try:
        raw_bytes = read_untrusted_file_nofollow(
            response_path, root_dir=root_dir, max_bytes=_MAX_CHECKER_RESPONSE_BYTES, budget=budget
        )
    except _UntrustedFileError as err:
        return Incomplete("output_limit" if err.is_limit else "malformed_checker_response")
    try:
        parsed: object = json.loads(
            raw_bytes.decode("utf-8"), parse_int=_parse_bounded_response_int
        )
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError):
        return Incomplete("malformed_checker_response")
    if not isinstance(parsed, dict) or not isinstance(parsed.get("ok"), bool):
        return Incomplete("malformed_checker_response")
    if parsed["ok"]:
        return _CheckerAccepted()
    code = parsed.get("code")
    if code == "invalid_request":
        return Incomplete("checker_protocol_error")
    if isinstance(code, str) and code in _REJECTED_CODES:
        return Rejected(code)
    return Incomplete("malformed_checker_response")
