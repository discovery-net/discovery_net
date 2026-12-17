"""Staging and integrity checks for compiled Lean modules."""

from __future__ import annotations

import hashlib
import os
import shutil
import stat
from dataclasses import dataclass
from pathlib import Path

from discovery_net.knowledge_graph import (
    ArtifactRef,
    LeanRole,
)

from .certificates import FailureKind, _UnverifiableError, _VerificationFailure


@dataclass(frozen=True, slots=True)
class _OleanEntry:
    module: str
    path: Path
    sha256: str
    sidecars: tuple[tuple[str, Path, str], ...] = ()

    def to_json(self) -> dict[str, str]:
        return {"module": self.module, "path": str(self.path)}


@dataclass(frozen=True, slots=True)
class _VerifiedNode:
    role: LeanRole
    declaration: str | None
    self_oleans: tuple[_OleanEntry, ...]
    dep_oleans: tuple[_OleanEntry, ...]
    sealed_entrypoint_olean: _OleanEntry | None
    axioms: tuple[str, ...]
    transitive_assumptions: tuple[ArtifactRef, ...]
    assumption_decl_names: frozenset[str]


def _file_sha256(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _verify_olean_digests(entries: list[_OleanEntry]) -> None:
    seen: set[Path] = set()
    for entry in entries:
        if entry.path in seen:
            continue
        seen.add(entry.path)
        if not entry.path.is_file() or _file_sha256(entry.path) != entry.sha256:
            raise _VerificationFailure(
                f"integrity check failed for compiled module '{entry.module}'"
            )
        for suffix, sidecar_path, sidecar_sha256 in entry.sidecars:
            if not sidecar_path.is_file() or _file_sha256(sidecar_path) != sidecar_sha256:
                raise _VerificationFailure(
                    f"integrity check failed for compiled module '{entry.module}' ({suffix})"
                )


def _copy_regular_file_nofollow(
    src: Path,
    dst: Path,
    *,
    root_dir: Path,
    rel_path: str,
    cap: int = 64 << 20,
) -> None:
    if src.is_symlink() or not src.is_file():
        raise _VerificationFailure(f"Lean did not produce expected regular olean for '{rel_path}'")
    resolved_src = src.resolve()
    resolved_root = root_dir.resolve()
    if not resolved_src.is_relative_to(resolved_root):
        raise _VerificationFailure(f"compiled olean for '{rel_path}' escaped output directory")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(src, flags)
    except OSError as error:
        raise _VerificationFailure(
            f"failed to open compiled olean for '{rel_path}': {error}"
        ) from error
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise _VerificationFailure(f"compiled olean for '{rel_path}' is not a regular file")
        with os.fdopen(fd, "rb") as reader:
            fd = -1
            if st.st_size > cap or st.st_nlink != 1:
                raise _UnverifiableError(
                    "invalid output size or links", FailureKind.OLEAN_SIZE_LIMIT
                )
            with dst.open("xb") as writer:
                while chunk := reader.read(65536):
                    cap -= len(chunk)
                    if cap < 0:
                        raise _UnverifiableError("oversized output", FailureKind.OLEAN_SIZE_LIMIT)
                    writer.write(chunk)
    finally:
        if fd >= 0:
            os.close(fd)


def _collect_upstream_oleans(
    dep_nodes: list[_VerifiedNode],
    assumption_nodes: list[_VerifiedNode],
) -> tuple[_OleanEntry, ...]:
    ordered: list[_OleanEntry] = []
    seen: dict[str, Path] = {}

    def push(entry: _OleanEntry) -> None:
        existing = seen.get(entry.module)
        if existing is not None:
            if existing != entry.path:
                raise _VerificationFailure(
                    f"conflicting compiled modules for '{entry.module}' in dependency closure"
                )
            return
        seen[entry.module] = entry.path
        ordered.append(entry)

    for dep_node in dep_nodes:
        for entry in dep_node.dep_oleans:
            push(entry)
        for entry in dep_node.self_oleans:
            push(entry)

    for assumption_node in assumption_nodes:
        for entry in assumption_node.dep_oleans:
            push(entry)
        for entry in assumption_node.self_oleans[:-1]:
            push(entry)
        assert assumption_node.sealed_entrypoint_olean is not None
        push(assumption_node.sealed_entrypoint_olean)

    return tuple(ordered)


def _materialize_oleans(target_dir: Path, entries: tuple[_OleanEntry, ...]) -> None:
    target_dir.mkdir(parents=True, exist_ok=True)
    for entry in entries:
        rel_path = Path(*entry.module.split(".")).with_suffix(".olean")
        destination = target_dir / rel_path
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(entry.path, destination)
        for suffix, sidecar_path, _ in entry.sidecars:
            shutil.copyfile(sidecar_path, destination.with_name(destination.name + suffix))


def _set_tree_readonly(root: Path, *, preserve_executable: bool = False) -> None:
    for dirpath, _dirnames, filenames in os.walk(root):
        for filename in filenames:
            file_path = Path(dirpath) / filename
            mode = 0o555 if preserve_executable and os.access(file_path, os.X_OK) else 0o444
            os.chmod(file_path, mode)
    for dirpath, _dirnames, _filenames in os.walk(root, topdown=False):
        os.chmod(Path(dirpath), 0o555)


def _set_tree_writable(root: Path) -> None:
    if not root.exists():
        return
    for dirpath, _dirnames, _filenames in os.walk(root):
        os.chmod(Path(dirpath), 0o755)
    for dirpath, _dirnames, filenames in os.walk(root):
        for filename in filenames:
            os.chmod(Path(dirpath) / filename, 0o644)


def _clean_subprocess_env(
    *,
    lean_path: str,
    home_dir: Path,
    shared_lib_dir: Path | None = None,
    tmp_dir: Path | None = None,
) -> dict[str, str]:
    env: dict[str, str] = {
        "LEAN_PATH": lean_path,
        "HOME": str(home_dir),
    }
    if tmp_dir is not None:
        env["TMPDIR"] = str(tmp_dir)
    if shared_lib_dir is not None:
        env["DYLD_LIBRARY_PATH"] = str(shared_lib_dir)
        env["LD_LIBRARY_PATH"] = str(shared_lib_dir)
    system_path = os.environ.get("PATH")
    if system_path is not None:
        env["PATH"] = system_path
    return env


def _safe_dir_label(reference: ArtifactRef) -> str:
    return "".join(ch for ch in reference[-12:] if ch.isalnum()) or "ref"
