"""Lean compiled-module path layout, materialization, integrity, and tree permissions."""

from __future__ import annotations

import hashlib
import os
import shutil
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from discovery_net.knowledge_graph import validate_lean_module_path
from discovery_net.verification.certificates import (
    OleanEntry,
    PipelineCounters,
    VerificationFailure,
    VerifiedNode,
)

OLEAN_SIDECAR_SUFFIXES: Final[tuple[str, ...]] = (".server", ".private")


@dataclass(frozen=True, slots=True)
class LeanModuleLayout:
    """Validated pure path conventions for one Lean module and its compiled outputs."""

    rel_path: str

    def __post_init__(self) -> None:
        validate_lean_module_path(self.rel_path)

    @classmethod
    def from_source_path(cls, rel_path: str) -> LeanModuleLayout:
        """Create a validated layout from a relative `.lean` source path."""
        return cls(rel_path=rel_path)

    @classmethod
    def from_module_name(cls, module: str) -> LeanModuleLayout:
        """Create a validated layout from a dotted Lean module name."""
        if not module or "/" in module or "\\" in module:
            raise ValueError(f"invalid Lean module name: {module!r}")
        rel_path = f"{module.replace('.', '/')}.lean"
        return cls(rel_path=rel_path)

    @property
    def module_name(self) -> str:
        """Return the dotted Lean module name (e.g. `Foo.Bar`)."""
        return self.rel_path[: -len(".lean")].replace("/", ".")

    @property
    def root_segment(self) -> str:
        """Return the top-level module namespace segment."""
        return self.module_name.partition(".")[0]

    @property
    def source_rel_path(self) -> Path:
        """Return the relative `.lean` path."""
        return Path(self.rel_path)

    @property
    def olean_rel_path(self) -> Path:
        """Return the relative `.olean` path."""
        return Path(self.rel_path).with_suffix(".olean")

    def source_path(self, root: Path) -> Path:
        """Resolve the `.lean` source destination beneath `root`."""
        return _contained_join(root, self.source_rel_path)

    def olean_path(self, root: Path) -> Path:
        """Resolve the compiled `.olean` path beneath `root`."""
        return _contained_join(root, self.olean_rel_path)

    def companion_path(self, root: Path, suffix: str) -> Path:
        """Resolve one `.olean` companion sidecar (`.server` or `.private`) beneath `root`."""
        if suffix not in OLEAN_SIDECAR_SUFFIXES:
            raise ValueError(f"unsupported Lean module companion suffix: {suffix!r}")
        base = self.olean_path(root)
        return base.with_name(base.name + suffix)

    def companion_paths(self, root: Path) -> tuple[tuple[str, Path], ...]:
        """Return all `(suffix, path)` companion locations adjacent to the `.olean`."""
        return tuple(
            (suffix, self.companion_path(root, suffix)) for suffix in OLEAN_SIDECAR_SUFFIXES
        )


def _contained_join(root: Path, relative: Path) -> Path:
    resolved_root = root.resolve()
    candidate = (resolved_root / relative).resolve()
    if not candidate.is_relative_to(resolved_root):
        raise ValueError(f"path '{relative}' escapes root '{resolved_root}'")
    return candidate


def collect_upstream_oleans(
    dep_nodes: list[VerifiedNode],
    assumption_nodes: list[VerifiedNode],
) -> tuple[OleanEntry, ...]:
    """Merge upstream compiled `.olean` files in dependency order without conflicts."""
    ordered: list[OleanEntry] = []
    seen: dict[str, Path] = {}
    for dep_node in dep_nodes:
        _push_oleans(ordered, seen, dep_node.dep_oleans)
        _push_oleans(ordered, seen, dep_node.self_oleans)
    for assumption_node in assumption_nodes:
        _push_oleans(ordered, seen, assumption_node.dep_oleans)
        _push_oleans(ordered, seen, assumption_node.self_oleans[:-1])
        if assumption_node.sealed_entrypoint_olean is None:
            raise VerificationFailure("assumption node is missing sealed entrypoint olean")
        _push_oleans(ordered, seen, (assumption_node.sealed_entrypoint_olean,))
    return tuple(ordered)


def _push_oleans(
    ordered: list[OleanEntry],
    seen: dict[str, Path],
    entries: tuple[OleanEntry, ...],
) -> None:
    for entry in entries:
        existing = seen.get(entry.module)
        if existing is not None and existing != entry.path:
            raise VerificationFailure(
                f"conflicting compiled modules for '{entry.module}' in dependency closure"
            )
        if existing is None:
            seen[entry.module] = entry.path
            ordered.append(entry)


def materialize_oleans(target_dir: Path, entries: tuple[OleanEntry, ...]) -> None:
    """Copy `.olean` files and companion sidecars into Lean's expected module layout."""
    target_dir.mkdir(parents=True, exist_ok=True)
    for entry in entries:
        layout = LeanModuleLayout.from_module_name(entry.module)
        destination = layout.olean_path(target_dir)
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(entry.path, destination)
        for sidecar in entry.sidecars:
            shutil.copyfile(sidecar.path, layout.companion_path(target_dir, sidecar.suffix))


def file_sha256(path: Path) -> str:
    """Stream-hash a file with SHA-256 and return the lowercase hex digest."""
    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


@dataclass(frozen=True, slots=True, kw_only=True)
class CompiledArtifactBundle:
    """Unvalidated compiled `.olean` bundle awaiting integrity validation."""

    dep_oleans: tuple[OleanEntry, ...]
    self_oleans: tuple[OleanEntry, ...]
    target_node: VerifiedNode | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class IntegrityCheckedArtifact:
    """Compiled `.olean` bundle whose layout, companions, sizes, and digests passed validation.

    Passing integrity validation establishes file and layout authenticity only; it never
    establishes mathematical correctness, which requires kernel replay.
    """

    dep_oleans: tuple[OleanEntry, ...]
    self_oleans: tuple[OleanEntry, ...]
    target_node: VerifiedNode | None = None


def validate_artifact_integrity(
    bundle: CompiledArtifactBundle,
    *,
    counters: PipelineCounters | None = None,
) -> IntegrityCheckedArtifact:
    """Validate module paths, companion adjacency, file types, sizes, and SHA-256 digests."""
    if counters is not None:
        counters.integrity_checks += 1
    entries: list[OleanEntry] = [*bundle.dep_oleans, *bundle.self_oleans]
    if bundle.target_node is not None:
        entries.extend(bundle.target_node.dep_oleans)
        entries.extend(bundle.target_node.self_oleans)
    verify_olean_digests(entries)
    return IntegrityCheckedArtifact(
        dep_oleans=bundle.dep_oleans,
        self_oleans=bundle.self_oleans,
        target_node=bundle.target_node,
    )


def verify_olean_digests(entries: list[OleanEntry]) -> None:
    """Verify layout, regular-file type, companion adjacency, size, and SHA-256 of `.olean`s."""
    seen: set[Path] = set()
    for entry in entries:
        if entry.path in seen:
            continue
        seen.add(entry.path)
        _verify_single_entry_digest(entry)


def _verify_single_entry_digest(entry: OleanEntry) -> None:
    try:
        layout = LeanModuleLayout.from_module_name(entry.module)
    except ValueError as error:
        raise VerificationFailure(
            f"integrity check failed for invalid module name '{entry.module}': {error}"
        ) from error
    rel_parts = layout.olean_rel_path.parts
    if entry.path.parts[-len(rel_parts) :] != rel_parts:
        raise VerificationFailure(
            f"integrity check failed: '{entry.path}' does not match '{layout.olean_rel_path}'"
        )
    _verify_regular_file_integrity(
        path=entry.path,
        expected_sha256=entry.sha256,
        expected_size=entry.size_bytes,
        label=f"compiled module '{entry.module}'",
    )
    _verify_sidecars_integrity(entry)


def _verify_sidecars_integrity(entry: OleanEntry) -> None:
    seen_suffixes: set[str] = set()
    for sidecar in entry.sidecars:
        if sidecar.suffix not in OLEAN_SIDECAR_SUFFIXES or sidecar.suffix in seen_suffixes:
            raise VerificationFailure(
                f"integrity check failed for '{entry.module}': invalid companion '{sidecar.suffix}'"
            )
        seen_suffixes.add(sidecar.suffix)
        expected_name = f"{entry.path.name}{sidecar.suffix}"
        if sidecar.path.parent != entry.path.parent or sidecar.path.name != expected_name:
            raise VerificationFailure(
                f"integrity check failed for '{entry.module}': companion '{sidecar.path}' "
                "is not adjacent to its .olean"
            )
        _verify_regular_file_integrity(
            path=sidecar.path,
            expected_sha256=sidecar.sha256,
            expected_size=sidecar.size_bytes,
            label=f"compiled module '{entry.module}' ({sidecar.suffix})",
        )


def _verify_regular_file_integrity(
    *,
    path: Path,
    expected_sha256: str,
    expected_size: int,
    label: str,
) -> None:
    if path.is_symlink() or not path.is_file():
        raise VerificationFailure(f"integrity check failed for {label}")
    if expected_size > 0 and path.stat().st_size != expected_size:
        raise VerificationFailure(f"integrity check failed for {label}: unexpected file size")
    if file_sha256(path) != expected_sha256:
        raise VerificationFailure(f"integrity check failed for {label}")


def copy_regular_file_nofollow(
    src: Path,
    dst: Path,
    *,
    root_dir: Path,
    rel_path: str,
) -> tuple[int, str]:
    """Copy a regular file without following symlinks and return `(size_bytes, sha256)`."""
    if src.is_symlink() or not src.is_file():
        raise VerificationFailure(f"Lean did not produce expected regular olean for '{rel_path}'")
    if not src.resolve().is_relative_to(root_dir.resolve()):
        raise VerificationFailure(f"compiled olean for '{rel_path}' escaped output directory")
    fd = _open_regular_nofollow(src, rel_path)
    return _stream_fd_to_dest(fd, dst, rel_path)


def _open_regular_nofollow(src: Path, rel_path: str) -> int:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(src, flags)
    except OSError as error:
        raise VerificationFailure(
            f"failed to open compiled olean for '{rel_path}': {error}"
        ) from error
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise VerificationFailure(f"compiled olean for '{rel_path}' is not a regular file")
    return fd


def _copy_open_streams(fd: int, dst: Path) -> tuple[int, str]:
    hasher = hashlib.sha256()
    total_bytes = 0
    with os.fdopen(fd, "rb") as reader, dst.open("wb") as writer:
        for chunk in iter(lambda: reader.read(65536), b""):
            hasher.update(chunk)
            writer.write(chunk)
            total_bytes += len(chunk)
    return total_bytes, hasher.hexdigest()


def _stream_fd_to_dest(fd: int, dst: Path, rel_path: str) -> tuple[int, str]:
    try:
        return _copy_open_streams(fd, dst)
    except OSError as error:
        raise VerificationFailure(
            f"failed copying compiled olean for '{rel_path}': {error}"
        ) from error


def set_tree_readonly(root: Path, *, preserve_executable: bool = False) -> None:
    """Recursively mark regular files and dirs under `root` read-only, skipping symlinks."""
    for dirpath, _dirnames, filenames in os.walk(root, followlinks=False):
        _chmod_regular_files_readonly(Path(dirpath), filenames, preserve_executable)
    for dirpath, _dirnames, _filenames in os.walk(root, topdown=False, followlinks=False):
        dir_node = Path(dirpath)
        if not dir_node.is_symlink():
            os.chmod(dir_node, 0o555)


def _chmod_regular_files_readonly(
    directory: Path,
    filenames: list[str],
    preserve_executable: bool,
) -> None:
    for filename in filenames:
        file_path = directory / filename
        if file_path.is_symlink():
            continue
        mode = 0o555 if preserve_executable and os.access(file_path, os.X_OK) else 0o444
        os.chmod(file_path, mode)


def set_tree_writable(root: Path) -> None:
    """Recursively restore write permissions under `root` without following symlinks."""
    if root.is_symlink() or not root.exists():
        return
    for dirpath, _dirnames, _filenames in os.walk(root, followlinks=False):
        dir_node = Path(dirpath)
        if not dir_node.is_symlink():
            os.chmod(dir_node, 0o755)
    for dirpath, _dirnames, filenames in os.walk(root, followlinks=False):
        _chmod_regular_files_writable(Path(dirpath), filenames)


def _chmod_regular_files_writable(directory: Path, filenames: list[str]) -> None:
    for filename in filenames:
        file_path = directory / filename
        if not file_path.is_symlink():
            os.chmod(file_path, 0o644)
