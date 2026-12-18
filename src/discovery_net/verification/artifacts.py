"""Lean compiled-module path layout, materialization, integrity, and tree permissions."""

from __future__ import annotations

import hashlib
import os
import stat
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from discovery_net.knowledge_graph import LeanRole, validate_lean_module_path
from discovery_net.verification.certificates import (
    ArtifactIntegrityError,
    CompiledBundle,
    ExpectedBundleManifest,
    IntegrityCheckedBundle,
    OleanEntry,
    PipelineCounters,
    VerificationFailure,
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
        return cls(rel_path=f"{module.replace('.', '/')}.lean")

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
    dep_bundles: Sequence[CompiledBundle | IntegrityCheckedBundle],
    assumption_bundles: Sequence[CompiledBundle | IntegrityCheckedBundle],
) -> tuple[OleanEntry, ...]:
    """Merge upstream compiled `.olean` files in dependency order without digest conflicts."""
    ordered: list[OleanEntry] = []
    seen: dict[str, str] = {}
    for dep_bundle in dep_bundles:
        _push_oleans(ordered, seen, dep_bundle.dep_oleans)
        _push_oleans(ordered, seen, dep_bundle.self_oleans)
    for assumption_bundle in assumption_bundles:
        _push_oleans(ordered, seen, assumption_bundle.dep_oleans)
        _push_oleans(ordered, seen, assumption_bundle.self_oleans[:-1])
        if assumption_bundle.sealed_entrypoint is None:
            raise VerificationFailure("assumption bundle is missing sealed entrypoint olean")
        _push_oleans(ordered, seen, (assumption_bundle.sealed_entrypoint,))
    return tuple(ordered)


def _push_oleans(
    ordered: list[OleanEntry],
    seen: dict[str, str],
    entries: tuple[OleanEntry, ...],
) -> None:
    for entry in entries:
        existing_digest = seen.get(entry.module)
        if existing_digest is not None and existing_digest != entry.sha256:
            raise VerificationFailure(
                f"conflicting compiled modules for '{entry.module}' in dependency closure"
            )
        if existing_digest is None:
            seen[entry.module] = entry.sha256
            ordered.append(entry)


def materialize_oleans(target_dir: Path, entries: tuple[OleanEntry, ...]) -> None:
    """Copy `.olean` files and companion sidecars safely without following symlinks."""
    target_dir.mkdir(parents=True, exist_ok=True)
    for entry in entries:
        layout = LeanModuleLayout.from_module_name(entry.module)
        destination = layout.olean_path(target_dir)
        destination.parent.mkdir(parents=True, exist_ok=True)
        copy_regular_file_nofollow(
            entry.path,
            destination,
            root_dir=entry.path.parent,
            rel_path=layout.rel_path,
        )
        for sidecar in entry.sidecars:
            copy_regular_file_nofollow(
                sidecar.path,
                layout.companion_path(target_dir, sidecar.suffix),
                root_dir=entry.path.parent,
                rel_path=f"{layout.rel_path}{sidecar.suffix}",
            )


def file_sha256(path: Path) -> str:
    """Stream-hash a regular file with SHA-256 and return the lowercase hex digest."""
    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def validate_artifact_integrity(
    bundle: CompiledBundle,
    expected: ExpectedBundleManifest,
    *,
    require_sealed: bool = False,
    counters: PipelineCounters | None = None,
) -> IntegrityCheckedBundle:
    """Validate bundle manifest conformance, regular files, companions, sizes, and SHA-256."""
    if counters is not None:
        counters.integrity_checks += 1
    _check_bundle_manifest_shape(bundle, expected, require_sealed=require_sealed)
    entries = _collect_entries_to_verify(bundle)
    verify_olean_digests(entries)
    return IntegrityCheckedBundle(
        manifest=expected,
        dep_oleans=bundle.dep_oleans,
        self_oleans=bundle.self_oleans,
        sealed_entrypoint=bundle.sealed_entrypoint,
    )


def _check_bundle_manifest_shape(
    bundle: CompiledBundle,
    expected: ExpectedBundleManifest,
    *,
    require_sealed: bool,
) -> None:
    if bundle.build_digest != expected.build_digest:
        raise ArtifactIntegrityError(
            f"integrity check failed: bundle build digest '{bundle.build_digest}' "
            f"does not match expected '{expected.build_digest}'"
        )
    _check_self_modules_match(bundle.self_oleans, expected)
    _check_dep_entries_match(bundle.dep_oleans, expected)
    _check_sealed_entrypoint_shape(bundle, expected, require_sealed)


def _check_self_modules_match(
    self_oleans: tuple[OleanEntry, ...],
    expected: ExpectedBundleManifest,
) -> None:
    if not self_oleans:
        raise ArtifactIntegrityError("integrity check failed: compiled bundle has no self modules")
    actual_modules = [entry.module for entry in self_oleans]
    if len(set(actual_modules)) != len(actual_modules):
        raise ArtifactIntegrityError("integrity check failed: duplicate self module in bundle")
    if frozenset(actual_modules) != expected.expected_self_modules:
        raise ArtifactIntegrityError(
            "integrity check failed: self modules do not match expected manifest"
        )
    if self_oleans[-1].module != expected.entrypoint_module:
        raise ArtifactIntegrityError(
            f"integrity check failed: entrypoint '{self_oleans[-1].module}' "
            f"does not match expected '{expected.entrypoint_module}'"
        )


def _check_dep_entries_match(
    dep_oleans: tuple[OleanEntry, ...],
    expected: ExpectedBundleManifest,
) -> None:
    dep_modules = [entry.module for entry in dep_oleans]
    if len(set(dep_modules)) != len(dep_modules):
        raise ArtifactIntegrityError(
            "integrity check failed: duplicate dependency module in bundle"
        )
    actual_pairs = tuple((entry.module, entry.sha256) for entry in dep_oleans)
    if actual_pairs != expected.expected_dep_entries:
        raise ArtifactIntegrityError(
            "integrity check failed: dependency modules or digests do not match expected manifest"
        )


def _check_sealed_entrypoint_shape(
    bundle: CompiledBundle,
    expected: ExpectedBundleManifest,
    require_sealed: bool,
) -> None:
    sealed = bundle.sealed_entrypoint
    if expected.role is not LeanRole.STATEMENT and sealed is not None:
        raise ArtifactIntegrityError(
            "integrity check failed: non-statement bundle must not carry a sealed entrypoint"
        )
    if require_sealed and sealed is None:
        raise ArtifactIntegrityError(
            "integrity check failed: statement bundle is missing required sealed entrypoint"
        )
    if sealed is not None:
        if sealed.module != expected.entrypoint_module:
            raise ArtifactIntegrityError(
                f"integrity check failed: sealed entrypoint '{sealed.module}' "
                f"does not match '{expected.entrypoint_module}'"
            )
        if (
            require_sealed
            and bundle.sealed_checker_digest is not None
            and bundle.sealed_checker_digest != expected.identity.checker_digest
        ):
            raise ArtifactIntegrityError(
                "integrity check failed: sealed entrypoint was produced by a different checker"
            )


def _collect_entries_to_verify(bundle: CompiledBundle) -> list[OleanEntry]:
    entries: list[OleanEntry] = [*bundle.dep_oleans, *bundle.self_oleans]
    if bundle.sealed_entrypoint is not None:
        entries.append(bundle.sealed_entrypoint)
    return entries


def verify_olean_digests(entries: list[OleanEntry]) -> None:
    """Verify layout, regular-file type, companions, exact size, and SHA-256 of `.olean`s."""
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
        raise ArtifactIntegrityError(
            f"integrity check failed for invalid module name '{entry.module}': {error}"
        ) from error
    rel_parts = layout.olean_rel_path.parts
    if entry.path.parts[-len(rel_parts) :] != rel_parts:
        raise ArtifactIntegrityError(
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
            raise ArtifactIntegrityError(
                f"integrity check failed for '{entry.module}': invalid companion '{sidecar.suffix}'"
            )
        seen_suffixes.add(sidecar.suffix)
        expected_name = f"{entry.path.name}{sidecar.suffix}"
        if sidecar.path.parent != entry.path.parent or sidecar.path.name != expected_name:
            raise ArtifactIntegrityError(
                f"integrity check failed for '{entry.module}': companion '{sidecar.path}' "
                "is not adjacent to its .olean"
            )
        _verify_regular_file_integrity(
            path=sidecar.path,
            expected_sha256=sidecar.sha256,
            expected_size=sidecar.size_bytes,
            label=f"compiled module '{entry.module}' ({sidecar.suffix})",
        )
    _reject_unlisted_disk_sidecars(entry, seen_suffixes)


def _reject_unlisted_disk_sidecars(entry: OleanEntry, listed_suffixes: set[str]) -> None:
    for suffix in OLEAN_SIDECAR_SUFFIXES:
        if suffix in listed_suffixes:
            continue
        candidate = entry.path.with_name(f"{entry.path.name}{suffix}")
        if candidate.is_symlink() or candidate.exists():
            raise ArtifactIntegrityError(
                f"integrity check failed for '{entry.module}': "
                f"unlisted companion '{suffix}' on disk"
            )


def _verify_regular_file_integrity(
    *,
    path: Path,
    expected_sha256: str,
    expected_size: int,
    label: str,
) -> None:
    if expected_size <= 0:
        raise ArtifactIntegrityError(f"integrity check failed for {label}: invalid expected size")
    fd = _open_regular_nofollow_for_integrity(path, label)
    try:
        file_stat = os.fstat(fd)
        if not stat.S_ISREG(file_stat.st_mode):
            raise ArtifactIntegrityError(f"integrity check failed for {label}")
        if file_stat.st_size != expected_size:
            raise ArtifactIntegrityError(
                f"integrity check failed for {label}: unexpected file size"
            )
        digest = _hash_open_fd(fd)
    except ArtifactIntegrityError:
        raise
    except OSError as error:
        raise ArtifactIntegrityError(f"integrity check failed for {label}: {error}") from error
    if digest != expected_sha256:
        raise ArtifactIntegrityError(f"integrity check failed for {label}")


def _open_regular_nofollow_for_integrity(path: Path, label: str) -> int:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        return os.open(path, flags)
    except OSError as error:
        raise ArtifactIntegrityError(f"integrity check failed for {label}: {error}") from error


def _hash_open_fd(fd: int) -> str:
    hasher = hashlib.sha256()
    with os.fdopen(fd, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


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
    os.chmod(root, 0o755)
    for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        parent = Path(dirpath)
        _chmod_subdirs_traversable(parent, dirnames)
        _chmod_regular_files_writable(parent, filenames)


def _chmod_subdirs_traversable(parent: Path, dirnames: list[str]) -> None:
    for dirname in dirnames:
        subdir = parent / dirname
        if not subdir.is_symlink():
            os.chmod(subdir, 0o755)


def _chmod_regular_files_writable(directory: Path, filenames: list[str]) -> None:
    for filename in filenames:
        file_path = directory / filename
        if not file_path.is_symlink():
            os.chmod(file_path, 0o644)
