"""Compilation workspaces, ephemeral checker workspaces, and content-keyed trusted slots."""

from __future__ import annotations

import contextlib
import logging
import shutil
import tempfile
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

from discovery_net.knowledge_graph import SourceFile
from discovery_net.verification.artifacts import (
    LeanModuleLayout,
    materialize_oleans,
    set_tree_readonly,
    set_tree_writable,
)
from discovery_net.verification.certificates import OleanEntry, PipelineCounters

logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class CompilationWorkspace:
    """Pure directory layout for one isolated untrusted Lean compilation run."""

    root: Path

    def __post_init__(self) -> None:
        object.__setattr__(self, "root", self.root.resolve())

    @property
    def sources(self) -> Path:
        """Return the read-only directory containing staged `.lean` source files."""
        return self.root / "ro_src"

    @property
    def dependencies(self) -> Path:
        """Return the read-only directory containing materialized upstream `.olean` files."""
        return self.root / "ro_deps"

    @property
    def work(self) -> Path:
        """Return the writable sandbox root directory."""
        return self.root / "work"

    @property
    def output(self) -> Path:
        """Return the untrusted compiler `.olean` output directory inside `work`."""
        return self.work / "out"

    @property
    def home(self) -> Path:
        """Return the isolated `HOME` directory inside `work`."""
        return self.work / "home"

    @property
    def temporary(self) -> Path:
        """Return the isolated `TMPDIR` directory inside `work`."""
        return self.work / "tmp"

    def source_file(self, layout: LeanModuleLayout) -> Path:
        """Return the staged `.lean` file path inside `sources`."""
        return layout.source_path(self.sources)

    def output_olean(self, layout: LeanModuleLayout) -> Path:
        """Return the compiler's untrusted `.olean` output path inside `output`."""
        return layout.olean_path(self.output)

    def initialize(self) -> None:
        """Create the workspace directory tree on disk."""
        for directory in (
            self.sources,
            self.dependencies,
            self.output,
            self.home,
            self.temporary,
        ):
            directory.mkdir(parents=True, exist_ok=True)

    def stage_sources(self, lean_files: tuple[SourceFile, ...]) -> None:
        """Write validated `.lean` source files into `sources`."""
        for source in lean_files:
            destination = self.source_file(LeanModuleLayout.from_source_path(source.path))
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_text(source.content, encoding="utf-8")

    def stage_dependencies(self, dep_oleans: tuple[OleanEntry, ...]) -> None:
        """Materialize upstream `.olean` modules and sidecars into `dependencies`."""
        materialize_oleans(self.dependencies, dep_oleans)

    def lock_inputs_readonly(self) -> None:
        """Mark staged sources and upstream dependencies read-only without following symlinks."""
        set_tree_readonly(self.sources)
        set_tree_readonly(self.dependencies)

    def restore_permissions(self) -> None:
        """Restore write permissions across the workspace root without following symlinks."""
        set_tree_writable(self.root)


@dataclass(frozen=True, slots=True)
class CheckerWorkspace:
    """Ephemeral per-replay directory layout isolating one kernel checker invocation."""

    root: Path

    def __post_init__(self) -> None:
        object.__setattr__(self, "root", self.root.resolve())

    @property
    def home(self) -> Path:
        """Return the isolated `HOME` directory for the kernel checker."""
        return self.root / "checker_home"

    @property
    def temporary(self) -> Path:
        """Return the isolated `TMPDIR` directory for the kernel checker."""
        return self.root / "checker_tmp"

    @property
    def request_path(self) -> Path:
        """Return the JSON request file path consumed by the kernel checker."""
        return self.root / "checker_request.json"

    @property
    def response_path(self) -> Path:
        """Return the JSON response file path written by the kernel checker."""
        return self.root / "checker_response.json"

    @property
    def verified_deps_dir(self) -> Path:
        """Return the staging directory of verified dependencies passed to statement sealing."""
        return self.root / "verified_deps_for_seal"

    @property
    def sealed_staging_dir(self) -> Path:
        """Return the ephemeral staging directory for freshly written sealed `.olean`s."""
        return self.root / "sealed_staging"

    def initialize(self) -> None:
        """Create the ephemeral checker working directories."""
        for directory in (
            self.home,
            self.temporary,
            self.verified_deps_dir,
            self.sealed_staging_dir,
        ):
            directory.mkdir(parents=True, exist_ok=True)


@dataclass(frozen=True, slots=True)
class TrustedArtifactSlot:
    """Immutable content-keyed trusted storage slot for one `EvidenceIdentity`."""

    root: Path

    def __post_init__(self) -> None:
        object.__setattr__(self, "root", self.root.resolve())

    @property
    def compiled_dir(self) -> Path:
        """Return the trusted directory holding verified-copy compiled `.olean` outputs."""
        return self.root / "compiled"

    @property
    def sealed_dir(self) -> Path:
        """Return the trusted directory holding sealed statement `.olean` outputs."""
        return self.root / "sealed"

    def sealed_olean_path(self, layout: LeanModuleLayout) -> Path:
        """Return the trusted sealed `.olean` path for `layout`."""
        return layout.olean_path(self.sealed_dir)

    def prepare(self) -> None:
        """Ensure the trusted artifact root directory exists."""
        self.root.mkdir(parents=True, exist_ok=True)


@dataclass(frozen=True, slots=True)
class SessionStorageLayout:
    """Trusted storage root and content-keyed slot allocator for verification artifacts."""

    root: Path

    def __post_init__(self) -> None:
        object.__setattr__(self, "root", self.root.resolve())

    @property
    def trusted_oleans_dir(self) -> Path:
        """Return the trusted directory holding content-keyed compiled and sealed `.olean`s."""
        return self.root / "trusted_oleans"

    @property
    def checker_runs_dir(self) -> Path:
        """Return the parent directory for ephemeral per-replay checker workspaces."""
        return self.root / "checker_runs"

    def prepare(self) -> None:
        """Create the trusted storage and checker-run root directories."""
        self.trusted_oleans_dir.mkdir(parents=True, exist_ok=True)
        self.checker_runs_dir.mkdir(parents=True, exist_ok=True)

    def slot_for_identity(self, identity_digest: str) -> TrustedArtifactSlot:
        """Return the deterministic trusted slot bound to `identity_digest`."""
        safe = "".join(ch for ch in identity_digest[:32] if ch.isalnum())
        if not safe:
            raise ValueError("identity_digest must contain alphanumeric characters")
        return TrustedArtifactSlot(root=self.trusted_oleans_dir / f"id_{safe}")


@contextlib.contextmanager
def compilation_workspace(
    lean_files: tuple[SourceFile, ...],
    dep_oleans: tuple[OleanEntry, ...],
    *,
    parent_dir: Path | None = None,
    counters: PipelineCounters | None = None,
) -> Iterator[CompilationWorkspace]:
    """Allocate, stage, lock, yield, and reliably clean up one compilation workspace.

    Owns the full temporary lifecycle: allocation, directory initialization, source
    staging, dependency materialization, read-only input hardening, symlink-safe
    permission restoration, and recursive removal—even if preparation fails before
    yielding. Cleanup failures are logged and re-raised on normal exit, or attached
    via `add_note` when another exception is already propagating.
    """
    raw_root = tempfile.mkdtemp(prefix="discovery_net_untrusted_", dir=parent_dir)
    if counters is not None:
        counters.workspace_allocations += 1
    workspace = CompilationWorkspace(root=Path(raw_root))
    primary_error: BaseException | None = None
    try:
        workspace.initialize()
        workspace.stage_sources(lean_files)
        workspace.stage_dependencies(dep_oleans)
        workspace.lock_inputs_readonly()
        yield workspace
    except BaseException as error:
        primary_error = error
        raise
    finally:
        workspace.restore_permissions()
        _cleanup_tree(workspace.root, primary_error, label="compilation workspace")


@contextlib.contextmanager
def checker_workspace(
    *,
    parent_dir: Path | None = None,
) -> Iterator[CheckerWorkspace]:
    """Allocate, yield, and reliably clean up one ephemeral kernel checker workspace."""
    if parent_dir is not None:
        parent_dir.mkdir(parents=True, exist_ok=True)
    raw_root = tempfile.mkdtemp(prefix="discovery_net_checker_run_", dir=parent_dir)
    workspace = CheckerWorkspace(root=Path(raw_root))
    primary_error: BaseException | None = None
    try:
        workspace.initialize()
        yield workspace
    except BaseException as error:
        primary_error = error
        raise
    finally:
        _cleanup_tree(workspace.root, primary_error, label="checker workspace")


def _cleanup_tree(
    root: Path,
    primary_error: BaseException | None,
    *,
    label: str,
) -> None:
    try:
        set_tree_writable(root)
        if root.exists():
            shutil.rmtree(root)
    except OSError as cleanup_error:
        logger.warning("failed cleaning up %s '%s': %s", label, root, cleanup_error)
        if primary_error is not None:
            primary_error.add_note(f"{label} cleanup failed: {cleanup_error}")
            return
        raise
