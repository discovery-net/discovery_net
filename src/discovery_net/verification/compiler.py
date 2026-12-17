"""Source preparation, intra-artifact compilation ordering, and `.olean` staging."""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import stat
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from enum import Enum, auto
from pathlib import Path
from typing import Final

from discovery_net.knowledge_graph import Contribution, SourceFile
from discovery_net.verification.certificates import (
    OleanEntry,
    OleanSidecar,
    VerificationFailure,
    VerifiedNode,
)
from discovery_net.verification.closure import path_to_module
from discovery_net.verification.process_limits import (
    ProcessRunRequest,
    clean_subprocess_env,
    run_lean_process,
)
from discovery_net.verification.sandbox import SandboxPaths
from discovery_net.verification.toolchain import ToolchainInfo

_IMPORT_LINE_RE: Final = re.compile(
    r"^\s*(?:(?:public|private)\s+)?(?:meta\s+)?import\s+(?:all\s+)?([A-Za-z0-9_.]+)"
)
_OLEAN_MODULE_SIDECAR_SUFFIXES: Final[tuple[str, ...]] = (".server", ".private")


class _VisitState(Enum):
    UNVISITED = auto()
    VISITING = auto()
    VISITED = auto()


type SandboxWrapper = Callable[[tuple[str, ...], SandboxPaths], tuple[str, ...]]


@dataclass(frozen=True, slots=True, kw_only=True)
class CompileContext:
    """Inputs required to compile one artifact's Lean files into trusted storage."""

    toolchain: ToolchainInfo
    timeout_seconds: float
    deadline: float | None
    wrap_sandbox: SandboxWrapper
    mathlib_configured: bool


def extract_imports(content: str) -> tuple[str, ...]:
    """Extract imported Lean module names from source lines."""
    imports: list[str] = []
    for line in content.splitlines():
        match = _IMPORT_LINE_RE.match(line)
        if match is not None:
            imports.append(match.group(1))
    return tuple(imports)


def order_artifact_lean_files(
    *,
    lean_files: tuple[SourceFile, ...],
    entrypoint: str,
) -> tuple[str, ...]:
    """Return a deterministic topological compile order placing `entrypoint` last."""
    deps = _intra_artifact_dependencies(lean_files, entrypoint)
    state: dict[str, _VisitState] = {}
    order: list[str] = []

    def visit(path: str) -> None:
        current = state.get(path, _VisitState.UNVISITED)
        if current is _VisitState.VISITING:
            raise VerificationFailure(f"cyclic intra-artifact Lean import involving '{path}'")
        if current is _VisitState.VISITED:
            return
        state[path] = _VisitState.VISITING
        for dep_path in deps[path]:
            visit(dep_path)
        state[path] = _VisitState.VISITED
        order.append(path)

    for source_file in lean_files:
        if source_file.path != entrypoint:
            visit(source_file.path)
    visit(entrypoint)
    return tuple(order)


def _intra_artifact_dependencies(
    lean_files: tuple[SourceFile, ...],
    entrypoint: str,
) -> dict[str, tuple[str, ...]]:
    mod_to_path = {path_to_module(f.path): f.path for f in lean_files}
    deps: dict[str, tuple[str, ...]] = {}
    for source_file in lean_files:
        local_deps = tuple(
            mod_to_path[mod] for mod in extract_imports(source_file.content) if mod in mod_to_path
        )
        if source_file.path != entrypoint and entrypoint in local_deps:
            raise VerificationFailure(
                f"helper file '{source_file.path}' must not import entrypoint '{entrypoint}'"
            )
        deps[source_file.path] = local_deps
    return deps


def compile_artifact_files(
    *,
    contribution: Contribution,
    dep_oleans: tuple[OleanEntry, ...],
    trusted_out_dir: Path,
    context: CompileContext,
) -> tuple[OleanEntry, ...]:
    """Compile all `.lean` files for `contribution` inside an isolated throwaway tree."""
    if contribution.lean is None:
        raise VerificationFailure("contribution has no LeanSpec")
    lean_files = tuple(f for f in contribution.files if f.path.endswith(".lean"))
    ordered_paths = order_artifact_lean_files(
        lean_files=lean_files,
        entrypoint=contribution.lean.entrypoint,
    )
    with tempfile.TemporaryDirectory(prefix="discovery_net_untrusted_") as untrusted_root:
        dirs = _prepare_compile_dirs(Path(untrusted_root).resolve(), lean_files, dep_oleans)
        try:
            return _compile_ordered_paths(
                ordered_paths=ordered_paths,
                dirs=dirs,
                trusted_out_dir=trusted_out_dir,
                context=context,
            )
        finally:
            set_tree_writable(dirs.ro_deps_dir)


@dataclass(frozen=True, slots=True)
class _CompileDirs:
    ro_deps_dir: Path
    work_dir: Path
    src_dir: Path
    out_dir: Path
    home_dir: Path
    tmp_dir: Path


def _prepare_compile_dirs(
    compile_root: Path,
    lean_files: tuple[SourceFile, ...],
    dep_oleans: tuple[OleanEntry, ...],
) -> _CompileDirs:
    ro_deps_dir = compile_root / "ro_deps"
    work_dir = compile_root / "work"
    dirs = _CompileDirs(
        ro_deps_dir=ro_deps_dir,
        work_dir=work_dir,
        src_dir=work_dir / "src",
        out_dir=work_dir / "out",
        home_dir=work_dir / "home",
        tmp_dir=work_dir / "tmp",
    )
    for directory in (dirs.ro_deps_dir, dirs.src_dir, dirs.out_dir, dirs.home_dir, dirs.tmp_dir):
        directory.mkdir(parents=True, exist_ok=True)
    for source_file in lean_files:
        destination = dirs.src_dir / source_file.path
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(source_file.content, encoding="utf-8")
    materialize_oleans(dirs.ro_deps_dir, dep_oleans)
    set_tree_readonly(dirs.ro_deps_dir)
    return dirs


@dataclass(frozen=True, slots=True, kw_only=True)
class _FileCompileEnv:
    dirs: _CompileDirs
    trusted_out_dir: Path
    clean_env: dict[str, str]
    sandbox_paths: SandboxPaths
    context: CompileContext


def _compile_ordered_paths(
    *,
    ordered_paths: tuple[str, ...],
    dirs: _CompileDirs,
    trusted_out_dir: Path,
    context: CompileContext,
) -> tuple[OleanEntry, ...]:
    search_dirs = (
        context.toolchain.libdir,
        *context.toolchain.library_paths,
        dirs.ro_deps_dir,
        dirs.out_dir,
    )
    file_env = _FileCompileEnv(
        dirs=dirs,
        trusted_out_dir=trusted_out_dir,
        clean_env=clean_subprocess_env(
            lean_path=os.pathsep.join(map(str, search_dirs)),
            home_dir=dirs.home_dir,
            tmp_dir=dirs.tmp_dir,
        ),
        sandbox_paths=SandboxPaths(
            writable_dir=dirs.work_dir,
            ro_deps_dir=dirs.ro_deps_dir,
            sysroot=context.toolchain.sysroot,
            library_paths=context.toolchain.library_paths,
        ),
        context=context,
    )
    return tuple(_compile_single_file(rel_path, file_env) for rel_path in ordered_paths)


def _compile_single_file(rel_path: str, file_env: _FileCompileEnv) -> OleanEntry:
    dirs = file_env.dirs
    context = file_env.context
    src_file = dirs.src_dir / rel_path
    out_olean = dirs.out_dir / Path(rel_path).with_suffix(".olean")
    out_olean.parent.mkdir(parents=True, exist_ok=True)
    raw_args = (
        context.toolchain.lean_exe,
        f"--root={dirs.src_dir}",
        "-D",
        "autoImplicit=false",
        "-D",
        "relaxedAutoImplicit=false",
        "-o",
        str(out_olean),
        str(src_file),
    )
    run_lean_process(
        ProcessRunRequest(
            args=context.wrap_sandbox(raw_args, file_env.sandbox_paths),
            cwd=dirs.src_dir,
            env=file_env.clean_env,
            label=f"compiling '{rel_path}'",
            timeout_seconds=context.timeout_seconds,
            deadline=context.deadline,
            failure_is_unverifiable=False,
            mathlib_configured=context.mathlib_configured,
        )
    )
    return _collect_compiled_outputs(
        rel_path=rel_path,
        out_olean=out_olean,
        out_dir=dirs.out_dir,
        trusted_out_dir=file_env.trusted_out_dir,
    )


def _collect_compiled_outputs(
    *,
    rel_path: str,
    out_olean: Path,
    out_dir: Path,
    trusted_out_dir: Path,
) -> OleanEntry:
    trusted_olean = trusted_out_dir / Path(rel_path).with_suffix(".olean")
    trusted_olean.parent.mkdir(parents=True, exist_ok=True)
    size_bytes, digest = copy_regular_file_nofollow(
        out_olean,
        trusted_olean,
        root_dir=out_dir,
        rel_path=rel_path,
    )
    sidecars = _collect_sidecars(
        rel_path=rel_path,
        out_olean=out_olean,
        trusted_olean=trusted_olean,
        out_dir=out_dir,
    )
    return OleanEntry(
        module=path_to_module(rel_path),
        path=trusted_olean,
        sha256=digest,
        sidecars=sidecars,
        size_bytes=size_bytes,
    )


def _collect_sidecars(
    *,
    rel_path: str,
    out_olean: Path,
    trusted_olean: Path,
    out_dir: Path,
) -> tuple[OleanSidecar, ...]:
    sidecars: list[OleanSidecar] = []
    for suffix in _OLEAN_MODULE_SIDECAR_SUFFIXES:
        out_sidecar = out_olean.with_name(out_olean.name + suffix)
        if not out_sidecar.exists() and not out_sidecar.is_symlink():
            continue
        trusted_sidecar = trusted_olean.with_name(trusted_olean.name + suffix)
        side_size, side_digest = copy_regular_file_nofollow(
            out_sidecar,
            trusted_sidecar,
            root_dir=out_dir,
            rel_path=f"{rel_path}{suffix}",
        )
        sidecars.append(
            OleanSidecar(
                suffix=suffix,
                path=trusted_sidecar,
                sha256=side_digest,
                size_bytes=side_size,
            )
        )
    return tuple(sidecars)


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
        rel_path = Path(*entry.module.split(".")).with_suffix(".olean")
        destination = target_dir / rel_path
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(entry.path, destination)
        for sidecar in entry.sidecars:
            shutil.copyfile(sidecar.path, destination.with_name(destination.name + sidecar.suffix))


def file_sha256(path: Path) -> str:
    """Stream-hash a file with SHA-256 and return the lowercase hex digest."""
    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def verify_olean_digests(entries: list[OleanEntry]) -> None:
    """Verify SHA-256 digests of every staged `.olean` and sidecar before kernel replay."""
    seen: set[Path] = set()
    for entry in entries:
        if entry.path in seen:
            continue
        seen.add(entry.path)
        _verify_single_entry_digest(entry)


def _verify_single_entry_digest(entry: OleanEntry) -> None:
    if not entry.path.is_file() or file_sha256(entry.path) != entry.sha256:
        raise VerificationFailure(f"integrity check failed for compiled module '{entry.module}'")
    for sidecar in entry.sidecars:
        if not sidecar.path.is_file() or file_sha256(sidecar.path) != sidecar.sha256:
            raise VerificationFailure(
                f"integrity check failed for compiled module '{entry.module}' ({sidecar.suffix})"
            )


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
    """Recursively mark files and directories under `root` read-only."""
    for dirpath, _dirnames, filenames in os.walk(root):
        for filename in filenames:
            file_path = Path(dirpath) / filename
            mode = 0o555 if preserve_executable and os.access(file_path, os.X_OK) else 0o444
            os.chmod(file_path, mode)
    for dirpath, _dirnames, _filenames in os.walk(root, topdown=False):
        os.chmod(Path(dirpath), 0o555)


def set_tree_writable(root: Path) -> None:
    """Recursively restore write permissions under `root` prior to cleanup."""
    if not root.exists():
        return
    for dirpath, _dirnames, _filenames in os.walk(root):
        os.chmod(Path(dirpath), 0o755)
    for dirpath, _dirnames, filenames in os.walk(root):
        for filename in filenames:
            os.chmod(Path(dirpath) / filename, 0o644)
