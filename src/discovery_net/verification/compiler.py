"""Source preparation, intra-artifact compilation ordering, and bounded `.olean` staging."""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import stat
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from discovery_net.knowledge_graph import Contribution, SourceFile
from discovery_net.verification.certificates import (
    DEFAULT_MAX_ARTIFACT_OLEAN_BYTES,
    DEFAULT_MAX_OLEAN_BYTES,
    FailureKind,
    OleanEntry,
    OleanSidecar,
    ResourcePolicy,
    UnverifiableError,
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

type SandboxWrapper = Callable[[tuple[str, ...], SandboxPaths], tuple[str, ...]]


@dataclass(frozen=True, slots=True, kw_only=True)
class CompileContext:
    """Inputs required to compile one artifact's Lean files into trusted storage."""

    toolchain: ToolchainInfo
    policy: ResourcePolicy
    deadline: float | None
    wrap_sandbox: SandboxWrapper
    mathlib_configured: bool
    timeout_override: float | None = None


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
    state: dict[str, int] = {}
    order: list[str] = []

    def visit(path: str) -> None:
        current = state.get(path, 0)
        if current == 1:
            raise VerificationFailure(f"cyclic intra-artifact Lean import involving '{path}'")
        if current == 2:
            return
        state[path] = 1
        for dep_path in deps[path]:
            visit(dep_path)
        state[path] = 2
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
            set_tree_writable(dirs.ro_src_dir)


@dataclass(frozen=True, slots=True)
class _CompileDirs:
    ro_deps_dir: Path
    ro_src_dir: Path
    work_dir: Path
    out_dir: Path
    home_dir: Path
    tmp_dir: Path


def _prepare_compile_dirs(
    compile_root: Path,
    lean_files: tuple[SourceFile, ...],
    dep_oleans: tuple[OleanEntry, ...],
) -> _CompileDirs:
    dirs = _CompileDirs(
        ro_deps_dir=compile_root / "ro_deps",
        ro_src_dir=compile_root / "ro_src",
        work_dir=compile_root / "work",
        out_dir=compile_root / "work" / "out",
        home_dir=compile_root / "work" / "home",
        tmp_dir=compile_root / "work" / "tmp",
    )
    for directory in (
        dirs.ro_deps_dir,
        dirs.ro_src_dir,
        dirs.out_dir,
        dirs.home_dir,
        dirs.tmp_dir,
    ):
        directory.mkdir(parents=True, exist_ok=True)
    for source_file in lean_files:
        destination = dirs.ro_src_dir / source_file.path
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(source_file.content, encoding="utf-8")
    materialize_oleans(dirs.ro_deps_dir, dep_oleans)
    set_tree_readonly(dirs.ro_deps_dir)
    set_tree_readonly(dirs.ro_src_dir)
    return dirs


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
    clean_env = clean_subprocess_env(
        lean_path=os.pathsep.join(map(str, search_dirs)),
        home_dir=dirs.home_dir,
        tmp_dir=dirs.tmp_dir,
    )
    sandbox_paths = SandboxPaths(
        writable_dir=dirs.work_dir,
        ro_deps_dir=dirs.ro_deps_dir,
        sysroot=context.toolchain.sysroot,
        library_paths=context.toolchain.library_paths,
        extra_ro_paths=(dirs.ro_src_dir,),
        max_tmpfs_bytes=context.policy.max_tmpfs_bytes,
    )
    compiled: list[OleanEntry] = []
    artifact_bytes = 0
    for rel_path in ordered_paths:
        entry = _compile_single_file(
            rel_path=rel_path,
            dirs=dirs,
            trusted_out_dir=trusted_out_dir,
            clean_env=clean_env,
            sandbox_paths=sandbox_paths,
            context=context,
        )
        artifact_bytes += entry.total_bytes()
        if artifact_bytes > context.policy.max_artifact_olean_bytes:
            limit = context.policy.max_artifact_olean_bytes
            raise UnverifiableError(
                f"artifact compiled output exceeded {limit} bytes",
                failure_kind=FailureKind.OLEAN_SIZE_LIMIT,
            )
        compiled.append(entry)
    return tuple(compiled)


def _compile_single_file(
    *,
    rel_path: str,
    dirs: _CompileDirs,
    trusted_out_dir: Path,
    clean_env: dict[str, str],
    sandbox_paths: SandboxPaths,
    context: CompileContext,
) -> OleanEntry:
    src_file = dirs.ro_src_dir / rel_path
    out_olean = dirs.out_dir / Path(rel_path).with_suffix(".olean")
    out_olean.parent.mkdir(parents=True, exist_ok=True)
    raw_args = (
        context.toolchain.lean_exe,
        f"--root={dirs.ro_src_dir}",
        "-D",
        "autoImplicit=false",
        "-D",
        "relaxedAutoImplicit=false",
        "-o",
        str(out_olean),
        str(src_file),
    )
    timeout = (
        context.timeout_override
        if context.timeout_override is not None
        else context.policy.timeout_seconds
    )
    run_lean_process(
        ProcessRunRequest(
            args=context.wrap_sandbox(raw_args, sandbox_paths),
            cwd=dirs.work_dir,
            env=clean_env,
            label=f"compiling '{rel_path}'",
            timeout_seconds=timeout,
            deadline=context.deadline,
            failure_is_unverifiable=False,
            mathlib_configured=context.mathlib_configured,
            max_output_bytes=context.policy.max_output_bytes,
            memory_max_bytes=context.policy.memory_max_bytes,
            max_tmpfs_bytes=context.policy.max_tmpfs_bytes,
            max_pids=context.policy.max_pids,
            cgroup_root=context.policy.cgroup_root,
            redact_paths=(dirs.work_dir.parent,),
        )
    )
    return _collect_compiled_outputs(
        rel_path=rel_path,
        out_olean=out_olean,
        out_dir=dirs.out_dir,
        trusted_out_dir=trusted_out_dir,
        max_olean_bytes=context.policy.max_olean_bytes,
    )


def _collect_compiled_outputs(
    *,
    rel_path: str,
    out_olean: Path,
    out_dir: Path,
    trusted_out_dir: Path,
    max_olean_bytes: int,
) -> OleanEntry:
    trusted_olean = trusted_out_dir / Path(rel_path).with_suffix(".olean")
    trusted_olean.parent.mkdir(parents=True, exist_ok=True)
    size_bytes, digest = copy_regular_file_nofollow(
        out_olean,
        trusted_olean,
        root_dir=out_dir,
        rel_path=rel_path,
        max_bytes=max_olean_bytes,
    )
    sidecars = _collect_sidecars(
        rel_path=rel_path,
        out_olean=out_olean,
        trusted_olean=trusted_olean,
        out_dir=out_dir,
        max_olean_bytes=max_olean_bytes,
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
    max_olean_bytes: int,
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
            max_bytes=max_olean_bytes,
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
        if existing is not None:
            if existing != entry.path:
                raise VerificationFailure(
                    f"conflicting compiled modules for '{entry.module}' in dependency closure"
                )
            continue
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


def stream_file_sha256(
    path: Path,
    *,
    max_bytes: int | None = None,
) -> tuple[str, int]:
    """Stream-hash `path` with SHA-256, enforcing an optional byte cap."""
    hasher = hashlib.sha256()
    total = 0
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            total += len(chunk)
            if max_bytes is not None and total > max_bytes:
                raise UnverifiableError(
                    f"file '{path.name}' exceeded {max_bytes} byte limit",
                    failure_kind=FailureKind.OLEAN_SIZE_LIMIT,
                )
            hasher.update(chunk)
    return hasher.hexdigest(), total


def file_sha256(path: Path) -> str:
    """Stream-hash a file with SHA-256 and return the lowercase hex digest."""
    digest, _ = stream_file_sha256(path)
    return digest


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
    max_bytes: int = DEFAULT_MAX_OLEAN_BYTES,
) -> tuple[int, str]:
    """Copy a regular file without following symlinks, enforcing `max_bytes` while streaming."""
    if src.is_symlink() or not src.is_file():
        raise VerificationFailure(f"Lean did not produce expected regular olean for '{rel_path}'")
    if not src.resolve().is_relative_to(root_dir.resolve()):
        raise VerificationFailure(f"compiled olean for '{rel_path}' escaped output directory")
    fd = _open_regular_nofollow(src, rel_path, max_bytes=max_bytes)
    return _stream_fd_to_dest(fd, dst, rel_path=rel_path, max_bytes=max_bytes)


def _open_regular_nofollow(src: Path, rel_path: str, *, max_bytes: int) -> int:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(src, flags)
    except OSError as error:
        raise VerificationFailure(
            f"failed to open compiled olean for '{rel_path}': {error}"
        ) from error
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        os.close(fd)
        raise VerificationFailure(f"compiled olean for '{rel_path}' is not a regular file")
    if st.st_size > max_bytes:
        os.close(fd)
        raise UnverifiableError(
            f"compiled olean for '{rel_path}' exceeded {max_bytes} byte limit",
            failure_kind=FailureKind.OLEAN_SIZE_LIMIT,
        )
    return fd


def _stream_fd_to_dest(
    fd: int,
    dst: Path,
    *,
    rel_path: str,
    max_bytes: int,
) -> tuple[int, str]:
    hasher = hashlib.sha256()
    total_bytes = 0
    try:
        with os.fdopen(fd, "rb") as reader, dst.open("wb") as writer:
            fd = -1
            for chunk in iter(lambda: reader.read(65536), b""):
                total_bytes += len(chunk)
                if total_bytes > max_bytes:
                    raise UnverifiableError(
                        f"compiled olean for '{rel_path}' exceeded {max_bytes} byte limit",
                        failure_kind=FailureKind.OLEAN_SIZE_LIMIT,
                    )
                hasher.update(chunk)
                writer.write(chunk)
    except OSError as error:
        dst.unlink(missing_ok=True)
        raise VerificationFailure(
            f"failed copying compiled olean for '{rel_path}': {error}"
        ) from error
    except UnverifiableError:
        dst.unlink(missing_ok=True)
        raise
    finally:
        if fd >= 0:
            os.close(fd)
    return total_bytes, hasher.hexdigest()


def set_tree_readonly(root: Path, *, preserve_executable: bool = False) -> None:
    """Recursively mark files and directories under `root` read-only."""
    for dirpath, _dirnames, filenames in os.walk(root):
        for filename in filenames:
            file_path = Path(dirpath) / filename
            if file_path.is_symlink():
                continue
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
            file_path = Path(dirpath) / filename
            if not file_path.is_symlink():
                os.chmod(file_path, 0o644)


__all__ = [
    "DEFAULT_MAX_ARTIFACT_OLEAN_BYTES",
    "DEFAULT_MAX_OLEAN_BYTES",
    "CompileContext",
    "collect_upstream_oleans",
    "compile_artifact_files",
    "copy_regular_file_nofollow",
    "extract_imports",
    "file_sha256",
    "materialize_oleans",
    "order_artifact_lean_files",
    "set_tree_readonly",
    "set_tree_writable",
    "stream_file_sha256",
    "verify_olean_digests",
]
