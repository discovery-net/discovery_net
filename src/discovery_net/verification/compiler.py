"""Determine deterministic within-artifact compilation order."""

from __future__ import annotations

import os
import re
import tempfile
from dataclasses import dataclass
from enum import Enum, auto
from pathlib import Path
from typing import Final

from discovery_net.knowledge_graph import (
    Contribution,
    SourceFile,
)

from .artifacts import (
    _clean_subprocess_env,
    _copy_regular_file_nofollow,
    _file_sha256,
    _materialize_oleans,
    _OleanEntry,
)
from .certificates import FailureKind, _VerificationFailure
from .certificates import _UnverifiableError as _UnverifiableError
from .process_limits import Limits, deadline_for, run
from .sandbox import _wrap_with_os_sandbox, scratch_root
from .toolchain import _ToolchainInfo

_IMPORT_LINE_RE: Final = re.compile(
    r"^\s*(?:(?:public|private)\s+)?(?:meta\s+)?import\s+(?:all\s+)?([A-Za-z0-9_.]+)"
)


class _VisitState(Enum):
    UNVISITED = auto()
    VISITING = auto()
    VISITED = auto()


def _path_to_module(path: str) -> str:
    return path[: -len(".lean")].replace("/", ".")


def _extract_imports(content: str) -> tuple[str, ...]:
    imports: list[str] = []
    for line in content.splitlines():
        match = _IMPORT_LINE_RE.match(line)
        if match is not None:
            imports.append(match.group(1))
    return tuple(imports)


def _order_artifact_lean_files(
    *,
    lean_files: tuple[SourceFile, ...],
    entrypoint: str,
) -> tuple[str, ...]:
    mod_to_path = {_path_to_module(f.path): f.path for f in lean_files}
    deps: dict[str, tuple[str, ...]] = {}
    for source_file in lean_files:
        local_deps = tuple(
            mod_to_path[mod] for mod in _extract_imports(source_file.content) if mod in mod_to_path
        )
        if source_file.path != entrypoint and entrypoint in local_deps:
            raise _VerificationFailure(
                f"helper file '{source_file.path}' must not import entrypoint '{entrypoint}'"
            )
        deps[source_file.path] = local_deps

    # Topological sort with deterministic lexical tie-breaking, placing entrypoint last
    state: dict[str, _VisitState] = {}
    order: list[str] = []

    def visit(path: str) -> None:
        current_state = state.get(path, _VisitState.UNVISITED)
        if current_state is _VisitState.VISITING:
            raise _VerificationFailure(f"cyclic intra-artifact Lean import involving '{path}'")
        if current_state is _VisitState.VISITED:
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


def _collect(rel: str, out: Path, dest: Path, limits: Limits) -> _OleanEntry:
    src = out / Path(rel).with_suffix(".olean")
    dst = dest / Path(rel).with_suffix(".olean")
    dst.parent.mkdir(exist_ok=True, parents=True)
    _copy_regular_file_nofollow(src, dst, root_dir=out, rel_path=rel, cap=limits.max_olean_bytes)
    sides = []
    for suffix in (".server", ".private"):
        companion = Path(str(src) + suffix)
        if companion.exists() or companion.is_symlink():
            path = Path(str(dst) + suffix)
            _copy_regular_file_nofollow(
                companion, path, root_dir=out, rel_path=rel, cap=limits.max_olean_bytes
            )
            sides.append((suffix, path, _file_sha256(path)))
    return _OleanEntry(_path_to_module(rel), dst, _file_sha256(dst), tuple(sides))


@dataclass(frozen=True)
class Runtime:
    tool: _ToolchainInfo
    limits: Limits
    deadline: float
    timeout: float
    unsafe: bool

    def execute(
        self,
        args: tuple[str, ...],
        work: Path,
        inputs: Path,
        paths: tuple[Path, ...],
        libs: tuple[Path, ...],
        label: str,
        *,
        compiler: bool = False,
    ) -> None:
        cmd = _wrap_with_os_sandbox(
            args,
            writable_dir=work,
            ro_deps_dir=inputs,
            sysroot=self.tool.sysroot,
            library_paths=(*self.tool.library_paths, *paths),
            allow_unsandboxed=self.unsafe,
        )
        env = _clean_subprocess_env(
            lean_path=os.pathsep.join(map(str, libs)),
            home_dir=work,
            shared_lib_dir=self.tool.libdir,
            tmp_dir=work,
        )
        end = deadline_for(self.deadline, self.timeout)
        code, output = run(cmd, work, env, label, end, self.limits, isolated=not self.unsafe)
        if code == 0:
            return
        if compiler and code == 1 and any(line.startswith(b"{") for line in output.splitlines()):
            raise _VerificationFailure(f"Lean rejected source while {label}")
        raise _UnverifiableError(f"process failed while {label}", FailureKind.SANDBOX_UNAVAILABLE)

    def scratch(self) -> tempfile.TemporaryDirectory[str]:
        return tempfile.TemporaryDirectory(
            dir=scratch_root(self.limits.max_tmpfs_bytes, not self.unsafe)
        )

    def compile_one(self, rel: str, work: Path, src: Path, deps: Path, dest: Path) -> _OleanEntry:
        out = work / Path(rel).with_suffix(".olean")
        out.parent.mkdir(exist_ok=True, parents=True)
        args = (
            self.tool.lean_exe,
            "-j1",
            "--json",
            f"--root={src}",
            "-DautoImplicit=false",
            "-DrelaxedAutoImplicit=false",
            "-o",
            str(out),
            str(src / rel),
        )
        self.execute(
            args,
            work,
            deps,
            (src,),
            (self.tool.libdir, *self.tool.library_paths, deps, work),
            f"compiling '{rel}'",
            compiler=True,
        )
        return _collect(rel, work, dest, self.limits)

    def _stage_sources(self, src: Path, files: tuple[SourceFile, ...]) -> None:
        mathlib_configured = bool(self.tool.mathlib.libraries)
        for file in files:
            path = src / file.path
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(file.content)
            if not mathlib_configured and any(
                i.split(".")[0] == "Mathlib" for i in _extract_imports(file.content)
            ):
                raise _UnverifiableError(
                    "Mathlib unavailable. Pass --mathlib-root.", FailureKind.MATHLIB_UNAVAILABLE
                )

    def compile(
        self, contribution: Contribution, deps: tuple[_OleanEntry, ...], dest: Path
    ) -> tuple[_OleanEntry, ...]:
        assert contribution.lean
        files = tuple(f for f in contribution.files if f.path.endswith(".lean"))
        ordered = _order_artifact_lean_files(
            lean_files=files, entrypoint=contribution.lean.entrypoint
        )
        with tempfile.TemporaryDirectory() as stage, self.scratch() as scratch:
            src = Path(stage).resolve() / "src"
            dep = src.parent / "deps"
            dep.mkdir()
            _materialize_oleans(dep, deps)
            self._stage_sources(src, files)
            entries = []
            remaining = self.limits.max_artifact_olean_bytes
            for rel in ordered:
                entry = self.compile_one(rel, Path(scratch).resolve(), src, dep, dest)
                remaining -= entry.path.stat().st_size + sum(
                    p.stat().st_size for _, p, _ in entry.sidecars
                )
                if remaining < 0:
                    raise _UnverifiableError("aggregate olean limit", FailureKind.OLEAN_SIZE_LIMIT)
                entries.append(entry)
            return tuple(entries)
