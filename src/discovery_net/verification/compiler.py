"""Lean source compilation ordering and isolated module compilation orchestration."""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum, auto
from pathlib import Path
from typing import Final

from discovery_net.knowledge_graph import Contribution, SourceFile
from discovery_net.verification.artifacts import (
    LeanModuleLayout,
    copy_regular_file_nofollow,
)
from discovery_net.verification.certificates import (
    DEFAULT_COMPILER_FLAGS,
    OleanEntry,
    OleanSidecar,
    PipelineCounters,
    ResourcePolicy,
    VerificationFailure,
)
from discovery_net.verification.execution import ExecutionPlan, run_planned_process
from discovery_net.verification.toolchain import ToolchainInfo
from discovery_net.verification.workspace import CompilationWorkspace, compilation_workspace

_IMPORT_LINE_RE: Final = re.compile(
    r"^\s*(?:(?:public|private)\s+)?(?:meta\s+)?import\s+(?:all\s+)?([A-Za-z0-9_.]+)"
)


class _VisitState(Enum):
    UNVISITED = auto()
    VISITING = auto()
    VISITED = auto()


@dataclass(frozen=True, slots=True, kw_only=True)
class CompileContext:
    """Inputs required to compile one artifact's Lean files into trusted storage."""

    toolchain: ToolchainInfo
    policy: ResourcePolicy
    deadline: float | None
    timeout_override: float | None = None
    counters: PipelineCounters | None = None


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
    mod_to_path = {
        LeanModuleLayout.from_source_path(f.path).module_name: f.path for f in lean_files
    }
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
    """Compile all `.lean` files for `contribution` inside an isolated workspace."""
    if contribution.lean is None:
        raise VerificationFailure("contribution has no LeanSpec")
    lean_files = tuple(f for f in contribution.files if f.path.endswith(".lean"))
    ordered_paths = order_artifact_lean_files(
        lean_files=lean_files,
        entrypoint=contribution.lean.entrypoint,
    )
    with compilation_workspace(lean_files, dep_oleans, counters=context.counters) as workspace:
        plan = ExecutionPlan.for_compilation(
            workspace=workspace,
            toolchain=context.toolchain,
            policy=context.policy,
            timeout_override=context.timeout_override,
        )
        return _compile_ordered_paths(
            ordered_paths=ordered_paths,
            workspace=workspace,
            plan=plan,
            trusted_out_dir=trusted_out_dir,
            context=context,
        )


def _compile_ordered_paths(
    *,
    ordered_paths: tuple[str, ...],
    workspace: CompilationWorkspace,
    plan: ExecutionPlan,
    trusted_out_dir: Path,
    context: CompileContext,
) -> tuple[OleanEntry, ...]:
    return tuple(
        _compile_single_file(
            layout=LeanModuleLayout.from_source_path(rel_path),
            workspace=workspace,
            plan=plan,
            trusted_out_dir=trusted_out_dir,
            context=context,
        )
        for rel_path in ordered_paths
    )


def _compile_single_file(
    *,
    layout: LeanModuleLayout,
    workspace: CompilationWorkspace,
    plan: ExecutionPlan,
    trusted_out_dir: Path,
    context: CompileContext,
) -> OleanEntry:
    src_file = workspace.source_file(layout)
    out_olean = workspace.output_olean(layout)
    out_olean.parent.mkdir(parents=True, exist_ok=True)
    compiler_args = (
        context.toolchain.lean_exe,
        f"--root={workspace.sources}",
        *DEFAULT_COMPILER_FLAGS,
        "-o",
        str(out_olean),
        str(src_file),
    )
    if context.counters is not None:
        context.counters.compiler_invocations += 1
    run_planned_process(
        compiler_args,
        plan,
        label=f"compiling '{layout.rel_path}'",
        deadline=context.deadline,
    )
    return _collect_compiled_outputs(
        layout=layout,
        out_dir=workspace.output,
        trusted_out_dir=trusted_out_dir,
    )


def _collect_compiled_outputs(
    *,
    layout: LeanModuleLayout,
    out_dir: Path,
    trusted_out_dir: Path,
) -> OleanEntry:
    out_olean = layout.olean_path(out_dir)
    trusted_olean = layout.olean_path(trusted_out_dir)
    trusted_olean.parent.mkdir(parents=True, exist_ok=True)
    size_bytes, digest = copy_regular_file_nofollow(
        out_olean,
        trusted_olean,
        root_dir=out_dir,
        rel_path=layout.rel_path,
    )
    sidecars = _collect_sidecars(layout=layout, out_dir=out_dir, trusted_out_dir=trusted_out_dir)
    return OleanEntry(
        module=layout.module_name,
        path=trusted_olean,
        sha256=digest,
        sidecars=sidecars,
        size_bytes=size_bytes,
    )


def _collect_sidecars(
    *,
    layout: LeanModuleLayout,
    out_dir: Path,
    trusted_out_dir: Path,
) -> tuple[OleanSidecar, ...]:
    sidecars: list[OleanSidecar] = []
    for suffix, out_sidecar in layout.companion_paths(out_dir):
        if not out_sidecar.exists() and not out_sidecar.is_symlink():
            continue
        trusted_sidecar = layout.companion_path(trusted_out_dir, suffix)
        side_size, side_digest = copy_regular_file_nofollow(
            out_sidecar,
            trusted_sidecar,
            root_dir=out_dir,
            rel_path=f"{layout.rel_path}{suffix}",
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
