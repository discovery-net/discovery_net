"""Iterative intra-artifact Lean compilation ordering and isolated compilation."""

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
from discovery_net.verification.toolchain import ToolchainPaths
from discovery_net.verification.workspace import CompilationWorkspace, compilation_workspace

_IMPORT_LINE_RE: Final = re.compile(
    r"^\s*(?:(?:public|private)\s+)?(?:meta\s+)?import\s+(?:all\s+)?([A-Za-z0-9_.]+)"
)


class _VisitState(Enum):
    UNVISITED = auto()
    VISITING = auto()
    VISITED = auto()


class _FramePhase(Enum):
    ENTER = auto()
    EXIT = auto()


@dataclass(frozen=True, slots=True, kw_only=True)
class CompileContext:
    """Inputs required to compile one artifact's Lean files into trusted storage."""

    toolchain: ToolchainPaths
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
    """Return an iterative deterministic topological compile order placing `entrypoint` last."""
    deps = _intra_artifact_dependencies(lean_files, entrypoint)
    if entrypoint not in deps:
        raise VerificationFailure(f"entrypoint '{entrypoint}' is missing from artifact Lean files")
    visit_states: dict[str, _VisitState] = {}
    order: list[str] = []
    roots = [*(f.path for f in lean_files if f.path != entrypoint), entrypoint]
    for root in roots:
        _visit_iterative(root, deps, visit_states, order)
    return tuple(order)


def _visit_iterative(
    start: str,
    deps: dict[str, tuple[str, ...]],
    visit_states: dict[str, _VisitState],
    order: list[str],
) -> None:
    if visit_states.get(start, _VisitState.UNVISITED) is _VisitState.VISITED:
        return
    stack: list[tuple[str, _FramePhase]] = [(start, _FramePhase.ENTER)]
    while stack:
        path, phase = stack.pop()
        if phase is _FramePhase.EXIT:
            visit_states[path] = _VisitState.VISITED
            order.append(path)
            continue
        current = visit_states.get(path, _VisitState.UNVISITED)
        if current is _VisitState.VISITED:
            continue
        if current is _VisitState.VISITING:
            raise VerificationFailure(f"cyclic intra-artifact Lean import involving '{path}'")
        visit_states[path] = _VisitState.VISITING
        stack.append((path, _FramePhase.EXIT))
        _push_unvisited_deps(stack, deps[path], visit_states)


def _push_unvisited_deps(
    stack: list[tuple[str, _FramePhase]],
    dep_paths: tuple[str, ...],
    visit_states: dict[str, _VisitState],
) -> None:
    for dep_path in reversed(dep_paths):
        dep_state = visit_states.get(dep_path, _VisitState.UNVISITED)
        if dep_state is _VisitState.VISITING:
            raise VerificationFailure(f"cyclic intra-artifact Lean import involving '{dep_path}'")
        if dep_state is _VisitState.UNVISITED:
            stack.append((dep_path, _FramePhase.ENTER))


def _intra_artifact_dependencies(
    lean_files: tuple[SourceFile, ...],
    entrypoint: str,
) -> dict[str, tuple[str, ...]]:
    mod_to_path: dict[str, str] = {}
    for source_file in lean_files:
        module = LeanModuleLayout.from_source_path(source_file.path).module_name
        if module in mod_to_path:
            raise VerificationFailure(f"duplicate Lean module '{module}' in artifact files")
        mod_to_path[module] = source_file.path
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
    out_olean = _safe_output_olean_path(workspace, layout)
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


def _safe_output_olean_path(workspace: CompilationWorkspace, layout: LeanModuleLayout) -> Path:
    current = workspace.output
    for part in layout.olean_rel_path.parts:
        current = current / part
        if current.is_symlink():
            raise VerificationFailure(
                f"untrusted symlink detected in output path for '{layout.rel_path}'"
            )
    try:
        return workspace.output_olean(layout)
    except ValueError as error:
        raise VerificationFailure(
            f"compiled output path for '{layout.rel_path}' escaped workspace: {error}"
        ) from error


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
