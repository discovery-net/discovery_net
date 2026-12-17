"""Determine deterministic within-artifact compilation order."""

from __future__ import annotations

import re
from typing import Final

from discovery_net.knowledge_graph import (
    SourceFile,
)

from .certificates import _VerificationFailure

_IMPORT_LINE_RE: Final = re.compile(
    r"^\s*(?:(?:public|private)\s+)?(?:meta\s+)?import\s+(?:all\s+)?([A-Za-z0-9_.]+)"
)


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
    state: dict[str, int] = {}
    order: list[str] = []

    def visit(path: str) -> None:
        current_state = state.get(path, 0)
        if current_state == 1:
            raise _VerificationFailure(f"cyclic intra-artifact Lean import involving '{path}'")
        if current_state == 2:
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
