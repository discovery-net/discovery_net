"""Context-intrinsic per-artifact validation and source compilation ordering.

Validates individual artifact fields, refs, local edge uniqueness, source paths,
Lean header imports, and deterministic intra-artifact Kahn compilation order,
plus context artifact indexing.

Excludes all graph-level or context-dependent checks: edge-role compatibility
across ``by_ref``, cycle detection across artifacts, scope merging, premise
propagation, and caller ``Observation`` inspection belong outside this module.
"""

import heapq
from dataclasses import dataclass
from typing import Literal, assert_never

from ..budget import Budget
from ..models import Artifact, Axiom, Claim, Definition, Proof, Ref, Refutation, Source
from . import _imports
from ._modules import (
    MAX_REF_LEN,
    ModuleError,
    index_artifact_modules,
    is_library_module,
    is_reserved_root,
)

type IntrinsicCause = Literal[
    "invalid_artifact",
    "invalid_edge",
    "cycle",
    "unsupported_import",
    "module_collision",
]


@dataclass(frozen=True, slots=True)
class IntrinsicError:
    """Per-artifact intrinsic validation error."""

    cause: IntrinsicCause


@dataclass(frozen=True, slots=True)
class IntrinsicOk:
    """Validated context-intrinsic metadata for a single artifact."""

    toolchain: str
    compilation_order: tuple[Source, ...]
    mod_to_folded: dict[str, str]
    external_needed: tuple[str, ...]
    has_reserved_external: bool
    dependencies: tuple[Ref, ...]
    assumptions: tuple[Ref, ...]
    target: Ref | None
    all_edges: tuple[Ref, ...]


type IntrinsicResult = IntrinsicOk | IntrinsicError


def _valid_utf8(text: str) -> bool:
    if text.isascii():
        return True
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def valid_ref(value: str) -> bool:
    """Returns whether ``value`` is a well-formed, non-blank UTF-8 ``Ref``."""
    if not value or len(value) > MAX_REF_LEN or "\x00" in value or not value.strip():
        return False
    return _valid_utf8(value)


def valid_nonblank(value: str) -> bool:
    """Returns whether ``value`` is non-blank UTF-8 without NUL bytes."""
    if not value or "\x00" in value or not value.strip():
        return False
    return _valid_utf8(value)


def _valid_refs(refs: tuple[Ref, ...]) -> bool:
    return all(valid_ref(item) for item in refs)


def artifact_edges(
    artifact: Artifact,
) -> tuple[tuple[Ref, ...], tuple[Ref, ...], Ref | None]:
    """Returns raw ``(dependencies, assumptions, target)`` edges of ``artifact``."""
    match artifact:
        case Definition() | Claim() | Axiom():
            return artifact.dependencies, (), None
        case Proof(dependencies=deps, assumptions=assumps, target=target):
            return deps, assumps, target
        case Refutation(dependencies=deps, assumptions=assumps, target=target):
            return deps, assumps, target
        case _:
            assert_never(artifact)


def safe_raw_edges(artifact: Artifact) -> tuple[Ref, ...]:
    """Returns all syntactically valid raw edge refs of ``artifact`` in role order."""
    deps, assumps, target = artifact_edges(artifact)
    edges = [item for item in (*deps, *assumps) if valid_ref(item)]
    if target is not None and valid_ref(target):
        edges.append(target)
    return tuple(edges)


def index_artifacts(
    artifacts: tuple[Artifact, ...],
) -> tuple[dict[Ref, Artifact], int]:
    """Indexes context artifacts by unique validated ref and counts total source files."""
    by_ref: dict[Ref, Artifact] = {}
    total_files = 0
    for item in artifacts:
        if not valid_ref(item.ref):
            raise ValueError("invalid artifact ref")
        if item.ref in by_ref:
            raise ValueError("duplicate_ref")
        by_ref[item.ref] = item
        total_files += len(item.sources)
    return by_ref, total_files


def _extract_edges(
    artifact: Artifact,
) -> tuple[tuple[Ref, ...], tuple[Ref, ...], Ref | None] | None:
    deps, assumps, target = artifact_edges(artifact)
    if not _valid_refs(deps) or not _valid_refs(assumps):
        return None
    if target is not None and not valid_ref(target):
        return None
    return deps, assumps, target


def _check_local_edges(
    ref: Ref,
    deps: tuple[Ref, ...],
    assumps: tuple[Ref, ...],
    target: Ref | None,
) -> tuple[Ref, ...] | None:
    seen: set[Ref] = {ref}
    ordered: list[Ref] = []
    for edge in (*deps, *assumps):
        if edge in seen:
            return None
        seen.add(edge)
        ordered.append(edge)
    if target is not None:
        if target in seen:
            return None
        ordered.append(target)
    return tuple(ordered)


def _add_local_edges(
    mod: str,
    imports: tuple[str, ...],
    mod_to_src: dict[str, Source],
    dependents: dict[str, list[str]],
    indegree: dict[str, int],
) -> bool:
    src_path = mod_to_src[mod].path
    for imp in imports:
        if imp not in mod_to_src:
            continue
        if imp == mod:
            return False
        dep_path = mod_to_src[imp].path
        dependents[dep_path].append(src_path)
        indegree[src_path] += 1
    return True


def _release_dependents(
    children: list[str],
    indegree: dict[str, int],
    heap: list[str],
) -> None:
    for nxt in children:
        indegree[nxt] -= 1
        if indegree[nxt] == 0:
            heapq.heappush(heap, nxt)


def _drain_kahn_heap(
    heap: list[str],
    dependents: dict[str, list[str]],
    indegree: dict[str, int],
    path_to_src: dict[str, Source],
) -> list[Source]:
    order: list[Source] = []
    while heap:
        path = heapq.heappop(heap)
        order.append(path_to_src[path])
        _release_dependents(dependents[path], indegree, heap)
    return order


def _kahn_order(
    mod_to_src: dict[str, Source],
    mod_imports: dict[str, tuple[str, ...]],
) -> tuple[Source, ...] | None:
    path_to_src = {src.path: src for src in mod_to_src.values()}
    indegree: dict[str, int] = {src.path: 0 for src in mod_to_src.values()}
    dependents: dict[str, list[str]] = {src.path: [] for src in mod_to_src.values()}
    for mod, imports in mod_imports.items():
        if not _add_local_edges(mod, imports, mod_to_src, dependents, indegree):
            return None
    heap = [path for path, deg in indegree.items() if deg == 0]
    heapq.heapify(heap)
    order = _drain_kahn_heap(heap, dependents, indegree, path_to_src)
    return tuple(order) if len(order) == len(mod_to_src) else None


def _read_basic_fields(
    artifact: Artifact,
) -> tuple[str, str, tuple[Source, ...]] | None:
    if not valid_nonblank(artifact.toolchain) or not valid_nonblank(artifact.entrypoint):
        return None
    if not artifact.sources:
        return None
    if not isinstance(artifact, Definition) and not valid_nonblank(artifact.declaration):
        return None
    return artifact.toolchain, artifact.entrypoint, artifact.sources


def _collect_external_imports(
    imps: tuple[str, ...],
    mod_to_src: dict[str, Source],
    toolchain: str,
    external: dict[str, None],
) -> bool:
    has_reserved = False
    for imp in imps:
        if imp in mod_to_src or is_library_module(imp, toolchain) or imp in external:
            continue
        external[imp] = None
        if is_reserved_root(imp.partition(".")[0]):
            has_reserved = True
    return has_reserved


def _scan_artifact_imports(
    mod_to_src: dict[str, Source],
    toolchain: str,
    budget: Budget,
) -> tuple[dict[str, tuple[str, ...]], tuple[str, ...], bool]:
    mod_imports: dict[str, tuple[str, ...]] = {}
    external: dict[str, None] = {}
    has_reserved = False
    for mod, src in mod_to_src.items():
        imps = _imports.extract_imports(src, budget=budget)
        mod_imports[mod] = imps
        if _collect_external_imports(imps, mod_to_src, toolchain, external):
            has_reserved = True
    return mod_imports, tuple(external), has_reserved


def compute_intrinsic(ref: Ref, artifact: Artifact, budget: Budget) -> IntrinsicResult:
    """Validates one artifact's context-intrinsic properties and compilation order."""
    fields = _read_basic_fields(artifact)
    edges = _extract_edges(artifact)
    if fields is None or edges is None:
        return IntrinsicError("invalid_artifact")
    toolchain, entrypoint, sources = fields
    deps, assumps, target = edges
    try:
        mod_to_src, mod_to_folded = index_artifact_modules(sources)
    except ModuleError as err:
        return IntrinsicError(err.cause)
    if not any(src.path == entrypoint for src in mod_to_src.values()):
        return IntrinsicError("invalid_artifact")
    all_edges = _check_local_edges(ref, deps, assumps, target)
    if all_edges is None:
        return IntrinsicError("invalid_edge")
    try:
        mod_imports, external_needed, has_reserved = _scan_artifact_imports(
            mod_to_src, toolchain, budget
        )
    except _imports.HeaderError as err:
        return IntrinsicError(err.cause)
    order = _kahn_order(mod_to_src, mod_imports)
    if order is None:
        return IntrinsicError("cycle")
    return IntrinsicOk(
        toolchain=toolchain,
        compilation_order=order,
        mod_to_folded=mod_to_folded,
        external_needed=external_needed,
        has_reserved_external=has_reserved,
        dependencies=deps,
        assumptions=assumps,
        target=target,
        all_edges=all_edges,
    )
