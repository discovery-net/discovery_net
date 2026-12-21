"""Context-intrinsic per-artifact validation and source compilation ordering.

Validates individual artifact fields, refs, local edge uniqueness, source paths,
Lean header imports, and deterministic intra-artifact topological compilation
order, plus context artifact indexing.

Excludes all graph-level or context-dependent checks: edge-role compatibility
across ``by_ref``, cycle detection across artifacts, scope merging, premise
propagation, and caller ``Observation`` inspection belong outside this module.
"""

import heapq
from dataclasses import dataclass
from graphlib import CycleError, TopologicalSorter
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
    is_valid_utf8,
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
    """Computed context-intrinsic metadata for a single artifact.

    Stores only computed outputs rather than mirroring fields already available
    on ``Artifact`` (such as ``toolchain``, ``dependencies``, ``assumptions``,
    or ``target``).
    """

    compilation_order: tuple[Source, ...]
    mod_to_folded: dict[str, str]
    external_needed: tuple[str, ...]
    has_reserved_external: bool
    all_edges: tuple[Ref, ...]


type IntrinsicResult = IntrinsicOk | IntrinsicError


def valid_ref(value: str) -> bool:
    """Returns whether ``value`` is a well-formed, non-blank UTF-8 ``Ref``."""
    if not value or len(value) > MAX_REF_LEN or "\x00" in value or not value.strip():
        return False
    return is_valid_utf8(value)


def valid_nonblank(value: str) -> bool:
    """Returns whether ``value`` is non-blank UTF-8 without NUL bytes."""
    if not value or "\x00" in value or not value.strip():
        return False
    return is_valid_utf8(value)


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


def _has_valid_basic_fields(artifact: Artifact) -> bool:
    if not valid_nonblank(artifact.toolchain) or not valid_nonblank(artifact.entrypoint):
        return False
    if not artifact.sources:
        return False
    return isinstance(artifact, Definition) or valid_nonblank(artifact.declaration)


def _extract_edges(
    artifact: Artifact,
) -> tuple[tuple[Ref, ...], tuple[Ref, ...], Ref | None] | None:
    deps, assumps, target = artifact_edges(artifact)
    if not all(valid_ref(item) for item in (*deps, *assumps)):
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


def _topo_order(
    mod_to_src: dict[str, Source],
    mod_imports: dict[str, tuple[str, ...]],
) -> tuple[Source, ...] | None:
    if len(mod_to_src) == 1:
        mod, src = next(iter(mod_to_src.items()))
        return None if mod in mod_imports[mod] else (src,)
    path_to_src = {src.path: src for src in mod_to_src.values()}
    sorter: TopologicalSorter[str] = TopologicalSorter()
    for mod, src in mod_to_src.items():
        local_deps = [mod_to_src[imp].path for imp in mod_imports[mod] if imp in mod_to_src]
        sorter.add(src.path, *local_deps)
    try:
        sorter.prepare()
    except CycleError:
        return None
    heap = list(sorter.get_ready())
    heapq.heapify(heap)
    order: list[Source] = []
    while heap:
        path = heapq.heappop(heap)
        order.append(path_to_src[path])
        sorter.done(path)
        for ready in sorter.get_ready():
            heapq.heappush(heap, ready)
    return tuple(order)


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
    edges = _extract_edges(artifact)
    if not _has_valid_basic_fields(artifact) or edges is None:
        return IntrinsicError("invalid_artifact")
    deps, assumps, target = edges
    try:
        mod_to_src, mod_to_folded = index_artifact_modules(artifact.sources)
    except ModuleError as err:
        return IntrinsicError(err.cause)
    if not any(src.path == artifact.entrypoint for src in mod_to_src.values()):
        return IntrinsicError("invalid_artifact")
    all_edges = _check_local_edges(ref, deps, assumps, target)
    if all_edges is None:
        return IntrinsicError("invalid_edge")
    try:
        mod_imports, external_needed, has_reserved = _scan_artifact_imports(
            mod_to_src, artifact.toolchain, budget
        )
    except _imports.HeaderError as err:
        return IntrinsicError(err.cause)
    order = _topo_order(mod_to_src, mod_imports)
    if order is None:
        return IntrinsicError("cycle")
    return IntrinsicOk(
        compilation_order=order,
        mod_to_folded=mod_to_folded,
        external_needed=external_needed,
        has_reserved_external=has_reserved,
        all_edges=all_edges,
    )
