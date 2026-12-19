"""Bound the immutable graph before using caller values as index keys.

Malformed records prevent identifying a graph. A bad source in an otherwise
unambiguous graph is recorded for the planner to reject only if selected.
"""

from collections import defaultdict
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from unicodedata import normalize

from .contracts import (
    Artifact,
    InvalidRequest,
    Kind,
    LimitExceeded,
    Ref,
    Source,
    VerificationContext,
    VerificationRequest,
)
from .resources import Budget, BudgetCause, BudgetExceeded, Limits

# This initial profile bounds the entire input by the maximum plan size.
MAX_ARTIFACTS = 4096
MAX_FILES = 8192
MAX_SOURCE_BYTES = 64 * 1024 * 1024
MAX_IDENTIFIER_BYTES = 512
MAX_ARTIFACT_FILES = 32
MAX_ARTIFACT_BYTES = 64 * 1024
MAX_EDGES = 64  # Per role, excluding the single comparison target.


@dataclass(frozen=True, slots=True)
class ContextIndex:
    """Read-only tables for one supplied graph, independent of root and ordering."""

    by_ref: Mapping[Ref, Artifact]
    witnesses_by_target: Mapping[Ref, tuple[Ref, ...]]
    consumers_by_input: Mapping[Ref, tuple[Ref, ...]]
    missing_input_consumers: frozenset[Ref]
    direct_edge_count: int
    invalid_sources: frozenset[Ref]
    shared_names: frozenset[str]
    retained_bytes: int


class _Malformed(Exception):
    """A value cannot be interpreted as an immutable graph record."""


class _Oversize(Exception):
    """A count or byte length exceeds the input profile."""


def _bound(size: int, maximum: int) -> None:
    if size > maximum:
        raise _Oversize


def _text(value: str, *, ref: bool = False) -> int:
    if type(value) is not str or (ref and not value):
        raise _Malformed
    _bound(len(value), MAX_IDENTIFIER_BYTES)
    size = len(value.encode())
    _bound(size, MAX_IDENTIFIER_BYTES)
    # Charge each occurrence, even if the caller happened to intern its strings.
    return 96 + 4 * size


def validate_ref(ref: Ref) -> InvalidRequest | LimitExceeded | None:
    """Validate one opaque UTF-8 label without looking it up or normalizing it."""
    try:
        _text(ref, ref=True)
    except (_Malformed, UnicodeEncodeError):
        return InvalidRequest("malformed_envelope")
    except _Oversize:
        return LimitExceeded("context", "size")
    return None


def _count(values: tuple[object, ...], maximum: int) -> int:
    if type(values) is not tuple:
        raise _Malformed
    _bound(len(values), maximum)
    return len(values)


def _check_record(artifact: Artifact, budget: Budget) -> tuple[int, int]:
    """Return source bytes and a conservative retained graph size estimate."""
    if type(artifact) is not Artifact or not any(artifact.kind is kind for kind in Kind):
        raise _Malformed
    count = _count(artifact.sources, MAX_ARTIFACT_FILES)
    count += _count(artifact.dependencies, MAX_EDGES) + _count(artifact.assumptions, MAX_EDGES)
    budget.charge(1 + count)
    # Include space for a job, reverse lookup and graph traversal bookkeeping.
    retained = 1024 + _text(artifact.ref, ref=True) + _text(artifact.toolchain)
    retained += _check_path_size(artifact.entrypoint)
    if artifact.declaration is not None:
        retained += _text(artifact.declaration)
    # The reverse lists and their immutable tuples briefly coexist at admission.
    if artifact.target is not None:
        retained += 24 + _text(artifact.target, ref=True)
    for edge in artifact.dependencies + artifact.assumptions:
        retained += 24 + _text(edge, ref=True)
    size = 0
    for source in artifact.sources:
        if type(source) is not Source or type(source.content) is not bytes:
            raise _Malformed
        retained += 256 + 2 * _check_path_size(source.path)  # Path and folded name.
        size += len(source.content)
        _bound(size, MAX_ARTIFACT_BYTES)
    budget.charge(1 + size // 1024)
    return size, retained + size


def folded_name(path: str) -> str:
    """Use conservative case-insensitive path equivalence for module ownership."""
    return normalize("NFC", path.casefold())


def _check_path_size(path: str) -> int:
    retained = _text(path)
    parts = path.split("/")
    for part in parts:
        _bound(len(part.encode()), 255)
    _bound(len(parts[-1].encode()), 232)
    return retained


def _valid_source(source: Source) -> bool:
    if not source.path.endswith(".lean") or "\\" in source.path or "\x00" in source.path:
        return False
    if any(part in {"", ".", ".."} for part in source.path.split("/")):
        return False
    try:
        source.content.decode()
    except UnicodeDecodeError:
        return False
    return True


def _index(
    artifacts: tuple[Artifact, ...], budget: Budget, retained: int
) -> ContextIndex | InvalidRequest:
    by_ref: dict[Ref, Artifact] = {}
    witnesses: dict[Ref, list[Ref]] = {}
    invalid: set[Ref] = set()
    names: set[str] = set()
    shared: set[str] = set()
    for artifact in artifacts:
        budget.charge(1 + len(artifact.sources))
        ref = artifact.ref
        if ref in by_ref:
            return InvalidRequest("duplicate_ref")
        by_ref[ref] = artifact
        if artifact.kind in (Kind.PROOF, Kind.REFUTATION) and artifact.target is not None:
            witnesses.setdefault(artifact.target, []).append(ref)
        if not any(s.path == artifact.entrypoint for s in artifact.sources) or not all(
            _valid_source(s) for s in artifact.sources
        ):
            invalid.add(ref)
        paths = {folded_name(source.path) for source in artifact.sources}
        shared.update(names.intersection(paths))
        names.update(paths)
    reverse = {ref: tuple(sorted(refs)) for ref, refs in witnesses.items()}
    consumers, missing, direct_edges = _required_consumers(by_ref, budget)
    return ContextIndex(
        MappingProxyType(by_ref),
        MappingProxyType(reverse),
        MappingProxyType(consumers),
        missing,
        direct_edges,
        frozenset(invalid),
        frozenset(shared),
        retained,
    )


def _required_consumers(
    artifacts: Mapping[Ref, Artifact], budget: Budget
) -> tuple[dict[Ref, tuple[Ref, ...]], frozenset[Ref], int]:
    consumers: dict[Ref, list[Ref]] = defaultdict(list)
    missing: set[Ref] = set()
    total = 0
    for ref, artifact in artifacts.items():
        count = (
            len(artifact.dependencies)
            + len(artifact.assumptions)
            + int(artifact.target is not None)
        )
        budget.charge(1 + count)
        total += count
        for parent in artifact.required:
            if parent in artifacts:
                consumers[parent].append(ref)
            else:
                missing.add(ref)
    budget.charge(total)
    return {ref: tuple(refs) for ref, refs in consumers.items()}, frozenset(missing), total


def index_context(
    context: VerificationContext, *, budget: Budget | None = None
) -> ContextIndex | InvalidRequest | LimitExceeded:
    """Admit the entire graph, also for callers computing a root-independent digest."""
    owner = budget or Budget(Limits(), stage="context")
    try:
        owner.check()
        if type(context) is not VerificationContext:
            raise _Malformed
        _count(context.artifacts, MAX_ARTIFACTS)
        size = files = largest = retained = 0
        for artifact in context.artifacts:
            source_bytes, record_bytes = _check_record(artifact, owner)
            retained += record_bytes
            size += source_bytes
            largest = max(largest, source_bytes)
            files += len(artifact.sources)
            _bound(size, MAX_SOURCE_BYTES)
            _bound(files, MAX_FILES)
        # Bound the graph and temporary UTF-8 decoding before building any maps.
        # The operation then holds retained_bytes through evaluation and reporting.
        with owner.reserve(retained + largest * 4):
            return _index(context.artifacts, owner, retained)
    except (_Malformed, UnicodeEncodeError, AttributeError):
        # A slots dataclass constructed via object.__new__ can have missing fields.
        return InvalidRequest("malformed_envelope")
    except _Oversize:
        return LimitExceeded("context", "size")
    except BudgetExceeded as error:
        if error.cause == BudgetCause.TRANSIENT_BYTES:
            return LimitExceeded("context", "memory")
        if error.cause == BudgetCause.DEADLINE:
            return LimitExceeded("context", "deadline")
        return LimitExceeded(
            "context", "cancelled" if error.cause == BudgetCause.CANCELLED else "work"
        )


def build_index(
    request: VerificationRequest, *, budget: Budget | None = None
) -> ContextIndex | InvalidRequest | LimitExceeded:
    """Admit a pointed graph, rejecting an absent root before any execution.

    Args:
        request: Immutable context and the reference to check.
        budget: Shared operation allowance, or a fresh local allowance if omitted.

    Returns:
        The graph index, or a typed admission failure. A well-shaped artifact
        with invalid source material remains identifiable in the graph.
    """
    if type(request) is not VerificationRequest:
        return InvalidRequest("malformed_envelope")
    try:
        root, context = request.root, request.context
    except AttributeError:
        return InvalidRequest("malformed_envelope")
    if error := validate_ref(root):
        return error
    index = index_context(context, budget=budget)
    if isinstance(index, ContextIndex) and root not in index.by_ref:
        return InvalidRequest("unknown_root")
    return index
