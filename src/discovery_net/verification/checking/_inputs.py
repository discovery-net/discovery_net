"""Request validation, metering, and prerequisite binding/ancestor collection.

Provides pure helpers consumed by ``CheckSession``: ``compilation_order``
permutation validation, same-``Ref`` request conflict checks with metered byte
accounting, direct prerequisite ``Binding`` collection with deterministic
``Blocked`` precedence, and lazy iterative postorder collection of verified
transitive ancestor ``CheckedBundle``s.
"""

from collections.abc import Iterable
from contextlib import ExitStack
from dataclasses import dataclass
from enum import IntEnum
from typing import Final, assert_never

from ..budget import Budget
from ..models import (
    Artifact,
    Axiom,
    Blocked,
    Claim,
    Definition,
    Incomplete,
    Proof,
    Ref,
    Refutation,
    Source,
)
from .backends import Binding, CheckedBundle, CheckKey, Dispute, InputRole, Record

_METER_CHUNK_BYTES: Final[int] = 65_536
_ITEM_OVERHEAD_BYTES: Final[int] = 64
_ENTRY_BYTES: Final[int] = 64
_BINDING_ENTRY_BYTES: Final[int] = 160
_ANCESTOR_NODE_BYTES: Final[int] = 192
_ANCESTOR_MAX_CHUNK: Final[int] = 64
_SCAN_CHARGE_STRIDE: Final[int] = 4_096


class _BlockRank(IntEnum):
    REJECTED = 0
    MISSING = 1
    BLOCKED = 2
    INCOMPLETE = 3


_BLOCK_CAUSE: Final[dict[_BlockRank, str]] = {
    _BlockRank.REJECTED: "rejected_prerequisite",
    _BlockRank.MISSING: "missing_prerequisite",
    _BlockRank.BLOCKED: "blocked_prerequisite",
    _BlockRank.INCOMPLETE: "incomplete_prerequisite",
}


@dataclass(frozen=True, slots=True)
class KeyedRecord:
    """Stored conclusive record paired with its canonical ``CheckKey``."""

    key: CheckKey
    record: Record


type ResolvedResult = KeyedRecord | Blocked | Incomplete


@dataclass(frozen=True, slots=True)
class ResolvedEntry:
    """Per-ref session entry retaining the original request and latest result."""

    artifact: Artifact
    compilation_order: tuple[Source, ...]
    result: ResolvedResult


@dataclass(slots=True)
class _WalkFrame:
    ref: Ref
    bundle: CheckedBundle
    edges: tuple[Ref, ...]
    extra_edges: tuple[Ref, ...] = ()
    index: int = 0

    def next_edge(self) -> Ref | None:
        if self.index >= len(self.edges):
            if not self.extra_edges:
                return None
            self.edges = self.extra_edges
            self.extra_edges = ()
            self.index = 0
        child = self.edges[self.index]
        self.index += 1
        return child


def _utf8_upper_bytes(text: str) -> int:
    return len(text) if text.isascii() else 4 * len(text)


def _charge_bytes(unbilled: int, step: int, budget: Budget) -> int:
    units, rem = divmod(unbilled + step, _METER_CHUNK_BYTES)
    if units:
        budget.charge(units)
    return rem


def _meter_sources(sources: tuple[Source, ...], budget: Budget, *, initial: int = 0) -> None:
    unbilled = initial
    for source in sources:
        step = _utf8_upper_bytes(source.path) + len(source.content) + _ITEM_OVERHEAD_BYTES
        unbilled = _charge_bytes(unbilled, step, budget)


def _meter_refs(refs: tuple[Ref, ...], budget: Budget, unbilled: int) -> int:
    for ref in refs:
        unbilled = _charge_bytes(unbilled, _utf8_upper_bytes(ref) + _ITEM_OVERHEAD_BYTES, budget)
    return unbilled


def _meter_artifact(artifact: Artifact, budget: Budget) -> None:
    head = (
        _utf8_upper_bytes(artifact.ref)
        + _utf8_upper_bytes(artifact.toolchain)
        + _utf8_upper_bytes(artifact.entrypoint)
    )
    unbilled = _charge_bytes(0, head, budget)
    unbilled = _meter_refs(artifact.dependencies, budget, unbilled)
    match artifact:
        case Definition():
            pass
        case Claim(declaration=decl) | Axiom(declaration=decl):
            unbilled = _charge_bytes(unbilled, _utf8_upper_bytes(decl), budget)
        case (
            Proof(declaration=decl, assumptions=assumps, target=target)
            | Refutation(declaration=decl, assumptions=assumps, target=target)
        ):
            extra = _utf8_upper_bytes(decl) + (_utf8_upper_bytes(target) if target else 0)
            unbilled = _charge_bytes(unbilled, extra, budget)
            unbilled = _meter_refs(assumps, budget, unbilled)
        case _:
            assert_never(artifact)
    _meter_sources(artifact.sources, budget, initial=unbilled)


def _same_identities(left: tuple[Source, ...], right: tuple[Source, ...]) -> bool:
    return left is right or (
        len(left) == len(right) and all(a is b for a, b in zip(left, right, strict=True))
    )


def _multiset_match[T](left: Iterable[T], right: Iterable[T]) -> bool:
    counts: dict[T, int] = {}
    for item in left:
        counts[item] = counts.get(item, 0) + 1
    for item in right:
        remaining = counts.get(item, 0)
        if remaining == 0:
            return False
        counts[item] = remaining - 1
    return True


def validate_compilation_order(
    sources: tuple[Source, ...], compilation_order: tuple[Source, ...], budget: Budget
) -> None:
    """Verifies that ``compilation_order`` is a multiset permutation of ``sources``."""
    count = len(sources)
    if len(compilation_order) != count:
        raise ValueError("compilation_order must be a permutation of artifact.sources")
    if compilation_order is sources:
        return
    if count >= _SCAN_CHARGE_STRIDE:
        budget.charge(count // _SCAN_CHARGE_STRIDE)
    if _same_identities(sources, compilation_order):
        return
    with budget.reserve(count * _ENTRY_BYTES):
        if _multiset_match((id(s) for s in sources), (id(s) for s in compilation_order)):
            return
    _meter_sources(sources, budget)
    _meter_sources(compilation_order, budget)
    with budget.reserve(count * _ENTRY_BYTES):
        if not _multiset_match(sources, compilation_order):
            raise ValueError("compilation_order must be a permutation of artifact.sources")


def verify_same_request(
    existing: ResolvedEntry,
    artifact: Artifact,
    compilation_order: tuple[Source, ...],
    budget: Budget,
) -> None:
    """Raises ``ValueError`` if a repeated ``Ref`` conflicts with its prior request."""
    if existing.artifact is not artifact:
        _meter_artifact(existing.artifact, budget)
        _meter_artifact(artifact, budget)
        if existing.artifact != artifact:
            raise ValueError(f"conflicting artifact for ref {artifact.ref!r}")
    if not _same_identities(existing.compilation_order, compilation_order):
        _meter_sources(existing.compilation_order, budget)
        _meter_sources(compilation_order, budget)
        if existing.compilation_order != compilation_order:
            raise ValueError(f"conflicting compilation_order for ref {artifact.ref!r}")


def _edge_count(artifact: Artifact) -> int:
    match artifact:
        case Definition() | Claim() | Axiom():
            return len(artifact.dependencies)
        case Proof(assumptions=assumps, target=target):
            return len(artifact.dependencies) + len(assumps) + int(target is not None)
        case Refutation(assumptions=assumps):
            return len(artifact.dependencies) + len(assumps) + 1
        case _:
            assert_never(artifact)


def _direct_edges(artifact: Artifact) -> tuple[tuple[InputRole, Ref], ...]:
    edges: list[tuple[InputRole, Ref]] = [("dependency", ref) for ref in artifact.dependencies]
    match artifact:
        case Definition() | Claim() | Axiom():
            return tuple(edges)
        case (
            Proof(assumptions=assumps, target=target)
            | Refutation(assumptions=assumps, target=target)
        ):
            edges.extend(("assumption", ref) for ref in assumps)
            if target is not None:
                edges.append(("target", target))
            return tuple(edges)
        case _:
            assert_never(artifact)


def _transitive_edges(artifact: Artifact) -> tuple[tuple[Ref, ...], tuple[Ref, ...]]:
    match artifact:
        case Definition(dependencies=deps) | Claim(dependencies=deps) | Axiom(dependencies=deps):
            return deps, ()
        case (
            Proof(dependencies=deps, assumptions=assumps)
            | Refutation(dependencies=deps, assumptions=assumps)
        ):
            return deps, assumps
        case _:
            assert_never(artifact)


def _prereq_state(
    entry: ResolvedEntry | None, pinned: dict[CheckKey, Record | Dispute]
) -> tuple[Artifact, CheckedBundle] | _BlockRank:
    if entry is None:
        return _BlockRank.MISSING
    match entry.result:
        case KeyedRecord(key=key, record=record):
            if isinstance(pinned.get(key), Dispute):
                return _BlockRank.INCOMPLETE
            if not isinstance(record, CheckedBundle):
                return _BlockRank.REJECTED
            return entry.artifact, record
        case Blocked():
            return _BlockRank.BLOCKED
        case Incomplete():
            return _BlockRank.INCOMPLETE
        case _:
            assert_never(entry.result)


def _scan_edges(
    edges: tuple[tuple[InputRole, Ref], ...],
    resolved: dict[Ref, ResolvedEntry],
    pinned: dict[CheckKey, Record | Dispute],
) -> tuple[Binding, ...] | Blocked:
    best: tuple[_BlockRank, Ref] | None = None
    bindings: list[Binding] = []
    for role, ref in edges:
        state = _prereq_state(resolved.get(ref), pinned)
        if isinstance(state, _BlockRank):
            candidate = (state, ref)
            best = candidate if best is None or candidate < best else best
        elif best is None:
            _, bundle = state
            bindings.append(Binding(ref, role, bundle.checked, bundle.bundle))
    if best is not None:
        return Blocked(_BLOCK_CAUSE[best[0]], best[1])
    bindings.sort(key=lambda binding: (binding.role, binding.ref))
    return tuple(bindings)


def collect_inputs(
    artifact: Artifact,
    resolved: dict[Ref, ResolvedEntry],
    pinned: dict[CheckKey, Record | Dispute],
    budget: Budget,
) -> tuple[Binding, ...] | Blocked:
    """Collects verified direct prerequisite ``Binding``s or returns a ``Blocked`` cause."""
    count = _edge_count(artifact)
    if count == 0:
        return ()
    if count >= _SCAN_CHARGE_STRIDE:
        budget.charge(count // _SCAN_CHARGE_STRIDE)
    with budget.reserve(count * _BINDING_ENTRY_BYTES):
        return _scan_edges(_direct_edges(artifact), resolved, pinned)


class _AncestorWalker:
    """Iterative postorder collector for verified transitive prerequisite bundles."""

    __slots__ = (
        "_ancestors",
        "_budget",
        "_direct_refs",
        "_pinned",
        "_reserved",
        "_resolved",
        "_seen_instances",
        "_stack",
        "_visited",
    )

    def __init__(
        self,
        inputs: tuple[Binding, ...],
        resolved: dict[Ref, ResolvedEntry],
        pinned: dict[CheckKey, Record | Dispute],
        budget: Budget,
    ) -> None:
        self._direct_refs: frozenset[Ref] = frozenset(binding.ref for binding in inputs)
        self._seen_instances: set[bytes] = {binding.checked.instance for binding in inputs}
        self._resolved = resolved
        self._pinned = pinned
        self._budget = budget
        self._visited: set[Ref] = set()
        self._stack: list[_WalkFrame] = []
        self._ancestors: list[CheckedBundle] = []
        self._reserved = 0

    def _reserve_for(self, target: int, mem: ExitStack) -> None:
        if target <= self._reserved:
            return
        step = max(target - self._reserved, min(self._reserved, _ANCESTOR_MAX_CHUNK))
        mem.enter_context(self._budget.reserve(step * _ANCESTOR_NODE_BYTES))
        self._reserved += step

    def _push(self, ref: Ref, mem: ExitStack) -> Blocked | None:
        self._budget.charge(1)
        state = _prereq_state(self._resolved.get(ref), self._pinned)
        if isinstance(state, _BlockRank):
            return Blocked(_BLOCK_CAUSE[state], ref)
        artifact, bundle = state
        self._reserve_for(len(self._visited) + 1, mem)
        self._visited.add(ref)
        deps, assumps = _transitive_edges(artifact)
        self._stack.append(_WalkFrame(ref, bundle, deps, assumps))
        return None

    def _finish_frame(self, frame: _WalkFrame) -> None:
        instance = frame.bundle.checked.instance
        if frame.ref in self._direct_refs or instance in self._seen_instances:
            return
        self._seen_instances.add(instance)
        self._ancestors.append(frame.bundle)

    def _drain_stack(self, mem: ExitStack) -> Blocked | None:
        while self._stack:
            frame = self._stack[-1]
            child = frame.next_edge()
            if child is None:
                self._stack.pop()
                self._finish_frame(frame)
                continue
            self._budget.charge(1)
            if child in self._visited:
                continue
            blocked = self._push(child, mem)
            if blocked is not None:
                return blocked
        return None

    def collect(
        self, seeds: tuple[Ref, ...], mem: ExitStack, *, reserved: int
    ) -> tuple[CheckedBundle, ...] | Blocked:
        self._reserved = reserved
        for ref in seeds:
            if ref in self._visited:
                continue
            blocked = self._push(ref, mem) or self._drain_stack(mem)
            if blocked is not None:
                return blocked
        return tuple(self._ancestors)


def collect_ancestors(
    inputs: tuple[Binding, ...],
    resolved: dict[Ref, ResolvedEntry],
    pinned: dict[CheckKey, Record | Dispute],
    budget: Budget,
) -> tuple[CheckedBundle, ...] | Blocked:
    """Lazily collects verified transitive ancestor bundles beyond direct ``inputs``."""
    if not inputs:
        return ()
    budget.charge(1 + len(inputs) // _SCAN_CHARGE_STRIDE)
    with ExitStack() as mem:
        mem.enter_context(budget.reserve(len(inputs) * _ANCESTOR_NODE_BYTES))
        seeds = tuple(dict.fromkeys(binding.ref for binding in inputs))
        walker = _AncestorWalker(inputs, resolved, pinned, budget)
        return walker.collect(seeds, mem, reserved=len(inputs))
