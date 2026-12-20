"""Call-scoped checking session coordinating cache lookups, policy, and pins.

Implements ``CheckPolicy``, ``CheckSession``, and ``open_session`` over the
dependency-inverted ``ArtifactChecker`` and ``CheckStore`` backends. Tracks
verified prerequisite bindings, enforces per-artifact reuse/replay/rebuild
rules, deduplicates active store pins by ``CheckKey``, and preserves disputes.
"""

from collections.abc import Iterable
from contextlib import AbstractContextManager, ExitStack
from dataclasses import dataclass
from enum import IntEnum
from types import TracebackType
from typing import Final, Literal, assert_never

from ..budget import Budget
from ..models import (
    Artifact,
    Axiom,
    Blocked,
    Checked,
    Claim,
    Definition,
    Incomplete,
    LocalOutcome,
    Proof,
    Ref,
    Refutation,
    Rejected,
    Source,
)
from ._keys import compute_check_key
from .backends import (
    ArtifactChecker,
    Binding,
    Bundle,
    CheckedBundle,
    CheckKey,
    CheckRequest,
    CheckStore,
    Dispute,
    InputRole,
    Record,
)

type CheckPolicy = Literal["reuse", "replay", "rebuild"]

_POLICIES: Final[frozenset[CheckPolicy]] = frozenset({"reuse", "replay", "rebuild"})
_METER_CHUNK_BYTES: Final[int] = 65_536
_ITEM_OVERHEAD_BYTES: Final[int] = 64
_ENTRY_BYTES: Final[int] = 64
_BINDING_ENTRY_BYTES: Final[int] = 160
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


class _MalformedStoreEntry:
    __slots__ = ()


_MALFORMED_STORE: Final[_MalformedStoreEntry] = _MalformedStoreEntry()


@dataclass(frozen=True, slots=True)
class _KeyedRecord:
    key: CheckKey
    record: Record


type _LookupResult = Record | Dispute | _MalformedStoreEntry | None
type _ResolvedResult = _KeyedRecord | Blocked | Incomplete


@dataclass(frozen=True, slots=True)
class _ResolvedEntry:
    artifact: Artifact
    compilation_order: tuple[Source, ...]
    result: _ResolvedResult


def _record_outcome(record: Record) -> Checked | Rejected:
    match record:
        case CheckedBundle(checked=checked):
            return checked
        case Rejected():
            return record
        case _:
            assert_never(record)


def _to_local_outcome(result: _ResolvedResult) -> LocalOutcome:
    match result:
        case _KeyedRecord(record=record):
            return _record_outcome(record)
        case Blocked() | Incomplete():
            return result
        case _:
            assert_never(result)


def _entry_to_resolved(key: CheckKey, entry: Record | Dispute) -> _ResolvedResult:
    match entry:
        case CheckedBundle() | Rejected():
            return _KeyedRecord(key, entry)
        case Dispute():
            return Incomplete("disputed")
        case _:
            assert_never(entry)


def _valid_checked(checked: Checked) -> bool:
    return bool(checked.instance) and bool(checked.checked_type)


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
        case Proof(declaration=decl, assumptions=assumps, target=target):
            extra = _utf8_upper_bytes(decl) + (_utf8_upper_bytes(target) if target else 0)
            unbilled = _charge_bytes(unbilled, extra, budget)
            unbilled = _meter_refs(assumps, budget, unbilled)
        case Refutation(declaration=decl, assumptions=assumps, target=target):
            extra = _utf8_upper_bytes(decl) + _utf8_upper_bytes(target)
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


def _validate_compilation_order(
    sources: tuple[Source, ...], compilation_order: tuple[Source, ...], budget: Budget
) -> None:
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


def _verify_same_request(
    existing: _ResolvedEntry,
    artifact: Artifact,
    compilation_order: tuple[Source, ...],
    budget: Budget,
) -> None:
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
        case Proof(assumptions=assumps, target=target):
            edges.extend(("assumption", ref) for ref in assumps)
            if target is not None:
                edges.append(("target", target))
            return tuple(edges)
        case Refutation(assumptions=assumps, target=target):
            edges.extend(("assumption", ref) for ref in assumps)
            edges.append(("target", target))
            return tuple(edges)
        case _:
            assert_never(artifact)


def _record_state(record: Record) -> CheckedBundle | _BlockRank:
    match record:
        case CheckedBundle():
            return record
        case Rejected():
            return _BlockRank.REJECTED
        case _:
            assert_never(record)


def _prereq_state(
    entry: _ResolvedEntry | None, pinned: dict[CheckKey, Record | Dispute]
) -> CheckedBundle | _BlockRank:
    if entry is None:
        return _BlockRank.MISSING
    match entry.result:
        case _KeyedRecord(key=key, record=record):
            if isinstance(pinned.get(key), Dispute):
                return _BlockRank.INCOMPLETE
            return _record_state(record)
        case Blocked():
            return _BlockRank.BLOCKED
        case Incomplete():
            return _BlockRank.INCOMPLETE
        case _:
            assert_never(entry.result)


def _scan_edges(
    edges: tuple[tuple[InputRole, Ref], ...],
    resolved: dict[Ref, _ResolvedEntry],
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
            bindings.append(Binding(ref, role, state.checked, state.bundle))
    if best is not None:
        return Blocked(_BLOCK_CAUSE[best[0]], best[1])
    bindings.sort(key=lambda binding: (binding.role, binding.ref))
    return tuple(bindings)


def _collect_inputs(
    artifact: Artifact,
    resolved: dict[Ref, _ResolvedEntry],
    pinned: dict[CheckKey, Record | Dispute],
    budget: Budget,
) -> tuple[Binding, ...] | Blocked:
    count = _edge_count(artifact)
    if count == 0:
        return ()
    if count >= _SCAN_CHARGE_STRIDE:
        budget.charge(count // _SCAN_CHARGE_STRIDE)
    with budget.reserve(count * _BINDING_ENTRY_BYTES):
        return _scan_edges(_direct_edges(artifact), resolved, pinned)


class CheckSession:
    """Per-call coordinator for cache lookups, pinned baselines, and local checks.

    Obtain an active session via ``open_session()``. Resolved prerequisites are
    retained for the lifetime of the ``with`` block so downstream artifacts
    receive verified ``Binding``s and pinned ``Bundle``s without external
    observation maps. Calling ``resolve()`` after the session exits raises
    ``RuntimeError``.
    """

    __slots__ = (
        "_checker",
        "_closed",
        "_pinned",
        "_policy_fingerprint",
        "_resolved",
        "_stack",
        "_store",
    )

    def __init__(
        self, *, checker: ArtifactChecker, store: CheckStore, policy_fingerprint: bytes
    ) -> None:
        self._checker = checker
        self._store = store
        self._policy_fingerprint = policy_fingerprint
        self._stack = ExitStack()
        self._pinned: dict[CheckKey, Record | Dispute] = {}
        self._resolved: dict[Ref, _ResolvedEntry] = {}
        self._closed = False

    def _close(self) -> None:
        self._closed = True
        try:
            self._stack.close()
        finally:
            self._pinned.clear()
            self._resolved.clear()

    def _lookup_pinned(self, key: CheckKey, budget: Budget) -> _LookupResult:
        if key in self._pinned:
            return self._pinned[key]
        with ExitStack() as local:
            entry = local.enter_context(self._store.pin(key, budget=budget))
            if entry is None:
                return None
            if isinstance(entry, CheckedBundle) and not _valid_checked(entry.checked):
                return _MALFORMED_STORE
            self._stack.push(local.pop_all())
            self._pinned[key] = entry
            return entry

    def _pin_committed(self, key: CheckKey, committed: Record, budget: Budget) -> _ResolvedResult:
        with ExitStack() as local:
            pinned = local.enter_context(self._store.pin(key, budget=budget))
            if pinned is None:
                return _KeyedRecord(key, committed)
            if isinstance(pinned, CheckedBundle) and not _valid_checked(pinned.checked):
                return Incomplete("malformed_store_record")
            self._stack.push(local.pop_all())
            self._pinned[key] = pinned
            return _entry_to_resolved(key, pinned)

    def _commit_and_pin(self, key: CheckKey, record: Record, budget: Budget) -> _ResolvedResult:
        committed = self._store.commit(key, record, budget=budget)
        if isinstance(committed, Dispute):
            self._pinned[key] = committed
            return Incomplete("disputed")
        if isinstance(committed, CheckedBundle) and not _valid_checked(committed.checked):
            return Incomplete("malformed_store_record")
        if key in self._pinned:
            self._pinned[key] = committed
            return _KeyedRecord(key, committed)
        return self._pin_committed(key, committed, budget)

    def _run_compile(self, key: CheckKey, request: CheckRequest, budget: Budget) -> _ResolvedResult:
        raw = self._checker.compile_and_check(request, budget=budget)
        match raw:
            case CheckedBundle(checked=checked) if not _valid_checked(checked):
                return Incomplete("malformed_checker_result")
            case CheckedBundle() | Rejected():
                return self._commit_and_pin(key, raw, budget)
            case Incomplete():
                return raw
            case _:
                assert_never(raw)

    def _run_replay(
        self, key: CheckKey, request: CheckRequest, bundle: Bundle, budget: Budget
    ) -> _ResolvedResult:
        raw = self._checker.replay(request, bundle, budget=budget)
        match raw:
            case Checked() if not _valid_checked(raw):
                return Incomplete("malformed_checker_result")
            case Checked():
                return self._commit_and_pin(key, CheckedBundle(raw, bundle), budget)
            case Rejected():
                return self._commit_and_pin(key, raw, budget)
            case Incomplete():
                return raw
            case _:
                assert_never(raw)

    def _dispatch(
        self, policy: CheckPolicy, key: CheckKey, request: CheckRequest, budget: Budget
    ) -> _ResolvedResult:
        entry = self._lookup_pinned(key, budget)
        match policy, entry:
            case _, Dispute():
                return Incomplete("disputed")
            case "reuse" | "replay", _MalformedStoreEntry():
                return Incomplete("malformed_store_record")
            case "reuse", (CheckedBundle() | Rejected()) as record:
                return _KeyedRecord(key, record)
            case "reuse" | "rebuild", _:
                return self._run_compile(key, request, budget)
            case "replay", None:
                return Incomplete("missing_record")
            case "replay", Rejected():
                return Incomplete("missing_bundle")
            case "replay", CheckedBundle(bundle=bundle):
                return self._run_replay(key, request, bundle, budget)
            case _:
                raise AssertionError("unreachable policy/entry dispatch")

    def _reuse_prior(
        self, artifact: Artifact, compilation_order: tuple[Source, ...], budget: Budget
    ) -> LocalOutcome | None:
        existing = self._resolved.get(artifact.ref)
        if existing is None:
            return None
        _verify_same_request(existing, artifact, compilation_order, budget)
        if isinstance(existing.result, _KeyedRecord):
            if isinstance(self._pinned.get(existing.result.key), Dispute):
                return Incomplete("disputed")
            return _record_outcome(existing.result.record)
        return None

    def resolve(
        self,
        artifact: Artifact,
        compilation_order: tuple[Source, ...],
        *,
        policy: CheckPolicy = "reuse",
        budget: Budget,
    ) -> LocalOutcome:
        """Resolves one artifact using stored results or the checker backend.

        Raises:
            RuntimeError: If the session is closed.
            ValueError: If ``policy`` is invalid, ``compilation_order`` mismatches
                ``artifact.sources``, or ``artifact.ref`` conflicts with a prior call.
            BudgetExceeded: If work, transient memory, or deadline limits fire.
        """
        if self._closed:
            raise RuntimeError("check session is closed")
        if policy not in _POLICIES:
            raise ValueError(f"invalid check policy: {policy!r}")
        budget.charge(1)
        _validate_compilation_order(artifact.sources, compilation_order, budget)
        if (prior := self._reuse_prior(artifact, compilation_order, budget)) is not None:
            return prior
        inputs = _collect_inputs(artifact, self._resolved, self._pinned, budget)
        if isinstance(inputs, Blocked):
            self._resolved[artifact.ref] = _ResolvedEntry(artifact, compilation_order, inputs)
            return inputs
        request = CheckRequest(artifact, compilation_order, inputs)
        key = compute_check_key(
            policy_fingerprint=self._policy_fingerprint,
            artifact=artifact,
            compilation_order=compilation_order,
            inputs=inputs,
            budget=budget,
        )
        result = self._dispatch(policy, key, request, budget)
        self._resolved[artifact.ref] = _ResolvedEntry(artifact, compilation_order, result)
        return _to_local_outcome(result)


class _SessionScope:
    __slots__ = ("_entered", "_session")

    def __init__(self, session: CheckSession) -> None:
        self._session = session
        self._entered = False

    def __enter__(self) -> CheckSession:
        if self._entered:
            raise RuntimeError("check session cannot be re-entered")
        self._entered = True
        return self._session

    def __exit__(
        self,
        _exc_type: type[BaseException] | None,
        _exc_value: BaseException | None,
        _traceback: TracebackType | None,
    ) -> None:
        self._session._close()


def open_session(
    *,
    checker: ArtifactChecker,
    store: CheckStore,
    budget: Budget,
) -> AbstractContextManager[CheckSession]:
    """Opens a call-scoped check session and releases all store pins on exit.

    Raises:
        ValueError: If ``checker.policy_fingerprint`` is empty.
        BudgetExceeded: If ``budget`` cannot cover session initialization.
    """
    fingerprint = checker.policy_fingerprint
    if not fingerprint:
        raise ValueError("checker.policy_fingerprint must be non-empty")
    budget.charge(1)
    session = CheckSession(checker=checker, store=store, policy_fingerprint=fingerprint)
    return _SessionScope(session)
