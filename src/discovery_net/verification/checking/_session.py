"""Call-scoped checking session coordinating cache lookups, policy, and pins.

Implements ``CheckPolicy``, ``CheckSession``, and ``open_session`` over the
dependency-inverted ``ArtifactChecker`` and ``CheckStore`` backends. Tracks
verified prerequisite bindings, enforces per-artifact reuse/replay/rebuild
rules, deduplicates active store pins by ``CheckKey``, and preserves disputes.
"""

from contextlib import AbstractContextManager, ExitStack
from types import TracebackType
from typing import Final, Literal, assert_never

from ..budget import Budget
from ..models import Artifact, Blocked, Checked, Incomplete, LocalOutcome, Ref, Rejected, Source
from ._inputs import (
    KeyedRecord,
    ResolvedEntry,
    ResolvedResult,
    collect_ancestors,
    collect_inputs,
    validate_compilation_order,
    verify_same_request,
)
from ._keys import compute_check_key
from .backends import (
    ArtifactChecker,
    Bundle,
    CheckedBundle,
    CheckKey,
    CheckRequest,
    CheckStore,
    Dispute,
    Record,
    verdict_of,
)

type CheckPolicy = Literal["reuse", "replay", "rebuild"]

_POLICIES: Final[frozenset[CheckPolicy]] = frozenset({"reuse", "replay", "rebuild"})


class _MalformedStoreEntry:
    __slots__ = ()


_MALFORMED_STORE: Final[_MalformedStoreEntry] = _MalformedStoreEntry()

type _LookupResult = Record | Dispute | _MalformedStoreEntry | None


def _valid_checked(checked: Checked) -> bool:
    return bool(checked.instance) and bool(checked.checked_type)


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
        self._resolved: dict[Ref, ResolvedEntry] = {}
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

    def _pin_committed(self, key: CheckKey, committed: Record, budget: Budget) -> ResolvedResult:
        with ExitStack() as local:
            pinned = local.enter_context(self._store.pin(key, budget=budget))
            if pinned is None:
                return KeyedRecord(key, committed)
            if isinstance(pinned, CheckedBundle) and not _valid_checked(pinned.checked):
                return Incomplete("malformed_store_record")
            self._stack.push(local.pop_all())
            self._pinned[key] = pinned
            return (
                Incomplete("disputed") if isinstance(pinned, Dispute) else KeyedRecord(key, pinned)
            )

    def _commit_and_pin(self, key: CheckKey, record: Record, budget: Budget) -> ResolvedResult:
        committed = self._store.commit(key, record, budget=budget)
        if isinstance(committed, Dispute):
            self._pinned[key] = committed
            return Incomplete("disputed")
        if isinstance(committed, CheckedBundle) and not _valid_checked(committed.checked):
            return Incomplete("malformed_store_record")
        if key in self._pinned:
            self._pinned[key] = committed
            return KeyedRecord(key, committed)
        return self._pin_committed(key, committed, budget)

    def _populate_ancestors(self, request: CheckRequest, budget: Budget) -> CheckRequest | Blocked:
        ancestors = collect_ancestors(request.inputs, self._resolved, self._pinned, budget)
        if isinstance(ancestors, Blocked):
            return ancestors
        if not ancestors:
            return request
        return CheckRequest(
            request.artifact, request.compilation_order, request.inputs, ancestors=ancestors
        )

    def _run_compile(self, key: CheckKey, request: CheckRequest, budget: Budget) -> ResolvedResult:
        full_request = self._populate_ancestors(request, budget)
        if isinstance(full_request, Blocked):
            return full_request
        raw = self._checker.compile_and_check(full_request, budget=budget)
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
    ) -> ResolvedResult:
        full_request = self._populate_ancestors(request, budget)
        if isinstance(full_request, Blocked):
            return full_request
        raw = self._checker.replay(full_request, bundle, budget=budget)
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
    ) -> ResolvedResult:
        entry = self._lookup_pinned(key, budget)
        match policy, entry:
            case _, Dispute():
                return Incomplete("disputed")
            case "reuse" | "replay", _MalformedStoreEntry():
                return Incomplete("malformed_store_record")
            case "reuse", (CheckedBundle() | Rejected()) as record:
                return KeyedRecord(key, record)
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
        verify_same_request(existing, artifact, compilation_order, budget)
        if isinstance(existing.result, KeyedRecord):
            if isinstance(self._pinned.get(existing.result.key), Dispute):
                return Incomplete("disputed")
            return verdict_of(existing.result.record)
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
        validate_compilation_order(artifact.sources, compilation_order, budget)
        if (prior := self._reuse_prior(artifact, compilation_order, budget)) is not None:
            return prior
        inputs = collect_inputs(artifact, self._resolved, self._pinned, budget)
        if isinstance(inputs, Blocked):
            self._resolved[artifact.ref] = ResolvedEntry(artifact, compilation_order, inputs)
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
        self._resolved[artifact.ref] = ResolvedEntry(artifact, compilation_order, result)
        return verdict_of(result.record) if isinstance(result, KeyedRecord) else result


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
