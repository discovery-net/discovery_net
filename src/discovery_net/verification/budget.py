"""Resource limits and shared budget accounting for verification operations.

Abstracts cooperative work-unit charging, live transient-memory reservations,
and wall-clock deadlines across an entire verification operation. Child budgets
created via ``Budget.restrict()`` may only tighten enclosing ceilings, and
charged work is never refunded after failed attempts.

This module uses only the Python standard library. Callers configure ``Limits``
and interact through ``Budget`` without knowing which outer scope owns a limit.

Typical usage example:
    limits = Limits(work=100, transient_bytes=1024, seconds=5.0)
    budget = Budget(limits)
    budget.charge(10)
    with budget.reserve(256):
        budget.check()
"""

from __future__ import annotations

from collections.abc import Callable
from contextlib import AbstractContextManager
from dataclasses import dataclass
from sys import float_info
from threading import Lock
from time import monotonic
from types import TracebackType
from typing import Final, Literal, Self

type Scope = Literal["operation", "call", "attempt"]
type ChildScope = Literal["call", "attempt"]
type Cause = Literal["work", "transient_bytes", "deadline"]

__all__ = ["Budget", "BudgetExceeded", "Limits"]

_WORK_BATCH: Final[int] = 32
_SCOPE_RANK: Final[dict[Scope, int]] = {
    "operation": 0,
    "call": 1,
    "attempt": 2,
}
_CHILD_SCOPES: Final[frozenset[ChildScope]] = frozenset({"call", "attempt"})
_CAUSES: Final[frozenset[Cause]] = frozenset({"work", "transient_bytes", "deadline"})


@dataclass(frozen=True, slots=True)
class Limits:
    """Maximum resource ceilings for a verification operation, call, or attempt.

    Attributes:
        work: Maximum abstract work units that may be charged.
        transient_bytes: Maximum simultaneously reserved temporary bytes.
        seconds: Maximum wall-clock duration in seconds.
    """

    work: int
    transient_bytes: int
    seconds: float

    def __post_init__(self) -> None:
        if isinstance(self.work, bool) or self.work <= 0:
            raise ValueError("work must be a positive int")
        if isinstance(self.transient_bytes, bool) or self.transient_bytes <= 0:
            raise ValueError("transient_bytes must be a positive int")
        if isinstance(self.seconds, bool) or not 0 < self.seconds <= float_info.max:
            raise ValueError("seconds must be a finite positive number")
        object.__setattr__(self, "seconds", float(self.seconds))

    @classmethod
    def default(
        cls,
        *,
        seconds: float = 300.0,
        work: int = 10_000_000,
        transient_bytes: int = 512 * 1024 * 1024,
    ) -> Self:
        """Returns sensible default resource ceilings for a verification scope."""
        return cls(work=work, transient_bytes=transient_bytes, seconds=seconds)


class BudgetExceeded(Exception):
    """Raised when a resource limit stops execution.

    When both an outer scope and a nested scope are exhausted, ``scope``
    identifies the outermost governing scope.

    Attributes:
        scope: Enclosing boundary whose limit fired (``operation``, ``call``, or ``attempt``).
        cause: Specific resource ceiling that stopped execution.
    """

    __slots__ = ("_cause", "_scope")

    def __init__(self, scope: Scope, cause: Cause) -> None:
        if scope not in _SCOPE_RANK:
            raise ValueError(f"invalid scope: {scope!r}")
        if cause not in _CAUSES:
            raise ValueError(f"invalid cause: {cause!r}")
        self._scope: Scope = scope
        self._cause: Cause = cause
        super().__init__(f"{scope} budget exceeded ({cause})")

    @property
    def scope(self) -> Scope:
        """Enclosing boundary whose limit fired."""
        return self._scope

    @property
    def cause(self) -> Cause:
        """Specific resource ceiling that stopped execution."""
        return self._cause


@dataclass(slots=True)
class _Scope:
    name: Scope
    work_limit: int
    byte_limit: int
    deadline: float
    work_used: int = 0
    live_bytes: int = 0


def _raise_expired_work(scopes: tuple[_Scope, ...], now: float, work: int) -> None:
    for scope in scopes:
        if now >= scope.deadline:
            raise BudgetExceeded(scope.name, "deadline")
        if scope.work_used + work > scope.work_limit:
            raise BudgetExceeded(scope.name, "work")


def _raise_expired_bytes(scopes: tuple[_Scope, ...], now: float, transient_bytes: int) -> None:
    for scope in scopes:
        if now >= scope.deadline:
            raise BudgetExceeded(scope.name, "deadline")
        if scope.live_bytes + transient_bytes > scope.byte_limit:
            raise BudgetExceeded(scope.name, "transient_bytes")


class _Reservation:
    __slots__ = ("_active", "_budget", "_bytes", "_lock")

    def __init__(self, budget: Budget, transient_bytes: int) -> None:
        self._budget: Budget | None = budget
        self._bytes = transient_bytes
        self._active = False
        self._lock: Lock = budget._lock

    def __enter__(self) -> None:
        with self._lock:
            budget = self._budget
            if budget is None or self._active:
                raise RuntimeError("budget reservation cannot be re-entered")
            self._budget = None
            if self._bytes == 0:
                budget.check()
                self._active = True
                return
            budget._debit_bytes(self._bytes)
            self._budget = budget
            self._active = True

    def __exit__(
        self,
        _exc_type: type[BaseException] | None,
        _exc_value: BaseException | None,
        _traceback: TracebackType | None,
    ) -> None:
        with self._lock:
            if not self._active:
                return
            self._active = False
            budget = self._budget
            self._budget = None
            if budget is not None and self._bytes > 0:
                budget._release_bytes_locked(self._bytes)


class Budget:
    """Shared resource tracker for cumulative work, live memory, and wall time.

    Work charged through ``charge()`` is cumulative and never refunded on failure.
    Transient memory reserved through ``reserve()`` is released on context exit.
    Nested budgets created with ``restrict()`` can only tighten ceilings and still
    account against all enclosing scopes.
    """

    __slots__ = ("_clock", "_earliest_deadline", "_lock", "_scope", "_scopes")

    def __init__(self, limits: Limits, *, _clock: Callable[[], float] = monotonic) -> None:
        root = _Scope(
            name="operation",
            work_limit=limits.work,
            byte_limit=limits.transient_bytes,
            deadline=_clock() + limits.seconds,
        )
        self._clock: Callable[[], float] = _clock
        self._lock: Lock = Lock()
        self._scope: Scope = "operation"
        self._scopes: tuple[_Scope, ...] = (root,)
        self._earliest_deadline: float = root.deadline

    @classmethod
    def _from_parent(cls, parent: Budget, child_scope: _Scope) -> Budget:
        child = cls.__new__(cls)
        child._clock = parent._clock
        child._lock = parent._lock
        child._scope = child_scope.name
        child._scopes = (*parent._scopes, child_scope)
        parent_deadline = parent._earliest_deadline
        child._earliest_deadline = (
            child_scope.deadline if child_scope.deadline < parent_deadline else parent_deadline
        )
        return child

    @property
    def seconds_remaining(self) -> float:
        """Remaining wall-clock seconds until the earliest active deadline."""
        remaining = self._earliest_deadline - self._clock()
        return remaining if remaining > 0.0 else 0.0

    def check(self) -> None:
        """Raises ``BudgetExceeded`` if any active deadline has elapsed."""
        now = self._clock()
        if now >= self._earliest_deadline:
            self._raise_expired(now)

    def charge(self, work: int) -> None:
        """Debits work units from this budget and all enclosing scopes.

        Charged work is cumulative and is never refunded if a later step fails.

        Raises:
            ValueError: If ``work`` is negative or a ``bool``.
            BudgetExceeded: If a deadline elapsed or ``work`` exceeds a ceiling.
        """
        if isinstance(work, bool) or work < 0:
            raise ValueError("work must be a non-negative int")
        if work == 0:
            self.check()
            return
        with self._lock:
            self._debit_work(work)

    def reserve(self, transient_bytes: int) -> AbstractContextManager[None]:
        """Returns a single-use context manager reserving live transient bytes.

        Bytes are acquired when entering the ``with`` block and released on exit.

        Raises:
            ValueError: If ``transient_bytes`` is negative or a ``bool``.
            BudgetExceeded: Upon entering, if a deadline elapsed or live bytes
                would exceed a ceiling.
            RuntimeError: Upon entering the returned context manager more than once.
        """
        if isinstance(transient_bytes, bool) or transient_bytes < 0:
            raise ValueError("transient_bytes must be a non-negative int")
        return _Reservation(self, transient_bytes)

    def restrict(self, limits: Limits, *, scope: ChildScope) -> Budget:
        """Returns a child budget tightened to ``limits`` that shares parent usage.

        Raises:
            ValueError: If ``scope`` is invalid or widens an enclosing scope.
        """
        if scope not in _CHILD_SCOPES:
            raise ValueError(f"invalid child scope: {scope!r}")
        if _SCOPE_RANK[scope] < _SCOPE_RANK[self._scope]:
            raise ValueError(f"cannot widen scope from {self._scope!r} to {scope!r}")
        with self._lock:
            deadline = self._clock() + limits.seconds
        child_scope = _Scope(
            name=scope,
            work_limit=limits.work,
            byte_limit=limits.transient_bytes,
            deadline=deadline,
        )
        return Budget._from_parent(self, child_scope)

    def _raise_expired(self, now: float) -> None:
        for scope in self._scopes:
            if now >= scope.deadline:
                raise BudgetExceeded(scope.name, "deadline")

    def _debit_work(self, work: int) -> None:
        now = self._clock()
        scopes = self._scopes
        if now >= self._earliest_deadline:
            _raise_expired_work(scopes, now, work)
            return
        if len(scopes) == 1:
            scope = scopes[0]
            updated = scope.work_used + work
            if updated > scope.work_limit:
                raise BudgetExceeded(scope.name, "work")
            scope.work_used = updated
            return
        for scope in scopes:
            if scope.work_used + work > scope.work_limit:
                raise BudgetExceeded(scope.name, "work")
        for scope in scopes:
            scope.work_used += work

    def _debit_bytes(self, transient_bytes: int) -> None:
        now = self._clock()
        scopes = self._scopes
        if now >= self._earliest_deadline:
            _raise_expired_bytes(scopes, now, transient_bytes)
            return
        if len(scopes) == 1:
            scope = scopes[0]
            updated = scope.live_bytes + transient_bytes
            if updated > scope.byte_limit:
                raise BudgetExceeded(scope.name, "transient_bytes")
            scope.live_bytes = updated
            return
        for scope in scopes:
            if scope.live_bytes + transient_bytes > scope.byte_limit:
                raise BudgetExceeded(scope.name, "transient_bytes")
        for scope in scopes:
            scope.live_bytes += transient_bytes

    def _release_bytes_locked(self, transient_bytes: int) -> None:
        scopes = self._scopes
        if len(scopes) == 1:
            scopes[0].live_bytes -= transient_bytes
            return
        for scope in scopes:
            scope.live_bytes -= transient_bytes


class WorkTracker:
    """Accumulate work locally and charge the shared budget in batches.

    Use one tracker per traversal. Flush any remaining units before returning
    a result or committing changes.
    """

    __slots__ = ("_budget", "_pending")

    def __init__(self, budget: Budget) -> None:
        self._budget: Budget = budget
        self._pending: int = 0

    @property
    def budget(self) -> Budget:
        """Underlying budget receiving debited work units."""
        return self._budget

    def tick(self, units: int = 1) -> None:
        """Accumulates ``units`` of work and flushes once a full batch is ready."""
        self._pending += units
        if self._pending >= _WORK_BATCH:
            self.flush()

    def flush(self, *, check_if_empty: bool = False) -> None:
        """Charge pending work and optionally check the deadline even at a batch boundary."""
        pending = self._pending
        if pending > 0 or check_if_empty:
            self._pending = 0
            self._budget.charge(pending)
