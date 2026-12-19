"""Cooperative accounting for trusted in-process verification operations."""

from __future__ import annotations

from collections.abc import Callable, Generator
from contextlib import contextmanager
from copy import copy
from dataclasses import dataclass
from enum import StrEnum
from sys import float_info
from threading import Lock
from time import monotonic

_DEFAULT_SECONDS = 300.0


def _nonnegative_int(value: int, field: str) -> None:
    if type(value) is not int or value < 0:
        raise ValueError(f"{field} must be a nonnegative integer")


@dataclass(frozen=True, slots=True)
class Limits:
    """Ceilings on work, live transient bytes, and elapsed seconds.

    A duration of None inherits the enclosing deadline or selects the default
    duration when used to create a new operation.
    """

    work: int = 1_000_000
    transient_bytes: int = 128 * 1024 * 1024
    seconds: float | None = _DEFAULT_SECONDS

    def __post_init__(self) -> None:
        _nonnegative_int(self.work, "work")
        _nonnegative_int(self.transient_bytes, "transient_bytes")
        if self.seconds is not None and (
            type(self.seconds) not in (int, float) or not 0 < self.seconds <= float_info.max
        ):
            raise ValueError("seconds must be positive and finite")


class BudgetCause(StrEnum):
    """Reason cooperative work could not proceed."""

    WORK = "work"
    TRANSIENT_BYTES = "transient_bytes"
    DEADLINE = "deadline"
    CANCELLED = "cancelled"


class BudgetExceeded(RuntimeError):
    """A ceiling or cancellation stopped a stage of the operation."""

    def __init__(self, stage: str, cause: BudgetCause) -> None:
        super().__init__(f"{stage}: {cause}")
        self.stage = stage
        self.cause = cause


@dataclass(slots=True)
class _Meter:
    work_limit: int
    byte_limit: int
    work_used: int = 0
    work_held: int = 0
    live_bytes: int = 0
    active: bool = True


class Budget:
    """Shared cumulative work and live capacity for one admitted operation.

    Charge before doing work and reserve bytes for the lifetime of each
    transient allocation. Charges already incurred survive every exit.
    """

    def __init__(
        self,
        limits: Limits,
        *,
        stage: str,
        cancelled: Callable[[], bool] | None = None,
    ) -> None:
        self._lock = Lock()
        self._meters: tuple[_Meter, ...] = (_Meter(limits.work, limits.transient_bytes),)
        self._work_start = 0
        self._deadline = monotonic() + (limits.seconds or _DEFAULT_SECONDS)
        self._stage = stage
        self._cancellations: tuple[Callable[[], bool], ...] = (
            () if cancelled is None else (cancelled,)
        )

    @property
    def work_used(self) -> int:
        """Return total charged work across the operation."""
        with self._lock:
            return self._meters[0].work_used

    @property
    def work_remaining(self) -> int:
        """Return work currently available to this scope."""
        with self._lock:
            self._require_active_scope()
            return self._available_work()

    @property
    def seconds_remaining(self) -> float:
        """Return the time left on the earliest enclosing deadline."""
        return max(0.0, self._deadline - monotonic())

    @property
    def transient_bytes(self) -> int:
        """Return all currently reserved transient bytes in the operation."""
        with self._lock:
            return self._meters[0].live_bytes

    def tighten(
        self,
        limits: Limits | None,
        *,
        stage: str | None = None,
        cancelled: Callable[[], bool] | None = None,
    ) -> Budget:
        """Return a view with additional ceilings and shared operation accounting."""
        # A cancellation-only view inherits every meter and the original deadline.
        child = copy(self) if limits is None else self._child(limits.work, limits.transient_bytes)
        if limits is not None and limits.seconds is not None:
            child._deadline = min(child._deadline, monotonic() + limits.seconds)
        if stage is not None:
            child._stage = stage
        if cancelled is not None:
            child._cancellations = (*self._cancellations, cancelled)
        return child

    def check(self) -> None:
        """Check for an expired deadline or cancellation without spending work."""
        self._check_cancelled()
        with self._lock:
            self._require_live_scope()

    def charge(self, work: int = 1) -> None:
        """Debit work before performing a step, or raise before granting it."""
        _nonnegative_int(work, "work")
        self._check_cancelled()
        with self._lock:
            self._require_live_scope()
            self._require_work(work)
            for meter in self._meters:
                meter.work_used += work
            # Ancestors above the innermost reservation already held this work.
            for meter in self._meters[: self._work_start]:
                meter.work_held -= work

    @contextmanager
    def reserve(
        self, transient_bytes: int = 0, *, work: int | None = None
    ) -> Generator[Budget, None, None]:
        """Reserve transient bytes and optionally hold work for the yielded budget.

        Charge through the yielded budget to convert held work into cumulative
        usage. Release unused work and live bytes when the block exits. A caller
        that cannot measure work reliably should charge the whole reservation
        before dispatching it. Keep live allocations inside the block.
        """
        _nonnegative_int(transient_bytes, "transient_bytes")
        if work is not None:
            _nonnegative_int(work, "work")
        self._check_cancelled()
        parent = self._meters[-1]
        child = self._child(parent.work_limit if work is None else work, parent.byte_limit)
        meter = child._meters[-1]
        with self._lock:
            self._require_live_scope()
            if any(m.live_bytes + transient_bytes > m.byte_limit for m in self._meters):
                raise BudgetExceeded(self._stage, BudgetCause.TRANSIENT_BYTES)
            if work is not None:
                self._require_work(work)
                child._work_start = len(self._meters)
                self._adjust_hold(work)
            for ancestor in self._meters:
                ancestor.live_bytes += transient_bytes
        try:
            yield child
        finally:
            self._release(meter, transient_bytes, work)

    def _release(self, meter: _Meter, transient_bytes: int, work: int | None) -> None:
        with self._lock:
            meter.active = False
            for ancestor in self._meters:
                ancestor.live_bytes -= transient_bytes
            if work is not None:
                self._adjust_hold(meter.work_used - work)

    def _adjust_hold(self, work_delta: int) -> None:
        for meter in self._meters[self._work_start :]:
            meter.work_held += work_delta

    def _child(self, work: int, transient_bytes: int) -> Budget:
        child = copy(self)
        child._meters = (*self._meters, _Meter(work, transient_bytes))
        return child

    def _available_work(self) -> int:
        return min(
            meter.work_limit - meter.work_used - meter.work_held
            for meter in self._meters[self._work_start :]
        )

    def _require_work(self, work: int) -> None:
        if work > self._available_work():
            raise BudgetExceeded(self._stage, BudgetCause.WORK)

    def _require_active_scope(self) -> None:
        if any(not meter.active for meter in self._meters):
            raise RuntimeError("the budget reservation has ended")

    def _check_cancelled(self) -> None:
        if any(cancelled() for cancelled in self._cancellations):
            raise BudgetExceeded(self._stage, BudgetCause.CANCELLED)

    def _require_live_scope(self) -> None:
        self._require_active_scope()
        if monotonic() >= self._deadline:
            raise BudgetExceeded(self._stage, BudgetCause.DEADLINE)


class AdmissionBusy(RuntimeError):
    """Another operation already owns the configured admission domain."""


class AdmissionUnavailable(RuntimeError):
    """The configured domain could not establish safe, exclusive capacity."""


class AdmissionDomain:
    """Exclusive in-process admission shared explicitly by trusted callers."""

    def __init__(self) -> None:
        self._gate = Lock()

    @contextmanager
    def admit(self) -> Generator[None, None, None]:
        """Acquire the domain immediately and release it on every exit."""
        if not self._gate.acquire(blocking=False):
            raise AdmissionBusy("the verification admission domain is occupied")
        try:
            yield
        finally:
            self._gate.release()
