"""Tests for verification_v2.budget resource limits and shared accounting."""

from __future__ import annotations

import math
import subprocess
import sys
import threading
from collections.abc import Callable
from contextlib import AbstractContextManager
from pathlib import Path
from types import FrameType
from typing import Any, TypeAliasType, get_args, get_type_hints

import pytest

from discovery_net.verification_v2 import budget as budget_module
from discovery_net.verification_v2.budget import Budget, BudgetExceeded, Limits


class _IntSub(int):
    pass


class _FloatSub(float):
    pass


class _StrSub(str):
    pass


class _LimitsSub(Limits):
    pass


class _FakeClock:
    def __init__(self, initial: float = 100.0) -> None:
        self.now = initial

    def __call__(self) -> float:
        return self.now

    def advance(self, delta: float) -> None:
        self.now += delta


def _assert_exceeded(
    exc_info: pytest.ExceptionInfo[BudgetExceeded], scope: str, cause: str
) -> None:
    assert exc_info.value.scope == scope
    assert exc_info.value.cause == cause


def test_limits_valid_normalizes_seconds_and_is_frozen_slotted() -> None:
    limits = Limits(work=10, transient_bytes=64, seconds=5)
    assert limits.work == 10
    assert limits.transient_bytes == 64
    assert limits.seconds == 5.0
    assert type(limits.seconds) is float
    assert limits == Limits(work=10, transient_bytes=64, seconds=5.0)
    assert hash(limits) == hash(Limits(work=10, transient_bytes=64, seconds=5.0))
    assert not hasattr(limits, "__dict__")
    with pytest.raises(AttributeError):
        limits.work = 20  # type: ignore[misc]


@pytest.mark.parametrize(
    "bad_work",
    [0, -1, -100, True, False, 1.0, 1.5, "1", None, _IntSub(1)],
)
def test_limits_rejects_invalid_work(bad_work: Any) -> None:
    with pytest.raises(ValueError, match="work"):
        Limits(work=bad_work, transient_bytes=64, seconds=1.0)


@pytest.mark.parametrize(
    "bad_bytes",
    [0, -1, -64, True, False, 1.0, "64", None, _IntSub(1)],
)
def test_limits_rejects_invalid_transient_bytes(bad_bytes: Any) -> None:
    with pytest.raises(ValueError, match="transient_bytes"):
        Limits(work=10, transient_bytes=bad_bytes, seconds=1.0)


@pytest.mark.parametrize(
    "bad_seconds",
    [
        0,
        0.0,
        -0.0,
        -1,
        -0.5,
        True,
        False,
        float("nan"),
        float("inf"),
        float("-inf"),
        10**400,
        int(sys.float_info.max) + 1,
        "1.0",
        None,
        _IntSub(1),
        _FloatSub(1.0),
    ],
)
def test_limits_rejects_invalid_seconds(bad_seconds: Any) -> None:
    with pytest.raises(ValueError, match="seconds"):
        Limits(work=10, transient_bytes=64, seconds=bad_seconds)


def test_limits_accepts_extreme_finite_seconds() -> None:
    tiny = Limits(work=1, transient_bytes=1, seconds=sys.float_info.min)
    huge_float = Limits(work=1, transient_bytes=1, seconds=sys.float_info.max)
    huge_int = Limits(work=1, transient_bytes=1, seconds=int(sys.float_info.max))
    assert tiny.seconds == sys.float_info.min
    assert huge_float.seconds == sys.float_info.max
    assert type(huge_int.seconds) is float
    assert huge_int.seconds == sys.float_info.max


@pytest.mark.parametrize(
    "bad_limits",
    [None, "limits", (10, 64, 1.0), _LimitsSub(work=10, transient_bytes=64, seconds=1.0)],
)
def test_budget_and_restrict_reject_non_limits(bad_limits: Any) -> None:
    with pytest.raises(TypeError, match="Limits"):
        Budget(bad_limits)
    valid = Budget(Limits(work=10, transient_bytes=64, seconds=5.0))
    with pytest.raises(TypeError, match="Limits"):
        valid.restrict(bad_limits, scope="call")


def test_budget_exceeded_contract_and_chaining() -> None:
    assert issubclass(BudgetExceeded, Exception)
    assert not issubclass(BudgetExceeded, RuntimeError)
    exc = BudgetExceeded("operation", "work")
    assert exc.scope == "operation"
    assert exc.cause == "work"
    assert "operation" in str(exc)
    assert "work" in str(exc)
    with pytest.raises(AttributeError):
        exc.scope = "call"  # type: ignore[misc]
    with pytest.raises(AttributeError):
        exc.cause = "deadline"  # type: ignore[misc]
    origin = KeyError("missing")
    with pytest.raises(BudgetExceeded) as exc_info:
        try:
            raise origin
        except KeyError as err:
            chained = BudgetExceeded("call", "deadline")
            chained.add_note("while checking prerequisite")
            raise chained from err
    assert exc_info.value.__cause__ is origin
    assert exc_info.value.__traceback__ is not None
    assert exc_info.value.__notes__ == ["while checking prerequisite"]


@pytest.mark.parametrize(
    ("scope", "cause"),
    [
        ("operation", "cancelled"),
        ("operation", "memory"),
        ("operation", ""),
        ("operation", 123),
        ("operation", ["work"]),
        ("operation", _StrSub("work")),
        ("root", "work"),
        ("cancelled", "work"),
        (123, "work"),
        (["operation"], "work"),
        (_StrSub("operation"), "work"),
    ],
)
def test_budget_exceeded_rejects_invalid_and_cancelled(scope: Any, cause: Any) -> None:
    with pytest.raises(ValueError):
        BudgetExceeded(scope, cause)


def test_zero_cancellation_surface() -> None:
    assert not hasattr(Budget, "cancel")
    assert not hasattr(Budget, "cancelled")
    cause_prop = BudgetExceeded.__dict__["cause"]
    assert isinstance(cause_prop, property)
    assert cause_prop.fget is not None
    cause_hint = get_type_hints(cause_prop.fget)["return"]
    resolved = cause_hint.__value__ if isinstance(cause_hint, TypeAliasType) else cause_hint
    cause_values = get_args(resolved)
    assert set(cause_values) == {"work", "transient_bytes", "deadline"}
    assert "cancelled" not in cause_values
    doc_targets: tuple[object, ...] = (
        budget_module,
        Limits,
        BudgetExceeded,
        BudgetExceeded.scope,
        BudgetExceeded.cause,
        Budget,
        Budget.seconds_remaining,
        Budget.check,
        Budget.charge,
        Budget.reserve,
        Budget.restrict,
    )
    for target in doc_targets:
        assert "cancel" not in (target.__doc__ or "").lower()


def test_rfc_s5_non_refund_and_transient_release() -> None:
    clock = _FakeClock()
    root = Budget(Limits(work=100, transient_bytes=50, seconds=60.0), _clock=clock)
    root.charge(10)
    call = root.restrict(Limits(work=100, transient_bytes=50, seconds=60.0), scope="call")
    with pytest.raises(RuntimeError, match="boom"), call.reserve(50):
        call.charge(60)
        raise RuntimeError("boom")
    with root.reserve(50):
        pass
    with pytest.raises(BudgetExceeded) as over:
        root.charge(31)
    _assert_exceeded(over, "operation", "work")
    root.charge(30)
    with pytest.raises(BudgetExceeded) as exhausted:
        root.charge(1)
    _assert_exceeded(exhausted, "operation", "work")


def test_charge_atomic_refusal_leaves_all_scopes_unchanged() -> None:
    clock = _FakeClock()
    root = Budget(Limits(work=100, transient_bytes=100, seconds=60.0), _clock=clock)
    call = root.restrict(Limits(work=50, transient_bytes=100, seconds=60.0), scope="call")
    attempt = call.restrict(Limits(work=40, transient_bytes=100, seconds=60.0), scope="attempt")
    attempt.charge(30)
    with pytest.raises(BudgetExceeded) as exc_info:
        attempt.charge(15)
    _assert_exceeded(exc_info, "attempt", "work")
    attempt.charge(10)
    call.charge(10)
    root.charge(50)


@pytest.mark.parametrize("bad_work", [-1, -10, True, False, 1.0, "1", None, _IntSub(1)])
def test_charge_rejects_invalid_work(bad_work: Any) -> None:
    budget = Budget(Limits(work=10, transient_bytes=10, seconds=10.0), _clock=_FakeClock())
    with pytest.raises(ValueError, match="work"):
        budget.charge(bad_work)


def test_charge_zero_checks_deadline_only() -> None:
    clock = _FakeClock()
    budget = Budget(Limits(work=10, transient_bytes=10, seconds=5.0), _clock=clock)
    budget.charge(10)
    budget.charge(0)
    clock.advance(5.0)
    with pytest.raises(BudgetExceeded) as exc_info:
        budget.charge(0)
    _assert_exceeded(exc_info, "operation", "deadline")


def test_reserve_releases_on_normal_value_error_and_keyboard_interrupt() -> None:
    clock = _FakeClock()
    budget = Budget(Limits(work=10, transient_bytes=100, seconds=60.0), _clock=clock)
    with budget.reserve(100):
        pass
    with pytest.raises(ValueError, match="bad"), budget.reserve(100):
        raise ValueError("bad")
    with pytest.raises(KeyboardInterrupt), budget.reserve(100):
        raise KeyboardInterrupt
    with budget.reserve(100):
        clock.advance(120.0)
    with pytest.raises(BudgetExceeded) as exc_info:
        budget.check()
    _assert_exceeded(exc_info, "operation", "deadline")


def test_reserve_unentered_and_unentered_exit_are_safe() -> None:
    budget = Budget(Limits(work=10, transient_bytes=100, seconds=60.0), _clock=_FakeClock())
    unentered = budget.reserve(100)
    with budget.reserve(100):
        pass
    assert unentered.__exit__(None, None, None) is None
    with budget.reserve(100), pytest.raises(BudgetExceeded) as exc_info, budget.reserve(1):
        pass
    _assert_exceeded(exc_info, "operation", "transient_bytes")


def test_reserve_single_use_rejects_reentry_while_active_and_after_exit() -> None:
    budget = Budget(Limits(work=10, transient_bytes=100, seconds=60.0), _clock=_FakeClock())
    reservation = budget.reserve(60)
    with reservation, pytest.raises(RuntimeError, match="re-entered"):
        reservation.__enter__()
    with pytest.raises(RuntimeError, match="re-entered"):
        reservation.__enter__()
    with budget.reserve(100):
        pass


def test_reserve_single_use_after_failed_enter_and_for_zero() -> None:
    budget = Budget(Limits(work=10, transient_bytes=50, seconds=60.0), _clock=_FakeClock())
    failed = budget.reserve(60)
    with pytest.raises(BudgetExceeded) as exc_info:
        failed.__enter__()
    _assert_exceeded(exc_info, "operation", "transient_bytes")
    with pytest.raises(RuntimeError, match="re-entered"):
        failed.__enter__()
    assert failed.__exit__(None, None, None) is None
    zero = budget.reserve(0)
    with zero, pytest.raises(RuntimeError, match="re-entered"):
        zero.__enter__()
    with pytest.raises(RuntimeError, match="re-entered"):
        zero.__enter__()


def test_reserve_double_exit_is_idempotent_and_never_underflows() -> None:
    budget = Budget(Limits(work=10, transient_bytes=100, seconds=60.0), _clock=_FakeClock())
    with budget.reserve(50):
        inner = budget.reserve(50)
        inner.__enter__()
        assert inner.__exit__(None, None, None) is None
        assert inner.__exit__(None, None, None) is None
        with budget.reserve(50):
            pass
        with pytest.raises(BudgetExceeded) as exc_info, budget.reserve(51):
            pass
        _assert_exceeded(exc_info, "operation", "transient_bytes")


def test_reserve_nested_partial_failure_leaves_outer_intact() -> None:
    budget = Budget(Limits(work=10, transient_bytes=100, seconds=60.0), _clock=_FakeClock())
    with budget.reserve(60):
        with pytest.raises(BudgetExceeded) as exc_info, budget.reserve(50):
            pass
        _assert_exceeded(exc_info, "operation", "transient_bytes")
        with budget.reserve(40):
            pass
        with pytest.raises(BudgetExceeded), budget.reserve(41):
            pass
    with budget.reserve(100):
        pass


@pytest.mark.parametrize("bad_bytes", [-1, -10, True, False, 1.0, "1", None, _IntSub(1)])
def test_reserve_rejects_invalid_bytes_eagerly(bad_bytes: Any) -> None:
    budget = Budget(Limits(work=10, transient_bytes=10, seconds=10.0), _clock=_FakeClock())
    with pytest.raises(ValueError, match="transient_bytes"):
        budget.reserve(bad_bytes)


def test_reserve_zero_checks_deadline_only() -> None:
    clock = _FakeClock()
    budget = Budget(Limits(work=10, transient_bytes=50, seconds=5.0), _clock=clock)
    with budget.reserve(50), budget.reserve(0):
        pass
    clock.advance(5.0)
    with pytest.raises(BudgetExceeded) as exc_info, budget.reserve(0):
        pass
    _assert_exceeded(exc_info, "operation", "deadline")


def test_restrict_valid_monotonic_transitions() -> None:
    clock = _FakeClock()
    limits = Limits(work=100, transient_bytes=100, seconds=60.0)
    root = Budget(limits, _clock=clock)
    call_1 = root.restrict(limits, scope="call")
    call_2 = call_1.restrict(limits, scope="call")
    attempt_from_root = root.restrict(limits, scope="attempt")
    attempt_from_call = call_2.restrict(limits, scope="attempt")
    attempt_nested = attempt_from_call.restrict(limits, scope="attempt")
    attempt_from_root.charge(10)
    attempt_nested.charge(20)
    root.charge(70)
    with pytest.raises(BudgetExceeded) as exc_info:
        root.charge(1)
    _assert_exceeded(exc_info, "operation", "work")


@pytest.mark.parametrize("bad_scope", ["operation", "root", "", 123, ["call"], _StrSub("call")])
def test_restrict_rejects_invalid_scope_names(bad_scope: Any) -> None:
    root = Budget(Limits(work=10, transient_bytes=10, seconds=10.0), _clock=_FakeClock())
    with pytest.raises(ValueError, match="scope"):
        root.restrict(Limits(work=5, transient_bytes=5, seconds=5.0), scope=bad_scope)


def test_restrict_rejects_widening_attempt_to_call() -> None:
    limits = Limits(work=10, transient_bytes=10, seconds=10.0)
    attempt = Budget(limits, _clock=_FakeClock()).restrict(limits, scope="attempt")
    with pytest.raises(ValueError, match="widen"):
        attempt.restrict(limits, scope="call")


def test_restrict_looser_child_never_widens_parent() -> None:
    clock = _FakeClock()
    root = Budget(Limits(work=10, transient_bytes=20, seconds=5.0), _clock=clock)
    child = root.restrict(Limits(work=1000, transient_bytes=2000, seconds=500.0), scope="call")
    assert child.seconds_remaining == pytest.approx(5.0)
    with pytest.raises(BudgetExceeded) as work_err:
        child.charge(11)
    _assert_exceeded(work_err, "operation", "work")
    with pytest.raises(BudgetExceeded) as byte_err, child.reserve(21):
        pass
    _assert_exceeded(byte_err, "operation", "transient_bytes")
    clock.advance(5.0)
    assert child.seconds_remaining == 0.0
    with pytest.raises(BudgetExceeded) as time_err:
        child.check()
    _assert_exceeded(time_err, "operation", "deadline")


def test_restrict_on_expired_parent_allows_creation_and_fails_on_use() -> None:
    clock = _FakeClock()
    root = Budget(Limits(work=100, transient_bytes=100, seconds=5.0), _clock=clock)
    clock.advance(10.0)
    child = root.restrict(Limits(work=50, transient_bytes=50, seconds=30.0), scope="call")
    assert child.seconds_remaining == 0.0
    with pytest.raises(BudgetExceeded) as check_err:
        child.check()
    _assert_exceeded(check_err, "operation", "deadline")
    with pytest.raises(BudgetExceeded) as charge_err:
        child.charge(1)
    _assert_exceeded(charge_err, "operation", "deadline")
    with pytest.raises(BudgetExceeded) as reserve_err, child.reserve(1):
        pass
    _assert_exceeded(reserve_err, "operation", "deadline")


def test_restrict_sibling_isolation_with_shared_parent() -> None:
    clock = _FakeClock()
    root = Budget(Limits(work=100, transient_bytes=100, seconds=30.0), _clock=clock)
    sib_a = root.restrict(Limits(work=60, transient_bytes=60, seconds=5.0), scope="call")
    sib_b = root.restrict(Limits(work=60, transient_bytes=60, seconds=20.0), scope="call")
    sib_a.charge(60)
    with pytest.raises(BudgetExceeded) as a_err:
        sib_a.charge(1)
    _assert_exceeded(a_err, "call", "work")
    sib_b.charge(40)
    with pytest.raises(BudgetExceeded) as b_err:
        sib_b.charge(1)
    _assert_exceeded(b_err, "operation", "work")
    clock.advance(5.0)
    with pytest.raises(BudgetExceeded) as a_time:
        sib_a.check()
    _assert_exceeded(a_time, "call", "deadline")
    sib_b.check()


def test_restrict_deep_nesting_500_levels_no_recursion_error() -> None:
    clock = _FakeClock()
    limits = Limits(work=100, transient_bytes=100, seconds=60.0)
    current = Budget(limits, _clock=clock)
    for _ in range(500):
        current = current.restrict(limits, scope="attempt")
    current.charge(50)
    with current.reserve(50):
        current.check()
    with pytest.raises(BudgetExceeded) as exc_info:
        current.charge(51)
    _assert_exceeded(exc_info, "operation", "work")


def test_attribution_outermost_wins_on_ties_and_pr140_regressions() -> None:
    clock = _FakeClock()
    root = Budget(Limits(work=50, transient_bytes=50, seconds=10.0), _clock=clock)
    call = root.restrict(Limits(work=50, transient_bytes=50, seconds=5.0), scope="call")
    attempt = call.restrict(Limits(work=50, transient_bytes=50, seconds=5.0), scope="attempt")
    attempt.charge(40)
    with pytest.raises(BudgetExceeded) as work_err:
        attempt.charge(20)
    _assert_exceeded(work_err, "operation", "work")
    with pytest.raises(BudgetExceeded) as byte_err, attempt.reserve(51):
        pass
    _assert_exceeded(byte_err, "operation", "transient_bytes")
    clock.advance(10.0)
    with pytest.raises(BudgetExceeded) as time_err:
        attempt.check()
    _assert_exceeded(time_err, "operation", "deadline")


def test_attribution_call_wins_over_attempt_when_operation_healthy() -> None:
    clock = _FakeClock()
    root = Budget(Limits(work=100, transient_bytes=100, seconds=100.0), _clock=clock)
    call = root.restrict(Limits(work=20, transient_bytes=20, seconds=10.0), scope="call")
    attempt = call.restrict(Limits(work=10, transient_bytes=10, seconds=5.0), scope="attempt")
    with pytest.raises(BudgetExceeded) as work_err:
        attempt.charge(25)
    _assert_exceeded(work_err, "call", "work")
    with pytest.raises(BudgetExceeded) as byte_err, attempt.reserve(25):
        pass
    _assert_exceeded(byte_err, "call", "transient_bytes")
    clock.advance(10.0)
    with pytest.raises(BudgetExceeded) as time_err:
        attempt.check()
    _assert_exceeded(time_err, "call", "deadline")


def test_attribution_scope_first_mixed_causes_across_scopes() -> None:
    clock = _FakeClock()
    root = Budget(Limits(work=5, transient_bytes=5, seconds=100.0), _clock=clock)
    attempt = root.restrict(Limits(work=100, transient_bytes=100, seconds=1.0), scope="attempt")
    clock.advance(5.0)
    with pytest.raises(BudgetExceeded) as work_err:
        attempt.charge(10)
    _assert_exceeded(work_err, "operation", "work")
    with pytest.raises(BudgetExceeded) as byte_err, attempt.reserve(10):
        pass
    _assert_exceeded(byte_err, "operation", "transient_bytes")
    with pytest.raises(BudgetExceeded) as small_err:
        attempt.charge(1)
    _assert_exceeded(small_err, "attempt", "deadline")


def test_attribution_deadline_beats_resource_within_same_scope() -> None:
    clock = _FakeClock()
    root = Budget(Limits(work=100, transient_bytes=100, seconds=100.0), _clock=clock)
    call = root.restrict(Limits(work=5, transient_bytes=5, seconds=10.0), scope="call")
    clock.advance(10.0)
    with pytest.raises(BudgetExceeded) as work_err:
        call.charge(20)
    _assert_exceeded(work_err, "call", "deadline")
    with pytest.raises(BudgetExceeded) as byte_err, call.reserve(20):
        pass
    _assert_exceeded(byte_err, "call", "deadline")
    clock.advance(90.0)
    with pytest.raises(BudgetExceeded) as root_err:
        call.charge(200)
    _assert_exceeded(root_err, "operation", "deadline")


def test_clock_and_seconds_remaining_exact_boundaries() -> None:
    clock = _FakeClock(initial=10.0)
    root = Budget(Limits(work=10, transient_bytes=10, seconds=5.0), _clock=clock)
    assert root.seconds_remaining == pytest.approx(5.0)
    clock.advance(5.0 - 1e-9)
    assert root.seconds_remaining > 0.0
    root.check()
    clock.now = 15.0
    rem_at_boundary = root.seconds_remaining
    assert rem_at_boundary == 0.0
    assert math.copysign(1.0, rem_at_boundary) == 1.0
    with pytest.raises(BudgetExceeded) as exc_info:
        root.check()
    _assert_exceeded(exc_info, "operation", "deadline")
    clock.advance(42.0)
    rem_past = root.seconds_remaining
    assert rem_past == 0.0
    assert math.copysign(1.0, rem_past) == 1.0


def test_concurrent_charge_exact_admission() -> None:
    budget = Budget(Limits(work=100, transient_bytes=100, seconds=60.0))
    barrier = threading.Barrier(8)
    outcomes: list[str] = []
    outcome_lock = threading.Lock()

    def worker() -> None:
        barrier.wait()
        try:
            budget.charge(25)
            result = "ok"
        except BudgetExceeded as err:
            result = f"{err.scope}:{err.cause}"
        with outcome_lock:
            outcomes.append(result)

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert outcomes.count("ok") == 4
    assert outcomes.count("operation:work") == 4
    with pytest.raises(BudgetExceeded) as exc_info:
        budget.charge(1)
    _assert_exceeded(exc_info, "operation", "work")


class _PeakTracker:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.active = 0
        self.peak = 0

    def try_reserve(self, budget: Budget) -> None:
        try:
            with budget.reserve(25):
                self._enter()
                self._leave()
        except BudgetExceeded as err:
            assert (err.scope, err.cause) == ("operation", "transient_bytes")

    def _enter(self) -> None:
        with self._lock:
            self.active += 1
            self.peak = max(self.peak, self.active)

    def _leave(self) -> None:
        with self._lock:
            self.active -= 1


def test_concurrent_reserve_peak_bounded_and_releases_to_zero() -> None:
    budget = Budget(Limits(work=100, transient_bytes=100, seconds=60.0))
    barrier = threading.Barrier(8)
    tracker = _PeakTracker()

    def worker() -> None:
        barrier.wait()
        for _ in range(25):
            tracker.try_reserve(budget)

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert 1 <= tracker.peak <= 4
    assert tracker.active == 0
    with budget.reserve(100):
        pass


def _exercise_child_budget(root: Budget) -> None:
    child = root.restrict(Limits(work=200, transient_bytes=100, seconds=30.0), scope="call")
    for _ in range(100):
        child.check()
        assert child.seconds_remaining > 0.0
        child.charge(1)
        with child.reserve(50):
            pass


def test_concurrent_mixed_restrict_charge_reserve_check() -> None:
    root = Budget(Limits(work=800, transient_bytes=400, seconds=60.0))
    barrier = threading.Barrier(8)
    errors: list[BaseException] = []

    def worker() -> None:
        barrier.wait()
        try:
            _exercise_child_budget(root)
        # lint-reason: capture any unexpected worker failure so the test thread asserts cleanly
        except BaseException as err:
            errors.append(err)

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert errors == []
    with root.reserve(400):
        pass
    with pytest.raises(BudgetExceeded) as exc_info:
        root.charge(1)
    _assert_exceeded(exc_info, "operation", "work")


_ISOLATION_SCRIPT = """
import sys
from pathlib import Path

sys.path.insert(0, sys.argv[1])
import verification_v2.budget as mod

assert Path(mod.__file__).resolve() == Path(sys.argv[2]).resolve()
allowed = set(sys.stdlib_module_names) | set(sys.builtin_module_names) | {
    "__main__",
    "verification_v2",
    "_frozen_importlib",
    "_frozen_importlib_external",
}
for name in list(sys.modules):
    top = name.split(".", 1)[0]
    assert top in allowed, f"unexpected non-stdlib module: {name}"

budget = mod.Budget(mod.Limits(work=10, transient_bytes=32, seconds=5.0))
child = budget.restrict(mod.Limits(work=5, transient_bytes=16, seconds=2.0), scope="call")
child.charge(3)
with child.reserve(16):
    child.check()
assert child.seconds_remaining > 0.0
try:
    child.charge(3)
except mod.BudgetExceeded as err:
    assert (err.scope, err.cause) == ("call", "work")
else:
    raise AssertionError("expected BudgetExceeded")
"""


def _race_same_reservation(
    reservation: AbstractContextManager[None],
    thread_count: int,
    *,
    use_trace_barrier: bool = False,
) -> list[str]:
    start_barrier = threading.Barrier(thread_count)
    enter_barrier = threading.Barrier(thread_count) if use_trace_barrier else None
    results: list[str] = []
    lock = threading.Lock()

    def _trace(frame: FrameType, event: str, _arg: object) -> Callable[..., Any] | None:
        if enter_barrier is not None and event == "call" and frame.f_code.co_name == "__enter__":
            enter_barrier.wait()
            return None
        return _trace

    def _worker() -> None:
        start_barrier.wait()
        if use_trace_barrier:
            sys.settrace(_trace)
        try:
            outcome = _enter_and_exit(reservation)
        finally:
            if use_trace_barrier:
                sys.settrace(None)
        with lock:
            results.append(outcome)

    threads = [threading.Thread(target=_worker) for _ in range(thread_count)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    return results


def _enter_and_exit(reservation: AbstractContextManager[None]) -> str:
    try:
        reservation.__enter__()
    except RuntimeError:
        return "runtime_error"
    except BudgetExceeded:
        return "budget_exceeded"
    reservation.__exit__(None, None, None)
    return "entered"


def _assert_single_entry_round(
    budget: Budget,
    reserve_bytes: int,
    thread_count: int,
    *,
    use_trace_barrier: bool,
) -> None:
    reservation = budget.reserve(reserve_bytes)
    outcomes = _race_same_reservation(
        reservation,
        thread_count=thread_count,
        use_trace_barrier=use_trace_barrier,
    )
    assert outcomes.count("entered") == 1
    assert outcomes.count("runtime_error") == thread_count - 1
    assert "budget_exceeded" not in outcomes
    with budget.reserve(100):
        pass


@pytest.mark.parametrize("reserve_bytes", [50, 60, 0])
def test_concurrent_same_reservation_single_entry_and_no_leak(reserve_bytes: int) -> None:
    budget = Budget(Limits(work=10, transient_bytes=100, seconds=60.0))
    for _ in range(15):
        _assert_single_entry_round(budget, reserve_bytes, 8, use_trace_barrier=False)


@pytest.mark.parametrize("reserve_bytes", [50, 60, 0])
def test_deterministic_trace_same_reservation_race_no_leak(reserve_bytes: int) -> None:
    budget = Budget(Limits(work=10, transient_bytes=100, seconds=60.0))
    previous_interval = sys.getswitchinterval()
    sys.setswitchinterval(1e-6)
    try:
        for _ in range(10):
            _assert_single_entry_round(budget, reserve_bytes, 4, use_trace_barrier=True)
    finally:
        sys.setswitchinterval(previous_interval)


def test_concurrent_same_reservation_exit_race_never_underflows() -> None:
    budget = Budget(Limits(work=10, transient_bytes=100, seconds=60.0))
    with budget.reserve(50):
        reservation = budget.reserve(50)
        reservation.__enter__()
        barrier = threading.Barrier(8)

        def _exiter() -> None:
            barrier.wait()
            reservation.__exit__(None, None, None)

        threads = [threading.Thread(target=_exiter) for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        with budget.reserve(50):
            pass
        with pytest.raises(BudgetExceeded) as exc_info, budget.reserve(51):
            pass
        _assert_exceeded(exc_info, "operation", "transient_bytes")


def test_standalone_stdlib_only_isolation() -> None:
    package_root = Path(__file__).resolve().parents[1] / "src" / "discovery_net"
    expected_file = (package_root / "verification_v2" / "budget.py").resolve()
    proc = subprocess.run(
        [
            sys.executable,
            "-I",
            "-S",
            "-c",
            _ISOLATION_SCRIPT,
            str(package_root),
            str(expected_file),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"stderr:\n{proc.stderr}\nstdout:\n{proc.stdout}"
