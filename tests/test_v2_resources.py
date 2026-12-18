"""Exercise shared work, reservations and admission without a verifier or Lean."""

from concurrent.futures import ThreadPoolExecutor

import pytest

from discovery_net.verification_v2 import resources
from discovery_net.verification_v2.resources import (
    AdmissionBusy,
    AdmissionDomain,
    Budget,
    BudgetCause,
    BudgetExceeded,
    Limits,
)


def test_failed_slice_and_retry_share_the_operation_budget() -> None:
    budget = Budget(Limits(work=100, transient_bytes=50), stage="operation")
    budget.charge(10)
    attempt = budget.tighten(Limits(work=60), stage="check")
    with (
        pytest.raises(ValueError, match="invalid request"),
        attempt.reserve(50, work=60) as reserved,
    ):
        reserved.charge(60)
        raise ValueError("invalid request")
    assert budget.work_used == 70
    assert budget.work_remaining == 30
    assert budget.transient_bytes == 0

    retry = budget.tighten(Limits(work=1000), stage="retry")
    with pytest.raises(BudgetExceeded) as exceeded:
        retry.charge(31)
    assert exceeded.value.stage == "retry"
    assert exceeded.value.cause == BudgetCause.WORK
    retry.charge(30)
    assert budget.work_used == 100


def test_cancellation_settles_held_work_and_releases_capacity() -> None:
    budget = Budget(Limits(work=100, transient_bytes=100), stage="operation")
    cancelled = False
    child = budget.tighten(Limits(), stage="child", cancelled=lambda: cancelled)
    with pytest.raises(BudgetExceeded) as exceeded, child.reserve(70, work=60) as reserved:
        assert budget.work_remaining == 40
        reserved.charge(20)
        cancelled = True
        reserved.charge(1)
    assert exceeded.value.stage == "child"
    assert exceeded.value.cause == BudgetCause.CANCELLED
    assert budget.work_remaining == 80
    assert budget.work_used == 20
    assert budget.transient_bytes == 0
    cancelled = False
    with pytest.raises(RuntimeError, match="reservation has ended"):
        reserved.check()


def test_nested_holds_convert_to_charges_without_double_counting() -> None:
    budget = Budget(Limits(work=100, transient_bytes=100), stage="operation")
    with budget.reserve(40, work=70) as outer:
        assert budget.work_remaining == 30
        with outer.reserve(60, work=45) as inner:
            assert outer.work_remaining == 25
            assert inner.work_remaining == 45
            assert budget.transient_bytes == 100
            inner.charge(20)
        assert outer.work_remaining == 50
        assert budget.work_remaining == 30
        assert budget.transient_bytes == 40
        outer.charge(20)
    assert budget.work_used == 40
    assert budget.work_remaining == 60
    assert budget.transient_bytes == 0


def test_live_capacity_is_shared_across_views() -> None:
    budget = Budget(Limits(transient_bytes=100), stage="operation")
    child = budget.tighten(Limits(transient_bytes=75), stage="attempt")
    with budget.reserve(30):
        with pytest.raises(BudgetExceeded) as exceeded, child.reserve(75):
            pytest.fail("live capacity was exceeded")
        assert exceeded.value.cause == BudgetCause.TRANSIENT_BYTES
        assert budget.transient_bytes == 30
    with child.reserve(75):
        assert budget.transient_bytes == 75


def test_child_cannot_extend_enclosing_deadline(monkeypatch: pytest.MonkeyPatch) -> None:
    now = 100.0
    monkeypatch.setattr(resources, "monotonic", lambda: now)
    budget = Budget(Limits(seconds=9), stage="operation")
    probe = budget.tighten(Limits(seconds=5), stage="probe")
    now = 103.0
    stage = probe.tighten(Limits(seconds=3), stage="third stage")
    stage.check()
    now = 105.0
    with pytest.raises(BudgetExceeded) as exceeded:
        stage.check()
    assert exceeded.value.stage == "third stage"
    assert exceeded.value.cause == BudgetCause.DEADLINE
    budget.charge()
    now = 109.0
    with pytest.raises(BudgetExceeded) as deadline:
        budget.tighten(Limits(seconds=None)).check()
    assert deadline.value.cause == BudgetCause.DEADLINE


def test_concurrent_charges_share_one_ceiling() -> None:
    budget = Budget(Limits(work=100), stage="operation")

    def charge_slice(_: int) -> bool:
        try:
            budget.tighten(Limits(work=30)).charge(25)
        except BudgetExceeded:
            return False
        return True

    with ThreadPoolExecutor(max_workers=4) as workers:
        admitted = sum(workers.map(charge_slice, range(10)))
    assert admitted == 4
    assert budget.work_used == 100


def test_admission_is_exclusive_and_releases_after_error() -> None:
    domain = AdmissionDomain()
    with pytest.raises(ValueError, match="operation failed"), domain.admit():
        with pytest.raises(AdmissionBusy), domain.admit():
            pytest.fail("a second scope entered the same domain")
        raise ValueError("operation failed")

    with domain.admit():
        pass


def test_limits_reject_invalid_values() -> None:
    with pytest.raises(ValueError, match="work"):
        Limits(work=True)
    with pytest.raises(ValueError, match="transient_bytes"):
        Limits(transient_bytes=-1)
    with pytest.raises(ValueError, match="seconds"):
        Limits(seconds=float("nan"))
    with pytest.raises(ValueError, match="seconds"):
        Limits(seconds=float("inf"))
