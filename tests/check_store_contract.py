"""Reusable black-box contract tests for ``checking.backends.CheckStore``."""

from __future__ import annotations

import threading
from collections.abc import Callable
from functools import partial
from typing import Protocol

import pytest

from discovery_net.verification_v2.budget import Budget, BudgetExceeded, Limits
from discovery_net.verification_v2.checking.backends import (
    Bundle,
    CheckedBundle,
    CheckKey,
    CheckStore,
    Dispute,
    Record,
    verdict_of,
)
from discovery_net.verification_v2.models import Checked, Rejected


class StoreFactory(Protocol):
    """Creates an isolated ``CheckStore`` bounded by logical bytes and entry count."""

    def __call__(self, *, max_bytes: int = ..., max_entries: int = ...) -> CheckStore: ...


class _FakeClock:
    def __init__(self, initial: float = 100.0) -> None:
        self.now = initial

    def __call__(self) -> float:
        return self.now

    def advance(self, delta: float) -> None:
        self.now += delta


def _budget(
    *,
    work: int = 10_000,
    transient_bytes: int = 1_024,
    seconds: float = 60.0,
) -> Budget:
    return Budget(Limits(work=work, transient_bytes=transient_bytes, seconds=seconds))


def _key(tag: str | bytes) -> CheckKey:
    return CheckKey(tag.encode("utf-8") if isinstance(tag, str) else tag)


def _checked(
    inst: bytes = b"i",
    checked_type: bytes = b"t",
    bundle: bytes = b"b",
) -> CheckedBundle:
    return CheckedBundle(Checked(inst, checked_type), Bundle(bundle))


def _rejected(cause: str = "err") -> Rejected:
    return Rejected(cause)


def _peek(store: CheckStore, key: CheckKey) -> Record | Dispute | None:
    with store.pin(key, budget=_budget()) as entry:
        return entry


def _assert_exceeded(
    exc_info: pytest.ExceptionInfo[BudgetExceeded], scope: str, cause: str
) -> None:
    assert exc_info.value.scope == scope
    assert exc_info.value.cause == cause


def _spin_pin(
    store: CheckStore,
    key: CheckKey,
    expected: Record,
    stop: threading.Event,
) -> None:
    while not stop.is_set():
        with store.pin(key, budget=_budget()) as seen:
            assert seen in (None, expected)


def _pin_or_commit(store: CheckStore, key: CheckKey, tid: int, shared: Budget) -> None:
    with store.pin(key, budget=shared) as seen:
        if seen is None:
            store.commit(key, _checked(f"{tid}".encode()), budget=shared)


def _guarded(
    errors: list[BaseException],
    errors_lock: threading.Lock,
    fn: Callable[[], None],
) -> Callable[[], None]:
    def _runner() -> None:
        try:
            fn()
        except BaseException as err:  # lint-reason: propagate thread assertions to test
            with errors_lock:
                errors.append(err)

    return _runner


class CheckStoreContractTests:
    """Black-box behavioral contract shared by every ``CheckStore`` implementation."""

    @pytest.fixture
    def make_store(self) -> StoreFactory:
        raise NotImplementedError("Subclasses must provide the make_store fixture.")

    def test_pin_miss_returns_none_and_creates_no_phantom_pin(
        self, make_store: StoreFactory
    ) -> None:
        store = make_store(max_bytes=1024, max_entries=2)
        k_miss = _key("miss")
        with store.pin(k_miss, budget=_budget()) as value:
            assert value is None
            store.commit(k_miss, _checked(b"1", b"t", b"b"), budget=_budget())
            store.commit(_key("other"), _checked(b"2", b"t", b"b"), budget=_budget())
            store.commit(_key("evictor"), _checked(b"3", b"t", b"b"), budget=_budget())
            assert _peek(store, k_miss) is None
            assert _peek(store, _key("other")) is not None
            assert _peek(store, _key("evictor")) is not None

    def test_unpinned_commit_is_evictable_on_max_entries(self, make_store: StoreFactory) -> None:
        store = make_store(max_bytes=1024, max_entries=2)
        k1, k2, k3 = _key("k1"), _key("k2"), _key("k3")
        r1 = _checked(b"1", b"t", b"a")
        r2 = _checked(b"2", b"t", b"b")
        r3 = _checked(b"3", b"t", b"c")
        assert store.commit(k1, r1, budget=_budget()) == r1
        assert store.commit(k2, r2, budget=_budget()) == r2
        assert store.commit(k3, r3, budget=_budget()) == r3
        assert _peek(store, k1) is None
        assert _peek(store, k2) == r2
        assert _peek(store, k3) == r3

    def test_lru_refreshed_by_pin_and_matching_commit(self, make_store: StoreFactory) -> None:
        store = make_store(max_bytes=1024, max_entries=2)
        k1, k2, k3, k4 = _key("k1"), _key("k2"), _key("k3"), _key("k4")
        r1, r2 = _checked(b"1"), _checked(b"2")
        store.commit(k1, r1, budget=_budget())
        store.commit(k2, r2, budget=_budget())
        with store.pin(k1, budget=_budget()) as seen:
            assert seen == r1
        store.commit(k3, _checked(b"3"), budget=_budget())
        assert _peek(store, k1) == r1
        assert _peek(store, k2) is None
        assert store.commit(k1, _checked(b"1", bundle=b"dup"), budget=_budget()) == r1
        store.commit(k4, _checked(b"4"), budget=_budget())
        assert _peek(store, k1) == r1
        assert _peek(store, k3) is None

    def test_max_bytes_multi_victim_eviction(self, make_store: StoreFactory) -> None:
        # Each record: key(2) + inst(1) + type(1) + bundle(6) = 10 bytes.
        store = make_store(max_bytes=40, max_entries=10)
        for idx in range(4):
            store.commit(_key(f"k{idx}"), _checked(b"i", b"t", b"x" * 6), budget=_budget())
        big = _checked(b"i", b"t", b"y" * 21)  # 2 + 1 + 1 + 21 = 25 bytes (needs 3 victims)
        assert store.commit(_key("kb"), big, budget=_budget()) == big
        assert _peek(store, _key("k0")) is None
        assert _peek(store, _key("k1")) is None
        assert _peek(store, _key("k2")) is None
        assert _peek(store, _key("k3")) is not None
        assert _peek(store, _key("kb")) == big

    def test_pin_skips_pinned_oldest_and_evicts_next_oldest(self, make_store: StoreFactory) -> None:
        store = make_store(max_bytes=1024, max_entries=3)
        k1, k2, k3, k4 = _key("k1"), _key("k2"), _key("k3"), _key("k4")
        r1 = _checked(b"1")
        store.commit(k1, r1, budget=_budget())
        store.commit(k2, _checked(b"2"), budget=_budget())
        store.commit(k3, _checked(b"3"), budget=_budget())
        with store.pin(k1, budget=_budget()) as held:
            assert held == r1
            store.commit(k4, _checked(b"4"), budget=_budget())
            assert _peek(store, k1) == r1
            assert _peek(store, k2) is None
            assert _peek(store, k3) is not None
            assert _peek(store, k4) is not None

    def test_oversized_commit_is_ephemeral_and_evicts_zero_entries(
        self, make_store: StoreFactory
    ) -> None:
        store = make_store(max_bytes=32, max_entries=4)
        k1 = _key("k1")
        r1 = _checked(b"1", b"t", b"a" * 4)
        store.commit(k1, r1, budget=_budget())
        huge = _checked(b"h", b"t", b"z" * 100)
        assert store.commit(_key("kh"), huge, budget=_budget()) == huge
        assert _peek(store, _key("kh")) is None
        assert _peek(store, k1) == r1

    def test_infeasible_pinned_plus_incoming_evicts_zero_siblings(
        self, make_store: StoreFactory
    ) -> None:
        # k1: 2+1+1+56 = 60B, k2: 2+1+1+36 = 40B, incoming k3: 2+1+1+46 = 50B
        store = make_store(max_bytes=100, max_entries=10)
        k1, k2, k3 = _key("k1"), _key("k2"), _key("k3")
        r1 = _checked(b"1", b"t", b"a" * 56)
        r2 = _checked(b"2", b"t", b"b" * 36)
        r3 = _checked(b"3", b"t", b"c" * 46)
        store.commit(k1, r1, budget=_budget())
        store.commit(k2, r2, budget=_budget())
        with store.pin(k1, budget=_budget()):
            assert store.commit(k3, r3, budget=_budget()) == r3
            assert _peek(store, k2) == r2
            assert _peek(store, k3) is None

    def test_all_pinned_and_all_dispute_saturation(self, make_store: StoreFactory) -> None:
        pinned_store = make_store(max_bytes=1024, max_entries=2)
        k1, k2, k3 = _key("k1"), _key("k2"), _key("k3")
        r1, r2, r3 = _checked(b"1"), _checked(b"2"), _checked(b"3")
        pinned_store.commit(k1, r1, budget=_budget())
        pinned_store.commit(k2, r2, budget=_budget())
        with pinned_store.pin(k1, budget=_budget()), pinned_store.pin(k2, budget=_budget()):
            assert pinned_store.commit(k3, r3, budget=_budget()) == r3
            assert _peek(pinned_store, k3) is None
            assert _peek(pinned_store, k1) == r1
            assert _peek(pinned_store, k2) == r2

        dispute_store = make_store(max_bytes=1024, max_entries=2)
        dispute_store.commit(k1, _checked(b"1"), budget=_budget())
        d1 = dispute_store.commit(k1, _rejected("x"), budget=_budget())
        dispute_store.commit(k2, _checked(b"2"), budget=_budget())
        d2 = dispute_store.commit(k2, _rejected("y"), budget=_budget())
        assert dispute_store.commit(k3, r3, budget=_budget()) == r3
        assert _peek(dispute_store, k3) is None
        assert _peek(dispute_store, k1) == d1
        assert _peek(dispute_store, k2) == d2

    def test_empty_and_binary_keys_and_utf8_payloads(self, make_store: StoreFactory) -> None:
        store = make_store(max_bytes=256, max_entries=4)
        k_empty = _key(b"")
        k_bin = _key(b"\x00\xff\xfe\x80\x01")
        r_empty = _checked(b"", b"", b"")
        r_bin = _checked(b"\x00\xff", b"\xfe", b"\x00\x01\xff")
        r_utf8 = _rejected("échec-🔥")
        assert store.commit(k_empty, r_empty, budget=_budget()) == r_empty
        assert store.commit(k_bin, r_bin, budget=_budget()) == r_bin
        assert store.commit(_key("u"), r_utf8, budget=_budget()) == r_utf8
        assert _peek(store, k_empty) == r_empty
        assert _peek(store, k_bin) == r_bin
        assert _peek(store, _key("u")) == r_utf8

    def test_reentrant_nested_pins_protect_until_outermost_exit(
        self, make_store: StoreFactory
    ) -> None:
        store = make_store(max_bytes=1024, max_entries=2)
        k1 = _key("k1")
        r1 = _checked(b"1")
        store.commit(k1, r1, budget=_budget())
        with store.pin(k1, budget=_budget()) as outer:
            assert outer == r1
            with store.pin(k1, budget=_budget()) as inner:
                assert inner == r1
                store.commit(_key("f1"), _checked(b"a"), budget=_budget())
                store.commit(_key("f2"), _checked(b"b"), budget=_budget())
            store.commit(_key("f3"), _checked(b"c"), budget=_budget())
            assert _peek(store, k1) == r1
        store.commit(_key("f4"), _checked(b"d"), budget=_budget())
        store.commit(_key("f5"), _checked(b"e"), budget=_budget())
        assert _peek(store, k1) is None

    def test_overlapping_non_lifo_multi_thread_pins(self, make_store: StoreFactory) -> None:
        store = make_store(max_bytes=1024, max_entries=2)
        k1, r1 = _key("k1"), _checked(b"1")
        store.commit(k1, r1, budget=_budget())
        t1_in, t2_in, t1_rel, t1_out, t2_rel = (threading.Event() for _ in range(5))

        def _holder_one() -> None:
            with store.pin(k1, budget=_budget()) as seen:
                assert seen == r1
                t1_in.set()
                t1_rel.wait(timeout=5.0)
            t1_out.set()

        def _holder_two() -> None:
            t1_in.wait(timeout=5.0)
            with store.pin(k1, budget=_budget()) as seen:
                assert seen == r1
                t2_in.set()
                t2_rel.wait(timeout=5.0)

        t1, t2 = threading.Thread(target=_holder_one), threading.Thread(target=_holder_two)
        t1.start()
        t2.start()
        assert t2_in.wait(timeout=5.0)
        t1_rel.set()
        assert t1_out.wait(timeout=5.0)
        store.commit(_key("a"), _checked(b"a"), budget=_budget())
        store.commit(_key("b"), _checked(b"b"), budget=_budget())
        assert _peek(store, k1) == r1
        t2_rel.set()
        t1.join(timeout=5.0)
        t2.join(timeout=5.0)
        store.commit(_key("c"), _checked(b"c"), budget=_budget())
        store.commit(_key("d"), _checked(b"d"), budget=_budget())
        assert _peek(store, k1) is None

    @pytest.mark.parametrize("exc_cls", [ValueError, KeyboardInterrupt])
    def test_exception_and_keyboard_interrupt_unwind_release_pin(
        self, make_store: StoreFactory, exc_cls: type[BaseException]
    ) -> None:
        store = make_store(max_bytes=1024, max_entries=1)
        k1 = _key("k1")
        store.commit(k1, _checked(b"1"), budget=_budget())
        with pytest.raises(exc_cls), store.pin(k1, budget=_budget()):
            raise exc_cls("boom")
        store.commit(_key("k2"), _checked(b"2"), budget=_budget())
        assert _peek(store, k1) is None

    def test_single_use_pin_rejects_reentry(self, make_store: StoreFactory) -> None:
        store = make_store(max_bytes=1024, max_entries=2)
        k1 = _key("k1")
        store.commit(k1, _checked(b"1"), budget=_budget())
        active_pin = store.pin(k1, budget=_budget())
        with active_pin, pytest.raises(RuntimeError):
            active_pin.__enter__()
        with pytest.raises(RuntimeError):
            active_pin.__enter__()

        miss_pin = store.pin(_key("miss"), budget=_budget())
        with miss_pin:
            pass
        with pytest.raises(RuntimeError):
            miss_pin.__enter__()

        expired = Budget(Limits(work=1, transient_bytes=64, seconds=60.0))
        expired.charge(1)
        failed_pin = store.pin(k1, budget=expired)
        with pytest.raises(BudgetExceeded):
            failed_pin.__enter__()
        with pytest.raises(RuntimeError):
            failed_pin.__enter__()

    def test_unentered_and_double_exit_never_underflow(self, make_store: StoreFactory) -> None:
        store = make_store(max_bytes=1024, max_entries=1)
        k1 = _key("k1")
        r1 = _checked(b"1")
        store.commit(k1, r1, budget=_budget())
        unentered = store.pin(k1, budget=_budget())
        unentered.__exit__(None, None, None)
        with store.pin(k1, budget=_budget()) as sibling:
            assert sibling == r1
            double = store.pin(k1, budget=_budget())
            double.__enter__()
            double.__exit__(None, None, None)
            double.__exit__(None, None, None)
            store.commit(_key("k2"), _checked(b"2"), budget=_budget())
            assert _peek(store, k1) == r1
        store.commit(_key("k2"), _checked(b"2"), budget=_budget())
        assert _peek(store, k1) is None

    def test_pin_exit_charges_zero_and_never_raises_after_deadline(
        self, make_store: StoreFactory
    ) -> None:
        store = make_store(max_bytes=1024, max_entries=1)
        k1 = _key("k1")
        r1 = _checked(b"1")
        store.commit(k1, r1, budget=_budget())
        clock = _FakeClock()
        tight = Budget(Limits(work=1, transient_bytes=64, seconds=5.0), _clock=clock)
        with store.pin(k1, budget=tight) as seen:
            assert seen == r1
            clock.advance(10.0)
        store.commit(_key("k2"), _checked(b"2"), budget=_budget())
        assert _peek(store, k1) is None

    @pytest.mark.parametrize(
        ("first", "second"),
        [
            (_checked(b"i", b"t", b"b"), _rejected("bad")),
            (_rejected("bad"), _checked(b"i", b"t", b"b")),
            (_checked(b"i1", b"t", b"b"), _checked(b"i2", b"t", b"b")),
            (_checked(b"i", b"t1", b"b"), _checked(b"i", b"t2", b"b")),
            (_rejected("bad-1"), _rejected("bad-2")),
        ],
    )
    def test_all_five_contradiction_pairs(
        self, make_store: StoreFactory, first: Record, second: Record
    ) -> None:
        store = make_store(max_bytes=1024, max_entries=4)
        key = _key("k")
        assert store.commit(key, first, budget=_budget()) == first
        result = store.commit(key, second, budget=_budget())
        assert result == Dispute(verdict_of(first), verdict_of(second))
        assert _peek(store, key) == result

    def test_matching_commit_preserves_original_bundle_identity(
        self, make_store: StoreFactory
    ) -> None:
        store = make_store(max_bytes=1024, max_entries=4)
        key = _key("k")
        first = _checked(b"i", b"t", b"original")
        duplicate = _checked(b"i", b"t", b"replacement")
        assert store.commit(key, first, budget=_budget()) == first
        assert store.commit(key, duplicate, budget=_budget()) == first
        assert _peek(store, key) == first

    def test_third_commit_on_dispute_returns_existing_including_oversized(
        self, make_store: StoreFactory
    ) -> None:
        store = make_store(max_bytes=64, max_entries=4)
        key, sib = _key("k"), _key("s")
        r_sib = _checked(b"s", b"t", b"ok")
        store.commit(key, _checked(b"1", b"t", b"a"), budget=_budget())
        dispute = store.commit(key, _rejected("no"), budget=_budget())
        store.commit(sib, r_sib, budget=_budget())
        oversized = _checked(b"9", b"t", b"x" * 200)
        assert store.commit(key, oversized, budget=_budget()) == dispute
        assert _peek(store, key) == dispute
        assert _peek(store, sib) == r_sib

    def test_dispute_promotion_frees_bundle_capacity(self, make_store: StoreFactory) -> None:
        # k1: 2+1+1+176 = 180B; dispute: 2+2+3 = 7B; k2: 2+1+1+146 = 150B
        store = make_store(max_bytes=200, max_entries=4)
        k1, k2 = _key("k1"), _key("k2")
        store.commit(k1, _checked(b"1", b"t", b"a" * 176), budget=_budget())
        dispute = store.commit(k1, _rejected("bad"), budget=_budget())
        r2 = _checked(b"2", b"t", b"b" * 146)
        assert store.commit(k2, r2, budget=_budget()) == r2
        assert _peek(store, k1) == dispute
        assert _peek(store, k2) == r2

    def test_pinned_record_promoted_to_dispute_never_leaks_into_lru(
        self, make_store: StoreFactory
    ) -> None:
        store = make_store(max_bytes=1024, max_entries=2)
        k1, k2, k3 = _key("k1"), _key("k2"), _key("k3")
        r1 = _checked(b"1", b"t", b"orig")
        store.commit(k1, r1, budget=_budget())
        with store.pin(k1, budget=_budget()) as held:
            assert held == r1
            dispute = store.commit(k1, _rejected("boom"), budget=_budget())
            assert isinstance(dispute, Dispute)
            assert held == r1
        for idx in range(5):
            store.commit(_key(f"f{idx}"), _checked(b"f"), budget=_budget())
        assert _peek(store, k1) == dispute
        assert _peek(store, _key("f4")) is not None
        assert _peek(store, _key("f3")) is None
        store.commit(k2, _checked(b"2"), budget=_budget())
        with store.pin(k1, budget=_budget()) as d_seen:
            assert d_seen == dispute
            store.commit(k3, _checked(b"3"), budget=_budget())
        assert _peek(store, k1) == dispute
        assert _peek(store, k2) is None
        assert _peek(store, k3) is not None

    def test_contradiction_detected_when_incoming_bundle_exceeds_max_bytes(
        self, make_store: StoreFactory
    ) -> None:
        store = make_store(max_bytes=32, max_entries=4)
        key = _key("k")
        store.commit(key, _rejected("bad"), budget=_budget())
        huge = _checked(b"1", b"t", b"z" * 500)
        result = store.commit(key, huge, budget=_budget())
        assert result == Dispute(Rejected("bad"), Checked(b"1", b"t"))
        assert _peek(store, key) == result

    def test_huge_cause_dispute_recorded_and_blocks_normal_caching(
        self, make_store: StoreFactory
    ) -> None:
        store = make_store(max_bytes=64, max_entries=4)
        key, sib = _key("k"), _key("s")
        store.commit(key, _checked(b"1", b"t", b"a"), budget=_budget())
        store.commit(sib, _checked(b"2", b"t", b"b"), budget=_budget())
        huge_rej = _rejected("x" * 200)
        dispute = store.commit(key, huge_rej, budget=_budget())
        assert dispute == Dispute(Checked(b"1", b"t"), huge_rej)
        assert _peek(store, key) == dispute
        assert _peek(store, sib) is None
        empty_rec = _checked(b"", b"", b"")
        assert store.commit(_key(b""), empty_rec, budget=_budget()) == empty_rec
        assert _peek(store, _key(b"")) is None

    def test_unpin_after_cross_entry_dispute_growth_evicts_excess_bytes(
        self, make_store: StoreFactory
    ) -> None:
        store = make_store(max_bytes=64, max_entries=4)
        k1, k2 = _key("k1"), _key("k2")
        r1 = _checked(b"1", b"t", b"a" * 30)
        store.commit(k1, r1, budget=_budget())
        store.commit(k2, _checked(b"2", b"t", b"b" * 10), budget=_budget())
        with store.pin(k1, budget=_budget()) as held:
            assert held == r1
            dispute = store.commit(k2, _rejected("x" * 60), budget=_budget())
            assert isinstance(dispute, Dispute)
            assert _peek(store, k1) == r1
        assert _peek(store, k1) is None
        assert _peek(store, k2) == dispute

    def test_evicted_and_ephemeral_records_create_no_phantom_disputes(
        self, make_store: StoreFactory
    ) -> None:
        store = make_store(max_bytes=32, max_entries=1)
        k1 = _key("k1")
        store.commit(k1, _checked(b"1", b"t", b"a"), budget=_budget())
        store.commit(_key("k2"), _checked(b"2", b"t", b"b"), budget=_budget())
        r_new = _rejected("different")
        assert store.commit(k1, r_new, budget=_budget()) == r_new

        k_over = _key("o")
        huge = _checked(b"9", b"t", b"x" * 200)
        assert store.commit(k_over, huge, budget=_budget()) == huge
        small = _rejected("small")
        assert store.commit(k_over, small, budget=_budget()) == small

    def test_budget_exceeded_on_pin_enter_does_not_refresh_lru(
        self, make_store: StoreFactory
    ) -> None:
        store = make_store(max_bytes=1024, max_entries=2)
        k1, k2, k3 = _key("k1"), _key("k2"), _key("k3")
        store.commit(k1, _checked(b"1"), budget=_budget())
        store.commit(k2, _checked(b"2"), budget=_budget())
        exhausted = _budget(work=1)
        exhausted.charge(1)
        with pytest.raises(BudgetExceeded) as exc_info, store.pin(k1, budget=exhausted):
            pass
        _assert_exceeded(exc_info, "operation", "work")
        store.commit(k3, _checked(b"3"), budget=_budget())
        assert _peek(store, k1) is None
        assert _peek(store, k2) is not None

    def test_budget_exceeded_on_commit_leaves_store_unchanged(
        self, make_store: StoreFactory
    ) -> None:
        store = make_store(max_bytes=1024, max_entries=2)
        k1, k2, k3 = _key("k1"), _key("k2"), _key("k3")
        r1 = _checked(b"1")
        store.commit(k1, r1, budget=_budget())
        store.commit(k2, _checked(b"2"), budget=_budget())
        clock = _FakeClock()
        root = Budget(Limits(work=10, transient_bytes=64, seconds=5.0), _clock=clock)
        call = root.restrict(Limits(work=1, transient_bytes=64, seconds=5.0), scope="call")
        call.charge(1)
        with pytest.raises(BudgetExceeded) as work_err:
            store.commit(k1, _rejected("conflict"), budget=call)
        _assert_exceeded(work_err, "call", "work")
        assert _peek(store, k1) == r1
        clock.advance(10.0)
        with pytest.raises(BudgetExceeded) as deadline_err:
            store.commit(k3, _checked(b"3"), budget=root)
        _assert_exceeded(deadline_err, "operation", "deadline")
        assert _peek(store, k3) is None

    def test_pin_and_commit_charge_positive_work(self, make_store: StoreFactory) -> None:
        store = make_store(max_bytes=1024, max_entries=4)
        k1 = _key("k1")
        b_commit = _budget(work=1)
        store.commit(k1, _checked(b"1"), budget=b_commit)
        with pytest.raises(BudgetExceeded) as err_commit:
            store.commit(_key("k2"), _checked(b"2"), budget=b_commit)
        _assert_exceeded(err_commit, "operation", "work")

        b_pin = _budget(work=1)
        with store.pin(k1, budget=b_pin) as seen:
            assert seen is not None
        with pytest.raises(BudgetExceeded) as err_pin, store.pin(k1, budget=b_pin):
            pass
        _assert_exceeded(err_pin, "operation", "work")

    def test_matching_commit_oversized_bundle_preserves_existing(
        self, make_store: StoreFactory
    ) -> None:
        store = make_store(max_bytes=64, max_entries=4)
        k1, k2 = _key("k1"), _key("k2")
        r1 = _checked(b"i", b"t", b"small")
        r2 = _checked(b"2", b"t", b"sib")
        store.commit(k1, r1, budget=_budget())
        store.commit(k2, r2, budget=_budget())
        huge_dup = _checked(b"i", b"t", b"x" * 500)
        assert store.commit(k1, huge_dup, budget=_budget()) == r1
        assert _peek(store, k1) == r1
        assert _peek(store, k2) == r2

    def test_zero_byte_record_eviction_under_byte_pressure(self, make_store: StoreFactory) -> None:
        # k_empty is 0B; k1 is 2+1+1+12 = 16B; k2 is 16B.
        store = make_store(max_bytes=16, max_entries=2)
        k_empty = _key(b"")
        r_empty = _checked(b"", b"", b"")
        k1, k2 = _key("k1"), _key("k2")
        r1 = _checked(b"1", b"t", b"a" * 12)
        r2 = _checked(b"2", b"t", b"b" * 12)
        assert store.commit(k_empty, r_empty, budget=_budget()) == r_empty
        assert store.commit(k1, r1, budget=_budget()) == r1
        assert store.commit(k2, r2, budget=_budget()) == r2
        assert _peek(store, k_empty) is None
        assert _peek(store, k1) is None
        assert _peek(store, k2) == r2

    def test_pin_respects_nested_budget_restrict(self, make_store: StoreFactory) -> None:
        store = make_store(max_bytes=1024, max_entries=4)
        k1 = _key("k1")
        r1 = _checked(b"1")
        store.commit(k1, r1, budget=_budget())
        root = _budget(work=10)
        child = root.restrict(Limits(work=1, transient_bytes=64, seconds=30.0), scope="call")
        with store.pin(k1, budget=child) as seen:
            assert seen == r1
        with pytest.raises(BudgetExceeded) as exc_info, store.pin(k1, budget=child):
            pass
        _assert_exceeded(exc_info, "call", "work")

    def test_multithreaded_contradiction_storm(self, make_store: StoreFactory) -> None:
        store = make_store(max_bytes=4096, max_entries=8)
        key, thread_count = _key("storm"), 8
        barrier = threading.Barrier(thread_count)
        results: list[Record | Dispute] = []
        errors: list[BaseException] = []
        lock = threading.Lock()

        def _worker(idx: int) -> None:
            record = _checked(f"v{idx}".encode(), b"t", f"b{idx}".encode())
            barrier.wait(timeout=5.0)
            outcome = store.commit(key, record, budget=_budget())
            with lock:
                results.append(outcome)

        threads = [
            threading.Thread(target=_guarded(errors, lock, partial(_worker, i)))
            for i in range(thread_count)
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=5.0)
            assert not thread.is_alive()
        assert errors == []
        assert len(results) == thread_count
        final = _peek(store, key)
        assert isinstance(final, Dispute)
        records = [item for item in results if not isinstance(item, Dispute)]
        disputes = [item for item in results if isinstance(item, Dispute)]
        assert len(records) == 1
        assert len(disputes) == thread_count - 1
        assert verdict_of(records[0]) == final.first
        assert all(item == final for item in disputes)

    def test_multithreaded_pinner_vs_flooder(self, make_store: StoreFactory) -> None:
        store = make_store(max_bytes=4096, max_entries=4)
        hot = _key("hot")
        r_hot = _checked(b"hot", b"t", b"payload")
        store.commit(hot, r_hot, budget=_budget())
        stop = threading.Event()
        errors: list[BaseException] = []
        lock = threading.Lock()

        def _flooder(tid: int) -> None:
            for step in range(80):
                store.commit(_key(f"f-{tid}-{step}"), _checked(b"f"), budget=_budget())

        pinner = threading.Thread(
            target=_guarded(errors, lock, lambda: _spin_pin(store, hot, r_hot, stop))
        )
        flooders = [
            threading.Thread(target=_guarded(errors, lock, partial(_flooder, i))) for i in range(4)
        ]
        pinner.start()
        for worker in flooders:
            worker.start()
        for worker in flooders:
            worker.join(timeout=30.0)
            assert not worker.is_alive()
        stop.set()
        pinner.join(timeout=5.0)
        assert not pinner.is_alive()
        assert errors == []

    def test_multithreaded_record_to_dispute_under_concurrent_pins(
        self, make_store: StoreFactory
    ) -> None:
        store = make_store(max_bytes=4096, max_entries=4)
        key, orig = _key("promo"), _checked(b"orig", b"t", b"p" * 32)
        store.commit(key, orig, budget=_budget())
        barrier = threading.Barrier(6)
        seen_values: list[Record | Dispute | None] = []
        errors: list[BaseException] = []
        lock = threading.Lock()

        def _reader() -> None:
            barrier.wait(timeout=5.0)
            for _ in range(40):
                with store.pin(key, budget=_budget()) as value, lock:
                    seen_values.append(value)

        def _writer(tag: str) -> None:
            barrier.wait(timeout=5.0)
            store.commit(key, _rejected(tag), budget=_budget())

        threads = [
            *(threading.Thread(target=_guarded(errors, lock, _reader)) for _ in range(4)),
            threading.Thread(target=_guarded(errors, lock, lambda: _writer("w1"))),
            threading.Thread(target=_guarded(errors, lock, lambda: _writer("w2"))),
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=30.0)
            assert not thread.is_alive()
        assert errors == []
        assert len(seen_values) == 160
        final = _peek(store, key)
        assert isinstance(final, Dispute)
        assert final.first == orig.checked
        assert all(val in (orig, final) for val in seen_values)

    def test_shared_budget_and_store_no_deadlock(self, make_store: StoreFactory) -> None:
        store = make_store(max_bytes=4096, max_entries=8)
        shared = _budget(work=10_000, transient_bytes=1024, seconds=30.0)
        barrier = threading.Barrier(6)
        errors: list[BaseException] = []
        lock = threading.Lock()

        def _worker(tid: int) -> None:
            barrier.wait(timeout=5.0)
            for step in range(100):
                _pin_or_commit(store, _key(f"k-{step % 12}"), tid, shared)

        threads = [
            threading.Thread(target=_guarded(errors, lock, partial(_worker, i))) for i in range(6)
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=30.0)
            assert not thread.is_alive()
        assert errors == []
