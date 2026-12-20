#!/usr/bin/env python3
"""Benchmark suite for verification_v2.storage DoS resistance, scaling, and allocations.

Usage:
    # 1. Run memory or disk scenarios and enforce CI-safe thresholds
    .venv/bin/python benchmarks/storage_bench.py run --assert-thresholds
    .venv/bin/python benchmarks/storage_bench.py run --store disk --assert-thresholds

    # 2. Save baseline and candidate JSON reports, then compare side by side
    .venv/bin/python benchmarks/storage_bench.py run --label base --out base.json
    .venv/bin/python benchmarks/storage_bench.py run --label cand --out cand.json
    .venv/bin/python benchmarks/storage_bench.py compare base.json cand.json

    # 3. Render a comparison chart (requires optional matplotlib)
    python3 benchmarks/storage_bench.py plot base.json cand.json --out bench.png
"""

from __future__ import annotations

import argparse
import gc
import hashlib
import importlib
import json
import math
import os
import platform
import shutil
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import tracemalloc
from collections.abc import Callable, Sequence
from contextlib import ExitStack
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Final, Literal, Protocol, cast

_REPO_ROOT = Path(__file__).resolve().parent.parent
_SRC_ROOT = _REPO_ROOT / "src"
if str(_SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(_SRC_ROOT))

from discovery_net.verification_v2.budget import Budget, Limits  # noqa: E402
from discovery_net.verification_v2.checking.backends import (  # noqa: E402
    Bundle,
    CheckedBundle,
    CheckKey,
    CheckStore,
    Dispute,
    Record,
)
from discovery_net.verification_v2.models import Checked, Rejected  # noqa: E402
from discovery_net.verification_v2.storage import DiskCheckStore, MemoryCheckStore  # noqa: E402

type StoreKind = Literal["memory", "disk"]
type ScenarioName = Literal[
    "eviction_pinned_prefix_dos",
    "cache_flood_thrash",
    "oversized_bundle_reject",
    "pin_miss_phantom_dos",
    "pin_starvation_all_pinned",
    "dispute_vs_flood_isolation",
    "dispute_promotion_heavy_bundle",
    "threaded_pin_commit_race",
    "disk_commit_and_reopen_hit",
    "disk_corrupt_blob_recovery",
    "disk_orphan_reopen_gc",
]

SCENARIO_NAMES: Final[tuple[ScenarioName, ...]] = (
    "eviction_pinned_prefix_dos",
    "cache_flood_thrash",
    "oversized_bundle_reject",
    "pin_miss_phantom_dos",
    "pin_starvation_all_pinned",
    "dispute_vs_flood_isolation",
    "dispute_promotion_heavy_bundle",
    "threaded_pin_commit_race",
)
DISK_ONLY_SCENARIOS: Final[tuple[ScenarioName, ...]] = (
    "disk_commit_and_reopen_hit",
    "disk_corrupt_blob_recovery",
    "disk_orphan_reopen_gc",
)
ALL_SCENARIO_NAMES: Final[tuple[ScenarioName, ...]] = (*SCENARIO_NAMES, *DISK_ONLY_SCENARIOS)

_NS_PER_MS: Final[float] = 1_000_000.0
_MIB: Final[int] = 1_048_576
_MAX_RETAINED_BYTES: Final[int] = 16_384
_FIXED_OPS: Final[int] = 256
_DISK_FIXED_OPS: Final[int] = 32
_FLOOD_SLOTS: Final[int] = 128


@dataclass(frozen=True, slots=True)
class ScenarioSpec:
    """Default sizes and regression thresholds for one storage benchmark scenario."""

    size_small: int
    size_large: int
    max_median_ms: float
    max_scaling_ratio: float
    max_peak_bytes: int


_MEMORY_SPECS: Final[dict[ScenarioName, ScenarioSpec]] = {
    "eviction_pinned_prefix_dos": ScenarioSpec(1024, 2048, 40.0, 1.8, 512 * 1024),
    "cache_flood_thrash": ScenarioSpec(1024, 2048, 80.0, 3.0, 2 * _MIB),
    "oversized_bundle_reject": ScenarioSpec(1024, 2048, 60.0, 3.0, 256 * 1024),
    "pin_miss_phantom_dos": ScenarioSpec(1024, 2048, 60.0, 3.0, 32 * 1024),
    "pin_starvation_all_pinned": ScenarioSpec(1024, 2048, 40.0, 1.8, 256 * 1024),
    "dispute_vs_flood_isolation": ScenarioSpec(1024, 2048, 40.0, 1.8, 512 * 1024),
    "dispute_promotion_heavy_bundle": ScenarioSpec(1024, 2048, 120.0, 3.2, 4 * _MIB),
    "threaded_pin_commit_race": ScenarioSpec(512, 1024, 150.0, 3.2, 2 * _MIB),
}

_DISK_SPECS: Final[dict[ScenarioName, ScenarioSpec]] = {
    "eviction_pinned_prefix_dos": ScenarioSpec(32, 64, 800.0, 2.2, 1 * _MIB),
    "cache_flood_thrash": ScenarioSpec(32, 64, 1500.0, 3.2, 2 * _MIB),
    "oversized_bundle_reject": ScenarioSpec(512, 1024, 80.0, 3.0, 256 * 1024),
    "pin_miss_phantom_dos": ScenarioSpec(512, 1024, 80.0, 3.0, 64 * 1024),
    "pin_starvation_all_pinned": ScenarioSpec(32, 64, 80.0, 2.0, 256 * 1024),
    "dispute_vs_flood_isolation": ScenarioSpec(32, 64, 800.0, 2.2, 1 * _MIB),
    "dispute_promotion_heavy_bundle": ScenarioSpec(32, 64, 1500.0, 3.2, 2 * _MIB),
    "threaded_pin_commit_race": ScenarioSpec(32, 64, 2000.0, 3.5, 2 * _MIB),
    "disk_commit_and_reopen_hit": ScenarioSpec(32, 64, 800.0, 3.0, 2 * _MIB),
    "disk_corrupt_blob_recovery": ScenarioSpec(32, 64, 1500.0, 3.2, 2 * _MIB),
    "disk_orphan_reopen_gc": ScenarioSpec(64, 128, 800.0, 3.2, 2 * _MIB),
}


def _noop() -> None:
    return None


@dataclass(frozen=True, slots=True)
class _PreparedTrial:
    run: Callable[[], int]
    verify: Callable[[], None]
    cleanup: Callable[[], None] = _noop


type _Builder = Callable[[int, int, StoreKind], _PreparedTrial]


@dataclass(frozen=True, slots=True)
class RunSettings:
    """Validated parameters for a single benchmark invocation."""

    store: StoreKind
    label: str
    out: Path | None
    scale: float
    trials: int
    warmup: int
    threads: int
    scenarios: tuple[ScenarioName, ...]
    assert_thresholds: bool


@dataclass(frozen=True, slots=True)
class ScenarioResult:
    """Measured latency, scaling, and allocation statistics for one scenario."""

    scenario: ScenarioName
    size_small: int
    size_large: int
    trials: int
    small_median_ms: float
    median_ms: float
    p25_ms: float
    p75_ms: float
    min_ms: float
    max_ms: float
    scaling_ratio: float
    peak_alloc_bytes: int
    retained_alloc_bytes: int


@dataclass(frozen=True, slots=True)
class BenchmarkReport:
    """Self-describing JSON report for a complete storage benchmark run."""

    schema_version: int
    store: StoreKind
    label: str
    timestamp_utc: str
    git_sha: str
    git_branch: str
    git_dirty: bool
    python_version: str
    platform_info: str
    cpu_count: int | None
    scale: float
    warmup_trials: int
    measured_trials: int
    threads: int
    results: list[ScenarioResult]


class _PlotAxes(Protocol):
    bar: Callable[..., object]
    set_xticklabels: Callable[..., object]
    grid: Callable[..., object]
    legend: Callable[..., object]

    def set_xticks(self, _ticks: Sequence[int]) -> object: ...

    def set_title(self, _label: str) -> object: ...

    def set_ylabel(self, _ylabel: str) -> object: ...


class _PlotFigure(Protocol):
    suptitle: Callable[..., object]

    def tight_layout(self) -> object: ...

    def savefig(self, _fname: Path) -> object: ...


class _MatplotlibModule(Protocol):
    def use(self, _backend: str) -> None: ...


class _PyplotModule(Protocol):
    subplots: Callable[..., tuple[_PlotFigure, tuple[_PlotAxes, _PlotAxes]]]


def _budget(work: int = 10_000_000) -> Budget:
    return Budget(Limits(work=work, transient_bytes=64 * _MIB, seconds=600.0))


def _record(tag: bytes, payload: bytes = b"payload") -> CheckedBundle:
    return CheckedBundle(Checked(tag, b"type"), Bundle(payload))


def _remove_temp_dir(temp_dir: Path) -> None:
    if temp_dir.exists():
        shutil.rmtree(temp_dir)
    if temp_dir.exists():
        raise AssertionError(f"benchmark temp dir leaked: {temp_dir}")


def _open_store(
    store_kind: StoreKind, *, max_bytes: int, max_entries: int
) -> tuple[CheckStore, Callable[[], None]]:
    if store_kind == "memory":
        return MemoryCheckStore(max_bytes=max_bytes, max_entries=max_entries), _noop
    temp_dir = Path(tempfile.mkdtemp(prefix="storage_bench_disk_"))
    store = DiskCheckStore(temp_dir / "store", max_bytes=max_bytes, max_entries=max_entries)

    def _cleanup() -> None:
        try:
            store.close()
        finally:
            _remove_temp_dir(temp_dir)

    return store, _cleanup


def _fixed_ops(store_kind: StoreKind) -> int:
    return _DISK_FIXED_OPS if store_kind == "disk" else _FIXED_OPS


def _build_eviction_pinned_prefix_dos(
    n: int, _threads: int, store_kind: StoreKind
) -> _PreparedTrial:
    store, store_cleanup = _open_store(store_kind, max_bytes=64 * _MIB, max_entries=n + 16)
    setup_budget = _budget()
    stack = ExitStack()
    pinned_keys = [CheckKey(f"p{i}".encode()) for i in range(n)]
    for key in pinned_keys:
        store.commit(key, _record(key), budget=setup_budget)
        stack.enter_context(store.pin(key, budget=setup_budget))
    for i in range(16):
        k_free = CheckKey(f"u{i}".encode())
        store.commit(k_free, _record(k_free), budget=setup_budget)
    churn_keys = [CheckKey(f"c{i}".encode()) for i in range(_fixed_ops(store_kind))]
    churn_recs = [_record(key) for key in churn_keys]
    run_budget = _budget()

    def _run() -> int:
        start = time.perf_counter_ns()
        for key, rec in zip(churn_keys, churn_recs, strict=True):
            store.commit(key, rec, budget=run_budget)
        return time.perf_counter_ns() - start

    def _verify() -> None:
        check_budget = _budget()
        with store.pin(pinned_keys[0], budget=check_budget) as first:
            ok = first is not None
        with store.pin(churn_keys[-1], budget=check_budget) as last:
            ok = ok and last is not None
        stack.close()
        if not ok:
            raise AssertionError("eviction_pinned_prefix_dos invariant failed")

    def _cleanup() -> None:
        try:
            stack.close()
        finally:
            store_cleanup()

    return _PreparedTrial(_run, _verify, _cleanup)


def _build_cache_flood_thrash(n: int, _threads: int, store_kind: StoreKind) -> _PreparedTrial:
    slots = min(_FLOOD_SLOTS, max(8, n // 2)) if store_kind == "disk" else _FLOOD_SLOTS
    store, cleanup = _open_store(store_kind, max_bytes=64 * _MIB, max_entries=slots)
    keys = [CheckKey(f"f{i}".encode()) for i in range(n)]
    recs = [_record(key) for key in keys]
    run_budget = _budget()

    def _run() -> int:
        start = time.perf_counter_ns()
        for key, rec in zip(keys, recs, strict=True):
            store.commit(key, rec, budget=run_budget)
        return time.perf_counter_ns() - start

    def _verify() -> None:
        check_budget = _budget()
        with store.pin(keys[0], budget=check_budget) as oldest:
            ok = oldest is None
        with store.pin(keys[-1], budget=check_budget) as newest:
            ok = ok and newest is not None
        if not ok:
            raise AssertionError("cache_flood_thrash invariant failed")

    return _PreparedTrial(_run, _verify, cleanup)


def _build_oversized_bundle_reject(n: int, _threads: int, store_kind: StoreKind) -> _PreparedTrial:
    store, cleanup = _open_store(store_kind, max_bytes=1024, max_entries=32)
    setup_budget = _budget()
    healthy = CheckKey(b"healthy")
    healthy_rec = _record(b"h", b"ok")
    store.commit(healthy, healthy_rec, budget=setup_budget)
    keys = [CheckKey(f"o{i}".encode()) for i in range(n)]
    huge_bundle = _record(b"big", b"z" * (64 * 1024))
    huge_rejected = Rejected("🔥" * 16_384)
    incoming: tuple[Record, ...] = tuple(
        huge_bundle if idx % 2 == 0 else huge_rejected for idx in range(n)
    )
    run_budget = _budget()
    results: list[Record | Dispute] = []

    def _run() -> int:
        start = time.perf_counter_ns()
        for key, rec in zip(keys, incoming, strict=True):
            results.append(store.commit(key, rec, budget=run_budget))
        return time.perf_counter_ns() - start

    def _verify() -> None:
        with store.pin(healthy, budget=_budget()) as seen:
            healthy_ok = seen == healthy_rec
        if not healthy_ok or any(
            got != expected for got, expected in zip(results, incoming, strict=True)
        ):
            raise AssertionError("oversized_bundle_reject invariant failed")

    return _PreparedTrial(_run, _verify, cleanup)


def _build_pin_miss_phantom_dos(n: int, _threads: int, store_kind: StoreKind) -> _PreparedTrial:
    store, cleanup = _open_store(store_kind, max_bytes=64 * _MIB, max_entries=16)
    keys = [CheckKey(f"m{i}".encode()) for i in range(n)]
    run_budget = _budget()
    hits = 0

    def _run() -> int:
        nonlocal hits
        start = time.perf_counter_ns()
        for key in keys:
            with store.pin(key, budget=run_budget) as seen:
                hits += int(seen is not None)
        return time.perf_counter_ns() - start

    def _verify() -> None:
        check_budget = _budget()
        probe = CheckKey(b"probe")
        with store.pin(probe, budget=check_budget) as miss:
            ok = miss is None and hits == 0
            store.commit(probe, _record(b"p"), budget=check_budget)
            for i in range(16):
                ek = CheckKey(f"e{i}".encode())
                store.commit(ek, _record(ek), budget=check_budget)
        with store.pin(probe, budget=check_budget) as after:
            if not ok or after is not None:
                raise AssertionError("pin_miss_phantom_dos invariant failed")

    return _PreparedTrial(_run, _verify, cleanup)


def _build_pin_starvation_all_pinned(
    n: int, _threads: int, store_kind: StoreKind
) -> _PreparedTrial:
    store, store_cleanup = _open_store(store_kind, max_bytes=64 * _MIB, max_entries=n)
    setup_budget = _budget()
    stack = ExitStack()
    pinned_keys = [CheckKey(f"s{i}".encode()) for i in range(n)]
    for key in pinned_keys:
        store.commit(key, _record(key), budget=setup_budget)
        stack.enter_context(store.pin(key, budget=setup_budget))
    incoming_keys = [CheckKey(f"x{i}".encode()) for i in range(_FIXED_OPS)]
    incoming = _record(b"in")
    run_budget = _budget()
    outcomes: list[Record | Dispute] = []

    def _run() -> int:
        start = time.perf_counter_ns()
        for key in incoming_keys:
            outcomes.append(store.commit(key, incoming, budget=run_budget))
        return time.perf_counter_ns() - start

    def _verify() -> None:
        with store.pin(incoming_keys[-1], budget=_budget()) as seen:
            ok = seen is None and all(item == incoming for item in outcomes)
        stack.close()
        if not ok:
            raise AssertionError("pin_starvation_all_pinned invariant failed")

    def _cleanup() -> None:
        try:
            stack.close()
        finally:
            store_cleanup()

    return _PreparedTrial(_run, _verify, _cleanup)


def _build_dispute_vs_flood_isolation(
    n: int, _threads: int, store_kind: StoreKind
) -> _PreparedTrial:
    store, cleanup = _open_store(store_kind, max_bytes=64 * _MIB, max_entries=n + 16)
    setup_budget = _budget()
    dispute_keys = [CheckKey(f"d{i}".encode()) for i in range(n)]
    for key in dispute_keys:
        store.commit(key, _record(key), budget=setup_budget)
        store.commit(key, Rejected("c"), budget=setup_budget)
    flood_keys = [CheckKey(f"w{i}".encode()) for i in range(_fixed_ops(store_kind))]
    flood_recs = [_record(key) for key in flood_keys]
    run_budget = _budget()

    def _run() -> int:
        start = time.perf_counter_ns()
        for key, rec in zip(flood_keys, flood_recs, strict=True):
            store.commit(key, rec, budget=run_budget)
        return time.perf_counter_ns() - start

    def _verify() -> None:
        with store.pin(dispute_keys[0], budget=_budget()) as seen:
            if not isinstance(seen, Dispute):
                raise AssertionError("dispute_vs_flood_isolation invariant failed")

    return _PreparedTrial(_run, _verify, cleanup)


def _build_dispute_promotion_heavy_bundle(
    n: int, _threads: int, store_kind: StoreKind
) -> _PreparedTrial:
    heavy_size = 8 * 1024
    store, cleanup = _open_store(store_kind, max_bytes=n * (heavy_size + 128), max_entries=n + 2)
    setup_budget = _budget()
    keys = [CheckKey(f"h{i}".encode()) for i in range(n)]
    for i, key in enumerate(keys):
        store.commit(key, _record(key, bytes([i % 251]) * heavy_size), budget=setup_budget)
    conflict = Rejected("conflict")
    run_budget = _budget()
    outcomes: list[Record | Dispute] = []

    def _run() -> int:
        start = time.perf_counter_ns()
        for key in keys:
            outcomes.append(store.commit(key, conflict, budget=run_budget))
        return time.perf_counter_ns() - start

    def _verify() -> None:
        if not all(isinstance(item, Dispute) for item in outcomes):
            raise AssertionError("dispute_promotion_heavy_bundle expected disputes")
        reclaimed = CheckKey(b"reclaimed")
        big_after = _record(b"r", b"a" * ((n * heavy_size) // 2))
        store.commit(reclaimed, big_after, budget=_budget())
        with store.pin(reclaimed, budget=_budget()) as seen:
            if seen != big_after:
                raise AssertionError("dispute promotion did not free bundle capacity")

    return _PreparedTrial(_run, _verify, cleanup)


@dataclass(frozen=True, slots=True)
class _RaceShared:
    store: CheckStore
    budget: Budget
    keys: tuple[CheckKey, ...]
    conflict: Rejected
    barrier: threading.Barrier
    per_thread: int
    errors: list[BaseException]
    errors_lock: threading.Lock


def _race_step(ctx: _RaceShared, key: CheckKey, rec: CheckedBundle, step: int) -> None:
    with ctx.store.pin(key, budget=ctx.budget) as seen:
        if seen is None:
            ctx.store.commit(key, rec, budget=ctx.budget)
    if step % 11 == 0:
        ctx.store.commit(key, ctx.conflict, budget=ctx.budget)


def _run_race_worker(ctx: _RaceShared, tid: int, rec: CheckedBundle) -> None:
    try:
        ctx.barrier.wait(timeout=10.0)
        key_count = len(ctx.keys)
        for step in range(ctx.per_thread):
            _race_step(ctx, ctx.keys[(tid * 7 + step) % key_count], rec, step)
    except BaseException as err:  # lint-reason: propagate worker failures to trial verification
        with ctx.errors_lock:
            ctx.errors.append(err)


def _join_workers(workers: Sequence[threading.Thread]) -> None:
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join(timeout=30.0)
        if worker.is_alive():
            raise AssertionError("threaded_pin_commit_race timed out")


def _build_threaded_pin_commit_race(n: int, threads: int, store_kind: StoreKind) -> _PreparedTrial:
    per_thread = max(1, n // threads)
    store, cleanup = _open_store(store_kind, max_bytes=64 * _MIB, max_entries=32)
    shared = _budget(work=per_thread * threads * 3 + 100)
    key_pool = tuple(CheckKey(f"t{i}".encode()) for i in range(48))
    recs = [_record(f"v{i}".encode()) for i in range(threads)]
    start_box = [0]
    barrier = threading.Barrier(
        threads, action=lambda: start_box.__setitem__(0, time.perf_counter_ns())
    )
    errors: list[BaseException] = []
    ctx = _RaceShared(
        store, shared, key_pool, Rejected("race"), barrier, per_thread, errors, threading.Lock()
    )
    workers = [
        threading.Thread(target=_run_race_worker, args=(ctx, tid, recs[tid]))
        for tid in range(threads)
    ]

    def _run() -> int:
        _join_workers(workers)
        return time.perf_counter_ns() - start_box[0]

    def _verify() -> None:
        if errors:
            raise AssertionError(f"threaded_pin_commit_race worker failed: {errors[0]!r}")
        with store.pin(key_pool[0], budget=_budget()) as seen:
            match seen:
                case None | CheckedBundle() | Rejected() | Dispute():
                    return
                case _:
                    raise AssertionError(f"unexpected stored value: {seen!r}")

    return _PreparedTrial(_run, _verify, cleanup)


def _pin_all_matches(
    store: DiskCheckStore,
    keys: Sequence[CheckKey],
    recs: Sequence[CheckedBundle],
    budget: Budget,
) -> int:
    hits = 0
    for key, expected in zip(keys, recs, strict=True):
        with store.pin(key, budget=budget) as seen:
            hits += int(seen == expected)
    return hits


def _build_disk_commit_and_reopen_hit(
    n: int, _threads: int, _store_kind: StoreKind
) -> _PreparedTrial:
    temp_dir = Path(tempfile.mkdtemp(prefix="storage_bench_reopen_"))
    root = temp_dir / "store"
    keys = [CheckKey(f"r{i}".encode()) for i in range(n)]
    recs = [_record(key, f"payload-{i:06d}-".encode() * 64) for i, key in enumerate(keys)]
    setup_budget = _budget()
    with DiskCheckStore(root, max_bytes=64 * _MIB, max_entries=n + 16) as store:
        for key, rec in zip(keys, recs, strict=True):
            store.commit(key, rec, budget=setup_budget)
    run_budget = _budget()
    matched = 0

    def _run() -> int:
        nonlocal matched
        start = time.perf_counter_ns()
        with DiskCheckStore(root, max_bytes=64 * _MIB, max_entries=n + 16) as reopened:
            matched = _pin_all_matches(reopened, keys, recs, run_budget)
        return time.perf_counter_ns() - start

    def _verify() -> None:
        if matched != n:
            raise AssertionError(f"disk_commit_and_reopen_hit matched {matched}/{n}")

    return _PreparedTrial(_run, _verify, lambda: _remove_temp_dir(temp_dir))


def _build_disk_corrupt_blob_recovery(
    n: int, _threads: int, _store_kind: StoreKind
) -> _PreparedTrial:
    temp_dir = Path(tempfile.mkdtemp(prefix="storage_bench_corrupt_"))
    root = temp_dir / "store"
    store = DiskCheckStore(root, max_bytes=64 * _MIB, max_entries=n + 16)
    keys = [CheckKey(f"c{i}".encode()) for i in range(n)]
    setup_budget = _budget()
    for i, key in enumerate(keys):
        payload = f"corrupt-me-{i:06d}-".encode() * 32
        store.commit(key, _record(key, payload), budget=setup_budget)
        digest = hashlib.sha256(payload).hexdigest()
        bp = root / "blobs" / digest[:2] / f"{digest}.bin"
        data = bytearray(bp.read_bytes())
        data[0] ^= 0xFF
        bp.write_bytes(bytes(data))
    run_budget = _budget()
    misses = 0

    def _run() -> int:
        nonlocal misses
        start = time.perf_counter_ns()
        for key in keys:
            with store.pin(key, budget=run_budget) as seen:
                misses += int(seen is None)
        return time.perf_counter_ns() - start

    def _verify() -> None:
        remaining = list((root / "blobs").rglob("*.bin"))
        if misses != n or remaining:
            raise AssertionError("disk_corrupt_blob_recovery did not purge all corrupt blobs")

    def _cleanup() -> None:
        try:
            store.close()
        finally:
            _remove_temp_dir(temp_dir)

    return _PreparedTrial(_run, _verify, _cleanup)


def _build_disk_orphan_reopen_gc(n: int, _threads: int, _store_kind: StoreKind) -> _PreparedTrial:
    temp_dir = Path(tempfile.mkdtemp(prefix="storage_bench_gc_"))
    root = temp_dir / "store"
    live_keys = [CheckKey(f"live-{i}".encode()) for i in range(16)]
    live_recs = [_record(key, f"live-payload-{i}".encode()) for i, key in enumerate(live_keys)]
    setup_budget = _budget()
    with DiskCheckStore(root, max_bytes=64 * _MIB, max_entries=64) as store:
        for key, rec in zip(live_keys, live_recs, strict=True):
            store.commit(key, rec, budget=setup_budget)
    for i in range(n):
        (root / "tmp" / f"orphan-{i:06d}.tmp").write_bytes(b"stale")
        shard = f"{i % 16:02x}"
        shard_dir = root / "blobs" / shard
        shard_dir.mkdir(exist_ok=True)
        (shard_dir / f"{shard}{i:062x}.bin").write_bytes(b"orphan")

    def _run() -> int:
        start = time.perf_counter_ns()
        with DiskCheckStore(root, max_bytes=64 * _MIB, max_entries=64):
            pass
        return time.perf_counter_ns() - start

    def _verify() -> None:
        tmp_left = list((root / "tmp").iterdir())
        bins_left = list((root / "blobs").rglob("*.bin"))
        with (
            DiskCheckStore(root, max_bytes=64 * _MIB, max_entries=64) as check_store,
            check_store.pin(live_keys[0], budget=_budget()) as seen,
        ):
            live_ok = seen == live_recs[0]
        if tmp_left or len(bins_left) != len(live_keys) or not live_ok:
            raise AssertionError("disk_orphan_reopen_gc invariant failed")

    return _PreparedTrial(_run, _verify, lambda: _remove_temp_dir(temp_dir))


_BUILDERS: Final[dict[ScenarioName, _Builder]] = {
    "eviction_pinned_prefix_dos": _build_eviction_pinned_prefix_dos,
    "cache_flood_thrash": _build_cache_flood_thrash,
    "oversized_bundle_reject": _build_oversized_bundle_reject,
    "pin_miss_phantom_dos": _build_pin_miss_phantom_dos,
    "pin_starvation_all_pinned": _build_pin_starvation_all_pinned,
    "dispute_vs_flood_isolation": _build_dispute_vs_flood_isolation,
    "dispute_promotion_heavy_bundle": _build_dispute_promotion_heavy_bundle,
    "threaded_pin_commit_race": _build_threaded_pin_commit_race,
    "disk_commit_and_reopen_hit": _build_disk_commit_and_reopen_hit,
    "disk_corrupt_blob_recovery": _build_disk_corrupt_blob_recovery,
    "disk_orphan_reopen_gc": _build_disk_orphan_reopen_gc,
}


def _specs_for(store: StoreKind) -> dict[ScenarioName, ScenarioSpec]:
    return _DISK_SPECS if store == "disk" else _MEMORY_SPECS


def _git_metadata() -> tuple[str, str, bool]:
    def _run(git_args: list[str]) -> str | None:
        try:
            out = subprocess.check_output(
                ["git", "-C", str(_REPO_ROOT), *git_args],
                stderr=subprocess.DEVNULL,
                text=True,
            )
            return out.strip()
        except (OSError, subprocess.SubprocessError):
            return None

    sha = _run(["rev-parse", "--short=10", "HEAD"]) or "unknown"
    branch = _run(["rev-parse", "--abbrev-ref", "HEAD"]) or "unknown"
    dirty = bool(_run(["status", "--porcelain"]))
    return sha, branch, dirty


def _percentile(sorted_values: Sequence[float], fraction: float) -> float:
    if len(sorted_values) == 1:
        return sorted_values[0]
    pos = fraction * (len(sorted_values) - 1)
    lower = math.floor(pos)
    upper = math.ceil(pos)
    if lower == upper:
        return sorted_values[lower]
    weight = pos - lower
    return sorted_values[lower] * (1.0 - weight) + sorted_values[upper] * weight


def _execute_one_trial(builder: _Builder, size: int, threads: int, store: StoreKind) -> int:
    trial = builder(size, threads, store)
    try:
        elapsed_ns = trial.run()
        trial.verify()
        return elapsed_ns
    finally:
        trial.cleanup()


def _measure_samples(
    scenario: ScenarioName,
    builder: _Builder,
    size: int,
    settings: RunSettings,
) -> list[float]:
    samples: list[float] = []
    disable_gc = scenario != "threaded_pin_commit_race"
    gc_was_enabled = gc.isenabled()
    if disable_gc:
        gc.collect()
        gc.disable()
    try:
        for _ in range(settings.warmup):
            _execute_one_trial(builder, size, settings.threads, settings.store)
        for _ in range(settings.trials):
            elapsed_ns = _execute_one_trial(builder, size, settings.threads, settings.store)
            samples.append(elapsed_ns / _NS_PER_MS)
    finally:
        if disable_gc and gc_was_enabled:
            gc.enable()
    return samples


def _measure_allocations(
    builder: _Builder, size: int, threads: int, store: StoreKind
) -> tuple[int, int]:
    _execute_one_trial(builder, size, threads, store)
    trial = builder(size, threads, store)
    gc.collect()
    tracemalloc.start()
    try:
        gc.collect()
        baseline, _ = tracemalloc.get_traced_memory()
        tracemalloc.reset_peak()
        try:
            trial.run()
            _, peak = tracemalloc.get_traced_memory()
            trial.verify()
        finally:
            trial.cleanup()
        del trial
        gc.collect()
        current, _ = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    return max(0, peak - baseline), max(0, current - baseline)


def _scaled_sizes(spec: ScenarioSpec, scale: float) -> tuple[int, int]:
    small = max(16, round(spec.size_small * scale))
    large = max(32, round(spec.size_large * scale))
    return small, large


def _run_scenario(scenario: ScenarioName, settings: RunSettings) -> ScenarioResult:
    spec = _specs_for(settings.store)[scenario]
    size_small, size_large = _scaled_sizes(spec, settings.scale)
    builder = _BUILDERS[scenario]
    small_samples = _measure_samples(scenario, builder, size_small, settings)
    large_samples = _measure_samples(scenario, builder, size_large, settings)
    peak_bytes, retained_bytes = _measure_allocations(
        builder, size_large, settings.threads, settings.store
    )
    ordered = sorted(large_samples)
    small_median = statistics.median(small_samples)
    large_median = statistics.median(ordered)
    ratio = large_median / small_median if small_median > 0.0 else 0.0
    return ScenarioResult(
        scenario=scenario,
        size_small=size_small,
        size_large=size_large,
        trials=len(ordered),
        small_median_ms=round(small_median, 3),
        median_ms=round(large_median, 3),
        p25_ms=round(_percentile(ordered, 0.25), 3),
        p75_ms=round(_percentile(ordered, 0.75), 3),
        min_ms=round(ordered[0], 3),
        max_ms=round(ordered[-1], 3),
        scaling_ratio=round(ratio, 2),
        peak_alloc_bytes=peak_bytes,
        retained_alloc_bytes=retained_bytes,
    )


def _result_to_dict(result: ScenarioResult) -> dict[str, object]:
    return {
        "scenario": result.scenario,
        "size_small": result.size_small,
        "size_large": result.size_large,
        "trials": result.trials,
        "small_median_ms": result.small_median_ms,
        "median_ms": result.median_ms,
        "p25_ms": result.p25_ms,
        "p75_ms": result.p75_ms,
        "min_ms": result.min_ms,
        "max_ms": result.max_ms,
        "scaling_ratio": result.scaling_ratio,
        "peak_alloc_bytes": result.peak_alloc_bytes,
        "retained_alloc_bytes": result.retained_alloc_bytes,
    }


def _report_to_dict(report: BenchmarkReport) -> dict[str, object]:
    return {
        "schema_version": report.schema_version,
        "store": report.store,
        "label": report.label,
        "timestamp_utc": report.timestamp_utc,
        "git_sha": report.git_sha,
        "git_branch": report.git_branch,
        "git_dirty": report.git_dirty,
        "python_version": report.python_version,
        "platform_info": report.platform_info,
        "cpu_count": report.cpu_count,
        "scale": report.scale,
        "warmup_trials": report.warmup_trials,
        "measured_trials": report.measured_trials,
        "threads": report.threads,
        "results": [_result_to_dict(item) for item in report.results],
    }


def _write_report(out_path: Path, report: BenchmarkReport) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = out_path.with_suffix(f"{out_path.suffix}.tmp")
    tmp_path.write_text(json.dumps(_report_to_dict(report), indent=2) + "\n", encoding="utf-8")
    tmp_path.replace(out_path)


def _print_header(report: BenchmarkReport) -> None:
    dirty_tag = "*" if report.git_dirty else ""
    print(
        f"=== verification_v2.storage Benchmark [{report.store}: {report.label}] ===\n"
        f"Git: {report.git_branch}@{report.git_sha}{dirty_tag} | "
        f"Python {report.python_version} | {report.platform_info} | "
        f"CPUs: {report.cpu_count}\n"
        f"Scale: {report.scale:.2f} | Trials: {report.measured_trials} "
        f"(+{report.warmup_trials} warmup) | Threads: {report.threads} | "
        f"Time: {report.timestamp_utc}\n",
        flush=True,
    )
    print(
        f"{'Scenario':<30} | {'N -> 2N':<11} | {'Small ms':>8} | {'2N Med ms':>9} | "
        f"{'2N/N':>5} | {'Peak KiB':>9} | {'Ret B':>7}",
        flush=True,
    )
    print("-" * 97, flush=True)


def _print_row(result: ScenarioResult) -> None:
    sizes = f"{result.size_small}->{result.size_large}"
    peak_kib = result.peak_alloc_bytes / 1024.0
    print(
        f"{result.scenario:<30} | {sizes:<11} | {result.small_median_ms:>8.3f} | "
        f"{result.median_ms:>9.3f} | {result.scaling_ratio:>4.2f}x | "
        f"{peak_kib:>9.1f} | {result.retained_alloc_bytes:>7,d}",
        flush=True,
    )


def _check_one_threshold(item: ScenarioResult, store: StoreKind, scale: float) -> list[str]:
    spec = _specs_for(store)[item.scenario]
    mult = max(1.0, scale)
    max_ms = spec.max_median_ms * mult
    max_peak = int(spec.max_peak_bytes * mult)
    errs: list[str] = []
    if item.median_ms > max_ms:
        errs.append(f"{item.scenario}: median {item.median_ms:.3f} ms > {max_ms:.1f} ms")
    if item.scaling_ratio > spec.max_scaling_ratio:
        errs.append(f"{item.scenario}: ratio {item.scaling_ratio:.2f}x > {spec.max_scaling_ratio}x")
    if item.peak_alloc_bytes > max_peak:
        errs.append(f"{item.scenario}: peak {item.peak_alloc_bytes} B > {max_peak} B")
    if item.retained_alloc_bytes > _MAX_RETAINED_BYTES:
        errs.append(
            f"{item.scenario}: retained {item.retained_alloc_bytes} B > {_MAX_RETAINED_BYTES} B"
        )
    return errs


def _enforce_thresholds(results: Sequence[ScenarioResult], store: StoreKind, scale: float) -> int:
    failures: list[str] = []
    for item in results:
        failures.extend(_check_one_threshold(item, store, scale))
    if not failures:
        return 0
    print("\nThreshold assertion failed:", file=sys.stderr)
    for message in failures:
        print(f"  - {message}", file=sys.stderr)
    return 1


def _build_settings(args: argparse.Namespace, sha: str, branch: str) -> RunSettings:
    if (
        not math.isfinite(args.scale)
        or args.scale <= 0.0
        or args.trials <= 0
        or args.warmup < 0
        or args.threads <= 0
    ):
        raise ValueError("scale, trials, and threads must be positive; warmup non-negative")
    store: StoreKind = args.store
    default_scenarios = ALL_SCENARIO_NAMES if store == "disk" else SCENARIO_NAMES
    selected: tuple[ScenarioName, ...] = (
        tuple(args.scenarios) if args.scenarios else default_scenarios
    )
    allowed = _specs_for(store)
    invalid = [name for name in selected if name not in allowed]
    if invalid:
        raise ValueError(f"scenarios not supported for --store {store}: {', '.join(invalid)}")
    return RunSettings(
        store=store,
        label=args.label or f"{branch}@{sha}",
        out=Path(args.out) if args.out else None,
        scale=float(args.scale),
        trials=args.trials,
        warmup=args.warmup,
        threads=args.threads,
        scenarios=selected,
        assert_thresholds=args.assert_thresholds,
    )


def run_benchmark(args: argparse.Namespace) -> int:
    """Executes selected storage scenarios, prints results, and optionally saves JSON."""
    sha, branch, dirty = _git_metadata()
    settings = _build_settings(args, sha, branch)
    report = BenchmarkReport(
        schema_version=1,
        store=settings.store,
        label=settings.label,
        timestamp_utc=datetime.now(UTC).isoformat(timespec="seconds"),
        git_sha=sha,
        git_branch=branch,
        git_dirty=dirty,
        python_version=platform.python_version(),
        platform_info=f"{platform.system()} {platform.release()} ({platform.machine()})",
        cpu_count=os.cpu_count(),
        scale=settings.scale,
        warmup_trials=settings.warmup,
        measured_trials=settings.trials,
        threads=settings.threads,
        results=[],
    )
    _print_header(report)
    for scenario in settings.scenarios:
        result = _run_scenario(scenario, settings)
        report.results.append(result)
        _print_row(result)
    if settings.out is not None:
        _write_report(settings.out, report)
        print(f"\nSaved {len(report.results)} scenario(s) to {settings.out}", flush=True)
    if settings.assert_thresholds:
        return _enforce_thresholds(report.results, settings.store, settings.scale)
    return 0


def _load_json(path: Path) -> dict[str, object]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):  # lint-reason: JSON file boundary
        raise ValueError(f"invalid benchmark JSON in {path}")
    return cast(dict[str, object], raw)


def _json_str(mapping: dict[str, object], key: str) -> str:
    value = mapping[key]
    if not isinstance(value, str):  # lint-reason: JSON file boundary
        raise ValueError(f"expected string for {key!r}")
    return value


def _json_float(mapping: dict[str, object], key: str) -> float:
    value = mapping[key]
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise ValueError(f"expected number for {key!r}")
    return float(value)


def _json_int(mapping: dict[str, object], key: str) -> int:
    value = mapping[key]
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"expected int for {key!r}")
    return value


def _results_map(report: dict[str, object]) -> dict[str, dict[str, object]]:
    raw_items = report["results"]
    if not isinstance(raw_items, list):  # lint-reason: JSON file boundary
        raise ValueError("expected list for 'results'")
    mapped: dict[str, dict[str, object]] = {}
    for item in raw_items:
        if not isinstance(item, dict):  # lint-reason: JSON file boundary
            raise ValueError("expected object in 'results'")
        entry = cast(dict[str, object], item)
        mapped[_json_str(entry, "scenario")] = entry
    return mapped


def _format_delta(base_ms: float, cand_ms: float) -> str:
    if base_ms <= 0.0:
        return "n/a"
    return f"{((cand_ms - base_ms) / base_ms) * 100.0:+6.1f}%"


def _print_compare_row(
    name: str,
    b_item: dict[str, object] | None,
    c_item: dict[str, object] | None,
) -> None:
    if b_item is None or c_item is None:
        b_col = f"{_json_float(b_item, 'median_ms'):>9.3f}" if b_item is not None else "  missing"
        c_col = f"{_json_float(c_item, 'median_ms'):>9.3f}" if c_item is not None else "  missing"
        print(f"{name:<30} | {b_col} | {c_col} | {'n/a':>8} | {'n/a':>6} | {'n/a':>9}")
        return
    b_ms = _json_float(b_item, "median_ms")
    c_ms = _json_float(c_item, "median_ms")
    ratio = _json_float(c_item, "scaling_ratio")
    peak_kib = _json_int(c_item, "peak_alloc_bytes") / 1024.0
    print(
        f"{name:<30} | {b_ms:>9.3f} | {c_ms:>9.3f} | "
        f"{_format_delta(b_ms, c_ms):>8} | {ratio:>5.2f}x | {peak_kib:>9.1f}"
    )


def compare_reports(args: argparse.Namespace) -> int:
    """Compares two saved storage benchmark JSON reports side by side."""
    base = _load_json(Path(args.baseline))
    cand = _load_json(Path(args.candidate))
    base_map = _results_map(base)
    cand_map = _results_map(cand)
    ordered = [name for name in ALL_SCENARIO_NAMES if name in base_map or name in cand_map]
    print(f"=== Compare: {_json_str(base, 'label')} -> {_json_str(cand, 'label')} ===\n")
    print(
        f"{'Scenario':<30} | {'Base ms':>9} | {'Cand ms':>9} | "
        f"{'Delta':>8} | {'2N/N':>6} | {'Peak KiB':>9}"
    )
    print("-" * 86)
    for name in ordered:
        _print_compare_row(name, base_map.get(name), cand_map.get(name))
    return 0


def _load_matplotlib() -> _PyplotModule:
    try:
        mpl = cast(_MatplotlibModule, importlib.import_module("matplotlib"))
        mpl.use("Agg")
        return cast(_PyplotModule, importlib.import_module("matplotlib.pyplot"))
    except ImportError as err:
        print("matplotlib is required for plotting.", file=sys.stderr)
        raise SystemExit(1) from err


def _plot_bar_panel(
    ax: _PlotAxes,
    runs: Sequence[tuple[str, dict[str, dict[str, object]]]],
    scenarios: Sequence[str],
    metric_key: str,
) -> None:
    palette = ("#0072B2", "#D55E00", "#009E73", "#CC79A7", "#E69F00")
    width = 0.8 / max(1, len(runs))
    for idx, (label, by_name) in enumerate(runs):
        xs = [pos + (idx - (len(runs) - 1) / 2.0) * width for pos in range(len(scenarios))]
        ys = [_json_float(by_name[name], metric_key) for name in scenarios]
        ax.bar(xs, ys, width=width, color=palette[idx % len(palette)], label=label)
    ax.set_xticks(list(range(len(scenarios))))
    ax.set_xticklabels(scenarios, rotation=30, ha="right")
    ax.grid(True, axis="y", linestyle=":", alpha=0.6)
    ax.legend(frameon=True, fontsize=8.5)


def plot_reports(args: argparse.Namespace) -> int:
    """Renders latency and 2N/N scaling comparison bars from saved JSON reports."""
    plt = _load_matplotlib()
    loaded = [_load_json(Path(path)) for path in args.inputs]
    runs = [(_json_str(run, "label"), _results_map(run)) for run in loaded]
    common = [name for name in ALL_SCENARIO_NAMES if all(name in by_name for _, by_name in runs)]
    if not common:
        raise ValueError("no common scenarios across input JSON reports")
    fig, (ax_ms, ax_ratio) = plt.subplots(1, 2, figsize=(13.5, 5.2), dpi=160)
    _plot_bar_panel(ax_ms, runs, common, "median_ms")
    ax_ms.set_title("2N Median Latency (ms, lower is better)")
    ax_ms.set_ylabel("ms")
    _plot_bar_panel(ax_ratio, runs, common, "scaling_ratio")
    ax_ratio.set_title("2N / N Scaling Ratio (lower is better)")
    ax_ratio.set_ylabel("ratio")
    fig.suptitle("verification_v2.storage Benchmark Comparison", fontweight="bold")
    fig.tight_layout()
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_path)
    print(f"Saved plot to {out_path}")
    return 0


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    run_p = subparsers.add_parser("run", help="run storage benchmarks")
    run_p.add_argument(
        "--store", choices=("memory", "disk"), default="memory", help="store implementation"
    )
    run_p.add_argument("--label", help="run label (default: <branch>@<sha>)")
    run_p.add_argument("--out", help="optional path to save JSON report")
    run_p.add_argument("--scale", type=float, default=1.0, help="size scale multiplier")
    run_p.add_argument("--trials", type=int, default=7, help="measured trials per scenario")
    run_p.add_argument("--warmup", type=int, default=2, help="warmup trials per scenario")
    run_p.add_argument("--threads", type=int, default=4, help="worker threads for race scenario")
    run_p.add_argument(
        "--scenarios", nargs="+", choices=ALL_SCENARIO_NAMES, help="subset of scenarios"
    )
    run_p.add_argument("--assert-thresholds", action="store_true", help="fail on slow/leaky runs")
    cmp_p = subparsers.add_parser("compare", help="compare two saved JSON reports")
    cmp_p.add_argument("baseline", help="baseline JSON report")
    cmp_p.add_argument("candidate", help="candidate JSON report")
    plot_p = subparsers.add_parser("plot", help="render comparison bars (requires matplotlib)")
    plot_p.add_argument("inputs", nargs="+", help="saved JSON report files")
    plot_p.add_argument("--out", required=True, help="output image path")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Parses CLI arguments and dispatches to the requested benchmark subcommand."""
    args = _build_parser().parse_args(argv)
    if args.command == "run":
        return run_benchmark(args)
    if args.command == "compare":
        return compare_reports(args)
    return plot_reports(args)


if __name__ == "__main__":
    raise SystemExit(main())
