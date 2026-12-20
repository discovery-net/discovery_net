#!/usr/bin/env python3
"""Benchmark suite for verification_v2.checking throughput, scaling, and allocations.

Usage:
    # 1. Run all scenarios and enforce CI-safe thresholds
    .venv/bin/python benchmarks/checking_bench.py run --assert-thresholds

    # 2. Save baseline and candidate JSON reports, then compare side by side
    .venv/bin/python benchmarks/checking_bench.py run --label base --out base.json
    .venv/bin/python benchmarks/checking_bench.py run --label cand --out cand.json
    .venv/bin/python benchmarks/checking_bench.py compare base.json cand.json

    # 3. Render a comparison chart (requires optional matplotlib)
    python3 benchmarks/checking_bench.py plot base.json cand.json --out bench.png
"""

from __future__ import annotations

import argparse
import gc
import importlib
import json
import math
import os
import platform
import statistics
import subprocess
import sys
import time
import tracemalloc
from collections.abc import Callable, Mapping, Sequence
from contextlib import AbstractContextManager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from types import TracebackType
from typing import Final, Literal, Protocol, cast

_REPO_ROOT = Path(__file__).resolve().parent.parent
_SRC_ROOT = _REPO_ROOT / "src"
if str(_SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(_SRC_ROOT))

from discovery_net.verification_v2.budget import Budget, BudgetExceeded, Limits  # noqa: E402
from discovery_net.verification_v2.checking import CheckPolicy, open_session  # noqa: E402
from discovery_net.verification_v2.checking._keys import compute_check_key  # noqa: E402
from discovery_net.verification_v2.checking.backends import (  # noqa: E402
    Binding,
    Bundle,
    CheckedBundle,
    CheckKey,
    CheckRequest,
    CompileResult,
    Dispute,
    Record,
    ReplayResult,
    verdict_of,
)
from discovery_net.verification_v2.models import (  # noqa: E402
    Blocked,
    Checked,
    Definition,
    Incomplete,
    LocalOutcome,
    Proof,
    Ref,
    Rejected,
    Source,
)

type ScenarioName = Literal[
    "large_source_hashing",
    "wide_fan_in_permutations",
    "cache_hit_chain",
    "repeated_resolve_pin_dedup",
    "replay_dispute_storm",
    "blocked_short_circuit",
    "budget_abort_cleanup",
    "cold_miss_no_pin_leak",
]
type _RunReturn = tuple[int, Callable[[], None]]
type _Workload = Callable[[], _RunReturn]
type _AllocRunner = Callable[[], None]
type _ScenarioCase = tuple[_Workload, Callable[[], tuple[Callable[[], None], _AllocRunner]]]

SCENARIO_NAMES: Final[tuple[ScenarioName, ...]] = (
    "large_source_hashing",
    "wide_fan_in_permutations",
    "cache_hit_chain",
    "repeated_resolve_pin_dedup",
    "replay_dispute_storm",
    "blocked_short_circuit",
    "budget_abort_cleanup",
    "cold_miss_no_pin_leak",
)
_TC: Final[str] = "leanprover/lean4:v4.36.0"
_FP: Final[bytes] = b"bench-policy-fingerprint-v1"
_NS_PER_MS: Final[float] = 1_000_000.0
_MIB: Final[int] = 1_048_576
_MAX_RETAINED_BYTES: Final[int] = 8_192


@dataclass(frozen=True, slots=True)
class ScenarioSpec:
    """Default sizes and regression thresholds for a single checking benchmark."""

    size_small: int
    size_large: int
    max_median_ms: float
    max_scaling_ratio: float
    max_peak_bytes: int


_SPECS: Final[dict[ScenarioName, ScenarioSpec]] = {
    "large_source_hashing": ScenarioSpec(2_048, 4_096, 120.0, 2.8, 256 * 1024),
    "wide_fan_in_permutations": ScenarioSpec(256, 512, 180.0, 3.0, 2 * _MIB),
    "cache_hit_chain": ScenarioSpec(256, 512, 120.0, 2.8, 2 * _MIB),
    "repeated_resolve_pin_dedup": ScenarioSpec(256, 512, 120.0, 2.8, 1 * _MIB),
    "replay_dispute_storm": ScenarioSpec(256, 512, 120.0, 2.8, 1 * _MIB),
    "blocked_short_circuit": ScenarioSpec(256, 512, 80.0, 2.8, 512 * 1024),
    "budget_abort_cleanup": ScenarioSpec(128, 256, 150.0, 2.8, 512 * 1024),
    "cold_miss_no_pin_leak": ScenarioSpec(256, 512, 120.0, 2.8, 1 * _MIB),
}


@dataclass(frozen=True, slots=True)
class RunSettings:
    """Validated parameters for a single benchmark invocation."""

    label: str
    out: Path | None
    scale: float
    trials: int
    warmup: int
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
    """Self-describing JSON report for a complete checking benchmark run."""

    schema_version: int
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
    results: list[ScenarioResult]


@dataclass(frozen=True, slots=True)
class _LoadedRow:
    scenario: str
    median_ms: float
    scaling_ratio: float
    peak_alloc_bytes: int


@dataclass(frozen=True, slots=True)
class _LoadedReport:
    label: str
    rows: dict[str, _LoadedRow]


class _MatplotlibModule(Protocol):
    def use(self, _backend: str, /) -> None: ...


class _PlotAxes(Protocol):
    def bar(
        self, _x: Sequence[float], _height: Sequence[float], /, **_kwargs: float | str
    ) -> object: ...

    def set_xticks(self, _ticks: Sequence[int], /) -> object: ...

    def set_xticklabels(self, _labels: Sequence[str], /, **_kwargs: float | str) -> object: ...

    def grid(self, _visible: bool, /, **_kwargs: float | str) -> object: ...

    def legend(self, **_kwargs: bool | float) -> object: ...

    def set_title(self, _title: str, /) -> object: ...

    def set_ylabel(self, _ylabel: str, /) -> object: ...


class _PlotFigure(Protocol):
    def suptitle(self, _title: str, /, **_kwargs: str) -> object: ...

    def tight_layout(self) -> None: ...

    def savefig(self, _fname: Path, /) -> None: ...


class _PyplotModule(Protocol):
    def subplots(
        self, _nrows: int, _ncols: int, /, **_kwargs: int | tuple[float, float]
    ) -> tuple[_PlotFigure, tuple[_PlotAxes, _PlotAxes]]: ...


class _PinGuard:
    __slots__ = ("_entry", "_store")

    def __init__(self, store: _BenchStore, entry: Record | Dispute | None) -> None:
        self._store = store
        self._entry = entry

    def __enter__(self) -> Record | Dispute | None:
        self._store.open_pins += 1
        self._store.pin_enters += 1
        if self._store.open_pins > self._store.max_open_pins:
            self._store.max_open_pins = self._store.open_pins
        return self._entry

    def __exit__(
        self,
        _exc_type: type[BaseException] | None,
        _exc_value: BaseException | None,
        _traceback: TracebackType | None,
    ) -> None:
        self._store.open_pins -= 1
        self._store.pin_exits += 1


class _BenchStore:
    __slots__ = (
        "commit_count",
        "entries",
        "max_open_pins",
        "open_pins",
        "pin_enters",
        "pin_exits",
    )

    def __init__(self, initial: Mapping[CheckKey, Record | Dispute] | None = None) -> None:
        self.entries: dict[CheckKey, Record | Dispute] = dict(initial) if initial else {}
        self.open_pins = 0
        self.max_open_pins = 0
        self.pin_enters = 0
        self.pin_exits = 0
        self.commit_count = 0

    def pin(
        self, key: CheckKey, *, budget: Budget
    ) -> AbstractContextManager[Record | Dispute | None]:
        budget.charge(1)
        return _PinGuard(self, self.entries.get(key))

    def commit(self, key: CheckKey, record: Record, *, budget: Budget) -> Record | Dispute:
        budget.charge(1)
        self.commit_count += 1
        existing = self.entries.get(key)
        if isinstance(existing, Dispute):
            return existing
        if existing is not None:
            if verdict_of(existing) == verdict_of(record):
                return existing
            dispute = Dispute(verdict_of(existing), verdict_of(record))
            self.entries[key] = dispute
            return dispute
        self.entries[key] = record
        return record


class _BenchChecker:
    __slots__ = ("_mode", "compile_count", "replay_count")

    def __init__(
        self, mode: Literal["ok", "incomplete", "contradict_replay", "forbid"] = "ok"
    ) -> None:
        self._mode = mode
        self.compile_count = 0
        self.replay_count = 0

    @property
    def policy_fingerprint(self) -> bytes:
        return _FP

    def compile_and_check(self, request: CheckRequest, *, budget: Budget) -> CompileResult:
        if self._mode in {"forbid", "contradict_replay"}:
            raise AssertionError("compile_and_check should not be called")
        budget.charge(1)
        self.compile_count += 1
        if self._mode == "incomplete":
            return Incomplete("transient")
        tag = request.artifact.entrypoint.encode("utf-8")
        return CheckedBundle(Checked(b"i:" + tag, b"t:" + tag), Bundle(b"b:" + tag))

    def replay(self, _request: CheckRequest, _bundle: Bundle, *, budget: Budget) -> ReplayResult:
        if self._mode == "forbid":
            raise AssertionError("replay should not be called")
        budget.charge(1)
        self.replay_count += 1
        if self._mode == "contradict_replay":
            return Rejected("mismatch")
        return Checked(b"i", b"t")


def _budget(work: int = 50_000_000, mem: int = 256 * _MIB) -> Budget:
    return Budget(Limits(work=work, transient_bytes=mem, seconds=600.0))


def _defn(name: str, deps: tuple[Ref, ...], sources: tuple[Source, ...]) -> Definition:
    return Definition(
        ref=Ref(name),
        toolchain=_TC,
        entrypoint=sources[0].path,
        sources=sources,
        dependencies=deps,
    )


def _seed_record(tag: str) -> CheckedBundle:
    raw = tag.encode("utf-8")
    return CheckedBundle(Checked(b"i:" + raw, b"t:" + raw), Bundle(b"b:" + raw))


def _key(
    art: Definition | Proof, order: tuple[Source, ...], inputs: tuple[Binding, ...]
) -> CheckKey:
    return compute_check_key(
        policy_fingerprint=_FP,
        artifact=art,
        compilation_order=order,
        inputs=inputs,
        budget=_budget(),
    )


def _verify_bench_doubles() -> None:
    b = _budget()
    art = _defn("probe", (), (Source("Probe.lean", b"def x := 1\n"),))
    checker = _BenchChecker("ok")
    store = _BenchStore()
    req = CheckRequest(art, art.sources, ())
    res = checker.compile_and_check(req, budget=b)
    if not isinstance(res, CheckedBundle) or checker.policy_fingerprint != _FP:
        raise AssertionError("bench checker self-check failed")
    if not isinstance(checker.replay(req, res.bundle, budget=b), Checked):
        raise AssertionError("bench replay self-check failed")
    k = _key(art, art.sources, ())
    if store.commit(k, res, budget=b) != res:
        raise AssertionError("bench store commit self-check failed")
    with store.pin(k, budget=b) as entry:
        if entry != res:
            raise AssertionError("bench store pin self-check failed")


def _make_large_source_hashing(kib: int) -> _ScenarioCase:
    per_file = max(4, kib // 4) * 1024
    srcs = tuple(Source(f"Part{i}.lean", bytes([65 + i]) * per_file) for i in range(4))
    art = _defn("big", (), srcs)
    rec = _seed_record("big")
    seed: dict[CheckKey, Record | Dispute] = {_key(art, srcs, ()): rec}

    def _run_batch(store: _BenchStore, checker: _BenchChecker, b: Budget) -> list[LocalOutcome]:
        out: list[LocalOutcome] = []
        for _ in range(4):
            with open_session(checker=checker, store=store, budget=b) as session:
                out.append(session.resolve(art, srcs, policy="reuse", budget=b))
        return out

    def _run() -> _RunReturn:
        store, checker, b = _BenchStore(seed), _BenchChecker("forbid"), _budget()
        start = time.perf_counter_ns()
        outcomes = _run_batch(store, checker, b)
        elapsed = time.perf_counter_ns() - start

        def _verify() -> None:
            if any(o != rec.checked for o in outcomes) or store.open_pins != 0:
                raise AssertionError("large_source_hashing invariant failed")

        return elapsed, _verify

    def _alloc() -> tuple[Callable[[], None], _AllocRunner]:
        store, checker, b = _BenchStore(seed), _BenchChecker("forbid"), _budget()

        def _work() -> None:
            _run_batch(store, checker, b)

        return lambda: None, _work

    return _run, _alloc


def _verify_large_hash_dos() -> None:
    srcs = (Source("Dos.lean", b"x" * _MIB),)
    art = _defn("dos", (), srcs)
    try:
        compute_check_key(
            policy_fingerprint=_FP,
            artifact=art,
            compilation_order=srcs,
            inputs=(),
            budget=Budget(Limits(work=4, transient_bytes=_MIB, seconds=30.0)),
        )
    except BudgetExceeded as err:
        if err.cause != "work":
            raise AssertionError(f"expected work, got {err.cause}") from err
        return
    raise AssertionError("expected BudgetExceeded on large source hashing")


def _build_wide_fixture(
    n: int,
) -> tuple[
    list[Definition], list[tuple[Proof, tuple[Source, ...]]], dict[CheckKey, Record | Dispute]
]:
    bases: list[Definition] = []
    seed: dict[CheckKey, Record | Dispute] = {}
    bindings: list[Binding] = []
    for i in range(n):
        src = (Source(f"D{i}.lean", b"def x := 1\n"),)
        d = _defn(f"d{i}", (), src)
        rec = _seed_record(f"d{i}")
        bases.append(d)
        seed[_key(d, src, ())] = rec
        bindings.append(Binding(d.ref, "dependency", rec.checked, rec.bundle))
    dep_refs = tuple(d.ref for d in bases)
    shared_srcs = tuple(Source(f"S{i}.lean", b"def s := 1\n") for i in range(n))
    rev_order = tuple(reversed(shared_srcs))
    wide_jobs: list[tuple[Proof, tuple[Source, ...]]] = []
    for j in range(6):
        p = Proof(
            ref=Ref(f"w{j}"),
            toolchain=_TC,
            entrypoint=shared_srcs[0].path,
            sources=shared_srcs,
            declaration=f"p{j}",
            dependencies=dep_refs,
        )
        seed[_key(p, rev_order, tuple(bindings))] = _seed_record(f"w{j}")
        wide_jobs.append((p, rev_order))
    return bases, wide_jobs, seed


def _make_wide_fan_in_permutations(n: int) -> _ScenarioCase:
    bases, wide_jobs, seed = _build_wide_fixture(n)

    def _run() -> _RunReturn:
        store, checker, b = _BenchStore(seed), _BenchChecker("forbid"), _budget()
        with open_session(checker=checker, store=store, budget=b) as session:
            for d in bases:
                session.resolve(d, d.sources, policy="reuse", budget=b)
            start = time.perf_counter_ns()
            outcomes = [
                session.resolve(p, order, policy="reuse", budget=b) for p, order in wide_jobs
            ]
            elapsed = time.perf_counter_ns() - start

        def _verify() -> None:
            if not all(isinstance(o, Checked) for o in outcomes) or store.open_pins != 0:
                raise AssertionError("wide_fan_in_permutations invariant failed")

        return elapsed, _verify

    def _alloc() -> tuple[Callable[[], None], _AllocRunner]:
        store, checker, b = _BenchStore(seed), _BenchChecker("forbid"), _budget()
        cm = open_session(checker=checker, store=store, budget=b)
        session = cm.__enter__()
        for d in bases:
            session.resolve(d, d.sources, policy="reuse", budget=b)

        def _work() -> None:
            try:
                for p, order in wide_jobs:
                    session.resolve(p, order, policy="reuse", budget=b)
            finally:
                cm.__exit__(None, None, None)

        return lambda: None, _work

    return _run, _alloc


def _build_chain_fixture(n: int) -> tuple[list[Definition], dict[CheckKey, Record | Dispute]]:
    nodes: list[Definition] = []
    seed: dict[CheckKey, Record | Dispute] = {}
    prev_binding: tuple[Binding, ...] = ()
    for i in range(n):
        deps = (Ref(f"c{i - 1}"),) if i > 0 else ()
        src = (Source(f"C{i}.lean", b"def x := 1\n"),)
        d = _defn(f"c{i}", deps, src)
        rec = _seed_record(f"c{i}")
        seed[_key(d, src, prev_binding)] = rec
        nodes.append(d)
        prev_binding = (Binding(d.ref, "dependency", rec.checked, rec.bundle),)
    return nodes, seed


def _make_cache_hit_chain(n: int) -> _ScenarioCase:
    nodes, seed = _build_chain_fixture(n)

    def _execute(store: _BenchStore, checker: _BenchChecker, b: Budget) -> list[LocalOutcome]:
        with open_session(checker=checker, store=store, budget=b) as session:
            return [session.resolve(d, d.sources, policy="reuse", budget=b) for d in nodes]

    def _run() -> _RunReturn:
        store, checker, b = _BenchStore(seed), _BenchChecker("forbid"), _budget()
        start = time.perf_counter_ns()
        outcomes = _execute(store, checker, b)
        elapsed = time.perf_counter_ns() - start

        def _verify() -> None:
            if (
                len(outcomes) != n
                or not all(isinstance(o, Checked) for o in outcomes)
                or store.open_pins != 0
                or store.pin_enters != n
            ):
                raise AssertionError("cache_hit_chain invariant failed")

        return elapsed, _verify

    def _alloc() -> tuple[Callable[[], None], _AllocRunner]:
        store, checker, b = _BenchStore(seed), _BenchChecker("forbid"), _budget()

        def _work() -> None:
            _execute(store, checker, b)

        return lambda: None, _work

    return _run, _alloc


def _make_repeated_resolve_pin_dedup(n: int) -> _ScenarioCase:
    templates = tuple((Source(f"T{k}.lean", f"def t := {k}\n".encode()),) for k in range(4))
    seed: dict[CheckKey, Record | Dispute] = {
        _key(_defn(f"t{k}", (), templates[k]), templates[k], ()): _seed_record(f"t{k}")
        for k in range(4)
    }
    nodes = [_defn(f"r{i}", (), templates[i % 4]) for i in range(n)]

    def _execute(store: _BenchStore, checker: _BenchChecker, b: Budget) -> list[LocalOutcome]:
        with open_session(checker=checker, store=store, budget=b) as session:
            first = [session.resolve(d, d.sources, policy="reuse", budget=b) for d in nodes]
            second = [session.resolve(d, d.sources, policy="reuse", budget=b) for d in nodes]
        return first + second

    def _run() -> _RunReturn:
        store, checker, b = _BenchStore(seed), _BenchChecker("forbid"), _budget()
        start = time.perf_counter_ns()
        outcomes = _execute(store, checker, b)
        elapsed = time.perf_counter_ns() - start

        def _verify() -> None:
            if (
                len(outcomes) != 2 * n
                or store.max_open_pins != 4
                or store.pin_enters != 4
                or store.open_pins != 0
            ):
                raise AssertionError("repeated_resolve_pin_dedup invariant failed")

        return elapsed, _verify

    def _alloc() -> tuple[Callable[[], None], _AllocRunner]:
        store, checker, b = _BenchStore(seed), _BenchChecker("forbid"), _budget()

        def _work() -> None:
            _execute(store, checker, b)

        return lambda: None, _work

    return _run, _alloc


def _run_dispute_storm(
    seeds: Sequence[Definition],
    aliases: Sequence[Definition],
    store: _BenchStore,
    checker: _BenchChecker,
    budget: Budget,
) -> list[LocalOutcome]:
    policies: tuple[CheckPolicy, ...] = ("reuse", "replay", "rebuild")
    with open_session(checker=checker, store=store, budget=budget) as session:
        out = [session.resolve(s, s.sources, policy="replay", budget=budget) for s in seeds]
        for idx, d in enumerate(aliases):
            out.append(session.resolve(d, d.sources, policy=policies[idx % 3], budget=budget))
    return out


def _make_replay_dispute_storm(n: int) -> _ScenarioCase:
    templates = tuple((Source(f"S{k}.lean", f"def s := {k}\n".encode()),) for k in range(4))
    seeds = [_defn(f"seed{k}", (), templates[k]) for k in range(4)]
    seed_map: dict[CheckKey, Record | Dispute] = {
        _key(seeds[k], templates[k], ()): _seed_record(f"seed{k}") for k in range(4)
    }
    aliases = [_defn(f"alias{i}", (), templates[i % 4]) for i in range(n)]

    def _run() -> _RunReturn:
        store, checker, b = _BenchStore(seed_map), _BenchChecker("contradict_replay"), _budget()
        start = time.perf_counter_ns()
        outcomes = _run_dispute_storm(seeds, aliases, store, checker, b)
        elapsed = time.perf_counter_ns() - start

        def _verify() -> None:
            expected = Incomplete("disputed")
            if (
                any(o != expected for o in outcomes)
                or checker.compile_count != 0
                or checker.replay_count != 4
                or store.open_pins != 0
            ):
                raise AssertionError("replay_dispute_storm invariant failed")

        return elapsed, _verify

    def _alloc() -> tuple[Callable[[], None], _AllocRunner]:
        store, checker, b = _BenchStore(seed_map), _BenchChecker("contradict_replay"), _budget()

        def _work() -> None:
            _run_dispute_storm(seeds, aliases, store, checker, b)

        return lambda: None, _work

    return _run, _alloc


@dataclass(frozen=True, slots=True)
class _BlockedFixture:
    d_rej: Definition
    d_blk: Definition
    d_inc: Definition
    seed_map: dict[CheckKey, Record | Dispute]
    heavy: tuple[Source, ...]
    down: list[Proof]


def _build_blocked_fixture(n: int) -> _BlockedFixture:
    d_rej = _defn("d_rej", (), (Source("Rej.lean", b"bad"),))
    d_blk = _defn("d_blk", (Ref("missing_root"),), (Source("Blk.lean", b"blk"),))
    d_inc = _defn("d_inc", (), (Source("Inc.lean", b"inc"),))
    seed_map: dict[CheckKey, Record | Dispute] = {_key(d_rej, d_rej.sources, ()): Rejected("bad")}
    heavy = (Source("Heavy.lean", b"z" * (256 * 1024)),)
    down = [
        Proof(
            ref=Ref(f"b{i}"),
            toolchain=_TC,
            entrypoint="Heavy.lean",
            sources=heavy,
            declaration="p",
            dependencies=(d_inc.ref, Ref("missing_other"), d_blk.ref, d_rej.ref),
        )
        for i in range(n)
    ]
    return _BlockedFixture(d_rej, d_blk, d_inc, seed_map, heavy, down)


def _make_blocked_short_circuit(n: int) -> _ScenarioCase:
    fx = _build_blocked_fixture(n)

    def _run() -> _RunReturn:
        store, checker, b = _BenchStore(fx.seed_map), _BenchChecker("forbid"), _budget()
        with open_session(checker=checker, store=store, budget=b) as session:
            session.resolve(fx.d_rej, fx.d_rej.sources, policy="reuse", budget=b)
            session.resolve(fx.d_blk, fx.d_blk.sources, policy="reuse", budget=b)
            session.resolve(fx.d_inc, fx.d_inc.sources, policy="replay", budget=b)
            pins_before = store.pin_enters
            start = time.perf_counter_ns()
            outcomes = [session.resolve(p, fx.heavy, policy="reuse", budget=b) for p in fx.down]
            elapsed = time.perf_counter_ns() - start

        def _verify() -> None:
            expected = Blocked("rejected_prerequisite", fx.d_rej.ref)
            if any(o != expected for o in outcomes) or store.pin_enters != pins_before:
                raise AssertionError("blocked_short_circuit invariant failed")

        return elapsed, _verify

    def _alloc() -> tuple[Callable[[], None], _AllocRunner]:
        store, checker, b = _BenchStore(fx.seed_map), _BenchChecker("forbid"), _budget()
        cm = open_session(checker=checker, store=store, budget=b)
        session = cm.__enter__()
        session.resolve(fx.d_rej, fx.d_rej.sources, policy="reuse", budget=b)
        session.resolve(fx.d_blk, fx.d_blk.sources, policy="reuse", budget=b)
        session.resolve(fx.d_inc, fx.d_inc.sources, policy="replay", budget=b)

        def _work() -> None:
            try:
                for p in fx.down:
                    session.resolve(p, fx.heavy, policy="reuse", budget=b)
            finally:
                cm.__exit__(None, None, None)

        return lambda: None, _work

    return _run, _alloc


def _run_one_abort(
    hits: Sequence[Definition],
    big: Definition,
    store: _BenchStore,
    checker: _BenchChecker,
    budget: Budget,
) -> bool:
    tight = Budget(Limits(work=3, transient_bytes=_MIB, seconds=30.0))
    try:
        with open_session(checker=checker, store=store, budget=budget) as session:
            _ = [session.resolve(d, d.sources, policy="reuse", budget=budget) for d in hits]
            session.resolve(big, big.sources, policy="reuse", budget=tight)
    except BudgetExceeded:
        return True
    return False


def _make_budget_abort_cleanup(n: int) -> _ScenarioCase:
    hits = [
        _defn(f"h{k}", (), (Source(f"H{k}.lean", f"def h := {k}\n".encode()),)) for k in range(4)
    ]
    seed_map: dict[CheckKey, Record | Dispute] = {
        _key(d, d.sources, ()): _seed_record(f"h{k}") for k, d in enumerate(hits)
    }
    big = _defn("big_abort", (), (Source("Big.lean", b"x" * (256 * 1024)),))

    def _run() -> _RunReturn:
        store, checker, b = _BenchStore(seed_map), _BenchChecker("forbid"), _budget()
        start = time.perf_counter_ns()
        aborted = sum(int(_run_one_abort(hits, big, store, checker, b)) for _ in range(n))
        elapsed = time.perf_counter_ns() - start

        def _verify() -> None:
            if (
                aborted != n
                or store.open_pins != 0
                or store.pin_enters != 4 * n
                or store.pin_exits != 4 * n
            ):
                raise AssertionError("budget_abort_cleanup invariant failed")

        return elapsed, _verify

    def _alloc() -> tuple[Callable[[], None], _AllocRunner]:
        store, checker, b = _BenchStore(seed_map), _BenchChecker("forbid"), _budget()

        def _work() -> None:
            for _ in range(n):
                _run_one_abort(hits, big, store, checker, b)

        return lambda: None, _work

    return _run, _alloc


def _make_cold_miss_no_pin_leak(n: int) -> _ScenarioCase:
    nodes = [
        _defn(f"m{i}", (), (Source(f"M{i}.lean", f"def m := {i}\n".encode()),)) for i in range(n)
    ]

    def _execute(store: _BenchStore, checker: _BenchChecker, b: Budget) -> int:
        with open_session(checker=checker, store=store, budget=b) as session:
            for idx, d in enumerate(nodes):
                pol: CheckPolicy = "replay" if idx % 2 == 0 else "reuse"
                session.resolve(d, d.sources, policy=pol, budget=b)
            return store.open_pins

    def _run() -> _RunReturn:
        store, checker, b = _BenchStore(), _BenchChecker("incomplete"), _budget()
        start = time.perf_counter_ns()
        mid_open = _execute(store, checker, b)
        elapsed = time.perf_counter_ns() - start

        def _verify() -> None:
            if (
                mid_open != 0
                or store.max_open_pins != 1
                or store.open_pins != 0
                or store.commit_count != 0
                or store.pin_enters != n
                or store.pin_exits != n
            ):
                raise AssertionError("cold_miss_no_pin_leak invariant failed")

        return elapsed, _verify

    def _alloc() -> tuple[Callable[[], None], _AllocRunner]:
        store, checker, b = _BenchStore(), _BenchChecker("incomplete"), _budget()

        def _work() -> None:
            _execute(store, checker, b)

        return lambda: None, _work

    return _run, _alloc


_BUILDERS: Final[dict[ScenarioName, Callable[[int], _ScenarioCase]]] = {
    "large_source_hashing": _make_large_source_hashing,
    "wide_fan_in_permutations": _make_wide_fan_in_permutations,
    "cache_hit_chain": _make_cache_hit_chain,
    "repeated_resolve_pin_dedup": _make_repeated_resolve_pin_dedup,
    "replay_dispute_storm": _make_replay_dispute_storm,
    "blocked_short_circuit": _make_blocked_short_circuit,
    "budget_abort_cleanup": _make_budget_abort_cleanup,
    "cold_miss_no_pin_leak": _make_cold_miss_no_pin_leak,
}


def _git_metadata() -> tuple[str, str, bool]:
    def _run_git(git_args: list[str]) -> str | None:
        try:
            out = subprocess.check_output(
                ["git", "-C", str(_REPO_ROOT), *git_args],
                stderr=subprocess.DEVNULL,
                text=True,
            )
            return out.strip()
        except (OSError, subprocess.SubprocessError):
            return None

    sha = _run_git(["rev-parse", "--short=10", "HEAD"]) or "unknown"
    branch = _run_git(["rev-parse", "--abbrev-ref", "HEAD"]) or "unknown"
    dirty = bool(_run_git(["status", "--porcelain"]))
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


def _measure_samples(workload: _Workload, trials: int, warmup: int) -> list[float]:
    samples: list[float] = []
    gc_was_enabled = gc.isenabled()
    gc.collect()
    gc.disable()
    try:
        for _ in range(warmup):
            _elapsed, verify = workload()
            verify()
        for _ in range(trials):
            elapsed_ns, verify = workload()
            verify()
            samples.append(elapsed_ns / _NS_PER_MS)
    finally:
        if gc_was_enabled:
            gc.enable()
    return samples


def _measure_allocations(scenario: ScenarioName, size: int) -> tuple[int, int]:
    workload, alloc_factory = _BUILDERS[scenario](size)
    _elapsed, verify = workload()
    verify()
    gc.collect()
    tracemalloc.start()
    try:
        prepare, work = alloc_factory()
        prepare()
        gc.collect()
        baseline, _ = tracemalloc.get_traced_memory()
        tracemalloc.reset_peak()
        work()
        _, peak = tracemalloc.get_traced_memory()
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
    spec = _SPECS[scenario]
    size_small, size_large = _scaled_sizes(spec, settings.scale)
    builder = _BUILDERS[scenario]
    small_samples = _measure_samples(builder(size_small)[0], settings.trials, settings.warmup)
    large_samples = _measure_samples(builder(size_large)[0], settings.trials, settings.warmup)
    if scenario == "large_source_hashing":
        _verify_large_hash_dos()
    peak_bytes, retained_bytes = _measure_allocations(scenario, size_large)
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
        f"=== verification_v2.checking Benchmark [{report.label}] ===\n"
        f"Git: {report.git_branch}@{report.git_sha}{dirty_tag} | "
        f"Python {report.python_version} | {report.platform_info} | "
        f"CPUs: {report.cpu_count}\n"
        f"Scale: {report.scale:.2f} | Trials: {report.measured_trials} "
        f"(+{report.warmup_trials} warmup) | Time: {report.timestamp_utc}\n",
        flush=True,
    )
    print(
        f"{'Scenario':<26} | {'N -> 2N':<13} | {'Small ms':>8} | {'2N Med ms':>9} | "
        f"{'2N/N':>5} | {'Peak KiB':>9} | {'Ret B':>7}",
        flush=True,
    )
    print("-" * 95, flush=True)


def _print_row(result: ScenarioResult) -> None:
    sizes = f"{result.size_small}->{result.size_large}"
    peak_kib = result.peak_alloc_bytes / 1024.0
    print(
        f"{result.scenario:<26} | {sizes:<13} | {result.small_median_ms:>8.2f} | "
        f"{result.median_ms:>9.2f} | {result.scaling_ratio:>4.2f}x | "
        f"{peak_kib:>9.1f} | {result.retained_alloc_bytes:>7,d}",
        flush=True,
    )


def _check_one_threshold(item: ScenarioResult, scale: float) -> list[str]:
    spec = _SPECS[item.scenario]
    mult = max(1.0, scale)
    max_ms = spec.max_median_ms * mult
    max_peak = int(spec.max_peak_bytes * mult)
    errs: list[str] = []
    if item.median_ms > max_ms:
        errs.append(f"{item.scenario}: median {item.median_ms:.2f} ms > {max_ms:.1f} ms")
    if item.scaling_ratio > spec.max_scaling_ratio:
        errs.append(f"{item.scenario}: ratio {item.scaling_ratio:.2f}x > {spec.max_scaling_ratio}x")
    if item.peak_alloc_bytes > max_peak:
        errs.append(f"{item.scenario}: peak {item.peak_alloc_bytes} B > {max_peak} B")
    if item.retained_alloc_bytes > _MAX_RETAINED_BYTES:
        errs.append(
            f"{item.scenario}: retained {item.retained_alloc_bytes} B > {_MAX_RETAINED_BYTES} B"
        )
    return errs


def _enforce_thresholds(results: Sequence[ScenarioResult], scale: float) -> int:
    failures: list[str] = []
    for item in results:
        failures.extend(_check_one_threshold(item, scale))
    if not failures:
        return 0
    print("\nThreshold assertion failed:", file=sys.stderr)
    for message in failures:
        print(f"  - {message}", file=sys.stderr)
    return 1


def _build_settings(args: argparse.Namespace, sha: str, branch: str) -> RunSettings:
    if not math.isfinite(args.scale) or args.scale <= 0.0 or args.trials <= 0 or args.warmup < 0:
        raise ValueError("scale must be finite and positive; trials positive; warmup non-negative")
    selected: tuple[ScenarioName, ...] = tuple(args.scenarios) if args.scenarios else SCENARIO_NAMES
    return RunSettings(
        label=args.label or f"{branch}@{sha}",
        out=Path(args.out) if args.out else None,
        scale=float(args.scale),
        trials=args.trials,
        warmup=args.warmup,
        scenarios=selected,
        assert_thresholds=args.assert_thresholds,
    )


def run_benchmark(args: argparse.Namespace) -> int:
    """Executes selected checking scenarios, prints results, and optionally saves JSON."""
    _verify_bench_doubles()
    sha, branch, dirty = _git_metadata()
    run_settings = _build_settings(args, sha, branch)
    report = BenchmarkReport(
        schema_version=1,
        label=run_settings.label,
        timestamp_utc=datetime.now(UTC).isoformat(timespec="seconds"),
        git_sha=sha,
        git_branch=branch,
        git_dirty=dirty,
        python_version=platform.python_version(),
        platform_info=f"{platform.system()} {platform.release()} ({platform.machine()})",
        cpu_count=os.cpu_count(),
        scale=run_settings.scale,
        warmup_trials=run_settings.warmup,
        measured_trials=run_settings.trials,
        results=[],
    )
    _print_header(report)
    for scenario in run_settings.scenarios:
        result = _run_scenario(scenario, run_settings)
        report.results.append(result)
        _print_row(result)
    if run_settings.out is not None:
        _write_report(run_settings.out, report)
        print(f"\nSaved {len(report.results)} scenario(s) to {run_settings.out}", flush=True)
    if run_settings.assert_thresholds:
        return _enforce_thresholds(report.results, run_settings.scale)
    return 0


# lint-reason: decodes untrusted JSON scalar at CLI boundary
def _decode_finite_float(value: object) -> float | None:
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    num = float(value)
    return num if math.isfinite(num) else None


# lint-reason: decodes untrusted JSON report rows at CLI boundary
def _decode_row(raw: object) -> _LoadedRow:
    if not isinstance(raw, dict):
        raise ValueError("invalid benchmark row in JSON report")
    scenario = raw.get("scenario")
    median = _decode_finite_float(raw.get("median_ms"))
    ratio = _decode_finite_float(raw.get("scaling_ratio"))
    peak = raw.get("peak_alloc_bytes")
    if (
        not isinstance(scenario, str)
        or median is None
        or ratio is None
        or isinstance(peak, bool)
        or not isinstance(peak, int)
    ):
        raise ValueError("malformed benchmark row fields in JSON report")
    return _LoadedRow(scenario, median, ratio, peak)


def _load_report(path: Path) -> _LoadedReport:
    raw: object = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"invalid benchmark JSON in {path}")
    label = raw.get("label")
    results = raw.get("results")
    if not isinstance(label, str) or not isinstance(results, list):
        raise ValueError(f"malformed benchmark JSON in {path}")
    rows = {row.scenario: row for row in (_decode_row(item) for item in results)}
    return _LoadedReport(label=label, rows=rows)


def _format_delta(base_ms: float, cand_ms: float) -> str:
    if base_ms <= 0.0:
        return "n/a"
    return f"{((cand_ms - base_ms) / base_ms) * 100.0:+6.1f}%"


def _print_compare_row(name: str, b_item: _LoadedRow | None, c_item: _LoadedRow | None) -> None:
    if b_item is None or c_item is None:
        b_col = f"{b_item.median_ms:>9.2f}" if b_item is not None else "  missing"
        c_col = f"{c_item.median_ms:>9.2f}" if c_item is not None else "  missing"
        print(f"{name:<26} | {b_col} | {c_col} | {'n/a':>8} | {'n/a':>6} | {'n/a':>9}")
        return
    peak_kib = c_item.peak_alloc_bytes / 1024.0
    print(
        f"{name:<26} | {b_item.median_ms:>9.2f} | {c_item.median_ms:>9.2f} | "
        f"{_format_delta(b_item.median_ms, c_item.median_ms):>8} | "
        f"{c_item.scaling_ratio:>5.2f}x | {peak_kib:>9.1f}"
    )


def compare_reports(args: argparse.Namespace) -> int:
    """Compares two saved checking benchmark JSON reports side by side."""
    base = _load_report(Path(args.baseline))
    cand = _load_report(Path(args.candidate))
    ordered = [name for name in SCENARIO_NAMES if name in base.rows or name in cand.rows]
    print(f"=== Compare: {base.label} -> {cand.label} ===\n")
    print(
        f"{'Scenario':<26} | {'Base ms':>9} | {'Cand ms':>9} | "
        f"{'Delta':>8} | {'2N/N':>6} | {'Peak KiB':>9}"
    )
    print("-" * 82)
    for name in ordered:
        _print_compare_row(name, base.rows.get(name), cand.rows.get(name))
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
    runs: Sequence[_LoadedReport],
    scenarios: Sequence[str],
    metric: Literal["median_ms", "scaling_ratio"],
) -> None:
    width = 0.8 / max(1, len(runs))
    for idx, run in enumerate(runs):
        xs = [pos + (idx - (len(runs) - 1) / 2.0) * width for pos in range(len(scenarios))]
        ys = [
            run.rows[name].median_ms if metric == "median_ms" else run.rows[name].scaling_ratio
            for name in scenarios
        ]
        ax.bar(xs, ys, width=width, label=run.label)
    ax.set_xticks(range(len(scenarios)))
    ax.set_xticklabels(scenarios, rotation=30, ha="right")
    ax.grid(True, axis="y", linestyle=":", alpha=0.6)
    ax.legend(frameon=True, fontsize=8.5)


def plot_reports(args: argparse.Namespace) -> int:
    """Renders latency and 2N/N scaling comparison bars from saved JSON reports."""
    plt = _load_matplotlib()
    runs = [_load_report(Path(path)) for path in args.inputs]
    common = [name for name in SCENARIO_NAMES if all(name in run.rows for run in runs)]
    if not common:
        raise ValueError("no common scenarios across input JSON reports")
    fig, (ax_ms, ax_ratio) = plt.subplots(1, 2, figsize=(13.5, 5.2), dpi=160)
    _plot_bar_panel(ax_ms, runs, common, "median_ms")
    ax_ms.set_title("2N Median Latency (ms, lower is better)")
    ax_ms.set_ylabel("ms")
    _plot_bar_panel(ax_ratio, runs, common, "scaling_ratio")
    ax_ratio.set_title("2N / N Scaling Ratio (lower is better)")
    ax_ratio.set_ylabel("ratio")
    fig.suptitle("verification_v2.checking Benchmark Comparison", fontweight="bold")
    fig.tight_layout()
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_path)
    print(f"Saved plot to {out_path}")
    return 0


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    run_p = subparsers.add_parser("run", help="run checking benchmarks")
    run_p.add_argument("--label", help="run label (default: <branch>@<sha>)")
    run_p.add_argument("--out", help="optional path to save JSON report")
    run_p.add_argument("--scale", type=float, default=1.0, help="size scale multiplier")
    run_p.add_argument("--trials", type=int, default=7, help="measured trials per scenario")
    run_p.add_argument("--warmup", type=int, default=2, help="warmup trials per scenario")
    run_p.add_argument("--scenarios", nargs="+", choices=SCENARIO_NAMES, help="subset of scenarios")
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
