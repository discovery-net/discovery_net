#!/usr/bin/env python3
"""Benchmark suite for verification_v2.runtime DoS resistance, scaling, and allocations.

Usage:
    # 1. Run all scenarios and enforce CI-safe thresholds
    .venv/bin/python benchmarks/runtime_bench.py run --assert-thresholds

    # 2. Save baseline and candidate JSON reports, then compare side by side
    .venv/bin/python benchmarks/runtime_bench.py run --label base --out base.json
    .venv/bin/python benchmarks/runtime_bench.py run --label cand --out cand.json
    .venv/bin/python benchmarks/runtime_bench.py compare base.json cand.json

    # 3. Render a comparison chart (requires optional matplotlib)
    python3 benchmarks/runtime_bench.py plot base.json cand.json --out bench.png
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
from collections.abc import Callable, Sequence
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

from discovery_net.verification_v2.budget import Budget, Limits  # noqa: E402
from discovery_net.verification_v2.checking.backends import (  # noqa: E402
    Bundle,
    CheckedBundle,
    CheckKey,
    CheckRequest,
    CompileResult,
    Dispute,
    Record,
    ReplayResult,
)
from discovery_net.verification_v2.evaluation import (  # noqa: E402
    AssessmentResult,
    AssessmentStatus,
)
from discovery_net.verification_v2.models import (  # noqa: E402
    Artifact,
    Checked,
    Claim,
    Definition,
    Proof,
    Ref,
    Refutation,
    Rejected,
    Source,
    VerificationContext,
    VerificationRequest,
)
from discovery_net.verification_v2.runtime import LimitExceeded, LocalEngine  # noqa: E402
from discovery_net.verification_v2.storage import MemoryCheckStore  # noqa: E402

type ScenarioName = Literal[
    "candidate_flood_single_claim",
    "refutation_scan_after_proof",
    "deep_dependency_chain",
    "wide_fanin_diamond",
    "attempt_timeout_storm",
    "call_budget_abort_cleanup",
    "invalid_optional_witness_flood",
    "operation_churn_no_leak",
]

SCENARIO_NAMES: Final[tuple[ScenarioName, ...]] = (
    "candidate_flood_single_claim",
    "refutation_scan_after_proof",
    "deep_dependency_chain",
    "wide_fanin_diamond",
    "attempt_timeout_storm",
    "call_budget_abort_cleanup",
    "invalid_optional_witness_flood",
    "operation_churn_no_leak",
)
_NS_PER_MS: Final[float] = 1_000_000.0
_MIB: Final[int] = 1_048_576
_MAX_RETAINED_BYTES: Final[int] = 16_384
_TC: Final[str] = "leanprover/lean4:v4.12.0"
_BIG_LIMITS: Final[Limits] = Limits(work=10_000_000, transient_bytes=256 * _MIB, seconds=60.0)


@dataclass(frozen=True, slots=True)
class ScenarioSpec:
    """Default sizes and regression thresholds for one runtime benchmark scenario."""

    size_small: int
    size_large: int
    max_median_ms: float
    max_scaling_ratio: float
    max_peak_bytes: int


_SPECS: Final[dict[ScenarioName, ScenarioSpec]] = {
    "candidate_flood_single_claim": ScenarioSpec(128, 256, 120.0, 3.2, 4 * _MIB),
    "refutation_scan_after_proof": ScenarioSpec(128, 256, 120.0, 3.2, 4 * _MIB),
    "deep_dependency_chain": ScenarioSpec(128, 256, 180.0, 3.2, 8 * _MIB),
    "wide_fanin_diamond": ScenarioSpec(128, 256, 160.0, 3.2, 6 * _MIB),
    "attempt_timeout_storm": ScenarioSpec(128, 256, 140.0, 3.2, 4 * _MIB),
    "call_budget_abort_cleanup": ScenarioSpec(64, 128, 140.0, 3.0, 2 * _MIB),
    "invalid_optional_witness_flood": ScenarioSpec(128, 256, 120.0, 3.2, 4 * _MIB),
    "operation_churn_no_leak": ScenarioSpec(256, 512, 300.0, 3.0, 2 * _MIB),
}


@dataclass(frozen=True, slots=True)
class _PreparedTrial:
    run: Callable[[], int]
    verify: Callable[[], None]


type _Builder = Callable[[int], _PreparedTrial]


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
    """Self-describing JSON report for a complete runtime benchmark run."""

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
    __slots__ = ("_inner", "_store")

    def __init__(
        self, store: _BenchStore, inner: AbstractContextManager[Record | Dispute | None]
    ) -> None:
        self._store = store
        self._inner = inner

    def __enter__(self) -> Record | Dispute | None:
        value = self._inner.__enter__()
        self._store.open_pins += 1
        self._store.pin_enters += 1
        return value

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        try:
            self._inner.__exit__(exc_type, exc_value, traceback)
        finally:
            self._store.open_pins -= 1
            self._store.pin_exits += 1


class _BenchStore:
    __slots__ = ("_inner", "open_pins", "pin_enters", "pin_exits")

    def __init__(self, *, max_bytes: int = 64 * _MIB, max_entries: int = 65_536) -> None:
        self._inner = MemoryCheckStore(max_bytes=max_bytes, max_entries=max_entries)
        self.open_pins = 0
        self.pin_enters = 0
        self.pin_exits = 0

    def pin(
        self, key: CheckKey, *, budget: Budget
    ) -> AbstractContextManager[Record | Dispute | None]:
        return _PinGuard(self, self._inner.pin(key, budget=budget))

    def commit(self, key: CheckKey, record: Record, *, budget: Budget) -> Record | Dispute:
        return self._inner.commit(key, record, budget=budget)

    def assert_balanced(self) -> None:
        assert self.open_pins == 0, f"leaked pins: {self.open_pins}"
        assert self.pin_enters == self.pin_exits, (self.pin_enters, self.pin_exits)


type _CheckerMode = Literal["ok", "reject_all_except", "charge_attempt_except", "forbid_compile"]


class _BenchChecker:
    __slots__ = ("_allowed", "_charge_target", "_mode", "compile_count", "replay_count")

    def __init__(
        self,
        mode: _CheckerMode = "ok",
        *,
        allowed: frozenset[Ref] = frozenset(),
        charge_target: Ref | None = None,
    ) -> None:
        self._mode = mode
        self._allowed = allowed
        self._charge_target = charge_target
        self.compile_count = 0
        self.replay_count = 0

    @property
    def policy_fingerprint(self) -> bytes:
        return b"runtime-bench-policy-v1"

    def _bundle(self, request: CheckRequest) -> CheckedBundle:
        tag = request.artifact.entrypoint.encode("utf-8")
        return CheckedBundle(Checked(b"i:" + tag, b"t:" + tag), Bundle(b"b:" + tag))

    def compile_and_check(self, request: CheckRequest, *, budget: Budget) -> CompileResult:
        if self._mode == "forbid_compile":
            raise AssertionError(f"compile forbidden for {request.artifact.ref!r}")
        self.compile_count += 1
        ref = request.artifact.ref
        if self._mode == "reject_all_except" and ref not in self._allowed:
            return Rejected("bench_rejected")
        if self._mode == "charge_attempt_except" and ref not in self._allowed:
            budget.charge(150)
        if self._charge_target is not None and ref == self._charge_target:
            budget.charge(250)
        return self._bundle(request)

    def replay(self, request: CheckRequest, _bundle: Bundle, *, budget: Budget) -> ReplayResult:
        self.replay_count += 1
        budget.check()
        return self._bundle(request).checked


def _src(name: str, *, path: str | None = None) -> Source:
    return Source(path=path if path is not None else f"M_{name}.lean", content=b"def x := 1\n")


def _defn(name: str, *, deps: tuple[str, ...] = (), path: str | None = None) -> Definition:
    src = _src(name, path=path)
    return Definition(
        ref=Ref(name),
        toolchain=_TC,
        entrypoint=src.path,
        sources=(src,),
        dependencies=tuple(Ref(d) for d in deps),
    )


def _claim(name: str, *, deps: tuple[str, ...] = ()) -> Claim:
    src = _src(name)
    return Claim(
        ref=Ref(name),
        toolchain=_TC,
        entrypoint=src.path,
        sources=(src,),
        declaration=f"c_{name}",
        dependencies=tuple(Ref(d) for d in deps),
    )


def _proof(name: str, *, target: str, deps: tuple[str, ...] = (), path: str | None = None) -> Proof:
    src = _src(name, path=path)
    return Proof(
        ref=Ref(name),
        toolchain=_TC,
        entrypoint=src.path,
        sources=(src,),
        declaration=f"p_{name}",
        dependencies=tuple(Ref(d) for d in deps),
        target=Ref(target),
    )


def _refut(name: str, *, target: str) -> Refutation:
    src = _src(name)
    return Refutation(
        ref=Ref(name),
        toolchain=_TC,
        entrypoint=src.path,
        sources=(src,),
        declaration=f"r_{name}",
        target=Ref(target),
    )


def _verify_bench_doubles() -> None:
    store = _BenchStore(max_bytes=1 * _MIB, max_entries=16)
    chk = _BenchChecker("ok")
    probe = _claim("probe")
    budget = Budget(_BIG_LIMITS)
    direct_req = CheckRequest(probe, probe.sources, ())
    direct = chk.compile_and_check(direct_req, budget=budget)
    assert isinstance(direct, CheckedBundle)
    assert isinstance(chk.replay(direct_req, direct.bundle, budget=budget), Checked)
    assert chk.compile_count == 1 and chk.replay_count == 1
    chk.compile_count = 0
    eng = LocalEngine(checker=chk, limits=_BIG_LIMITS, store=store)
    req = VerificationRequest(
        context=VerificationContext((_claim("C"), _proof("P", target="C"))),
        root=Ref("C"),
    )
    with eng.operation() as verifier:
        assert verifier.verify(req) == AssessmentResult(AssessmentStatus.VERIFIED, (), ())
    store.assert_balanced()
    assert chk.compile_count == 2


def _build_candidate_flood(size: int) -> _PreparedTrial:
    claim = _claim("C")
    proofs = tuple(_proof(f"p{i:04d}", target="C") for i in range(size))
    winner = proofs[-1].ref
    req = VerificationRequest(context=VerificationContext((claim, *proofs)), root=Ref("C"))
    chk = _BenchChecker("reject_all_except", allowed=frozenset({claim.ref, winner}))
    store = _BenchStore()
    eng = LocalEngine(checker=chk, limits=_BIG_LIMITS, store=store)
    last: list[object] = []

    def run() -> int:
        with eng.operation() as verifier:
            last.append(verifier.verify(req))
        return 1

    def verify() -> None:
        assert last[-1] == AssessmentResult(AssessmentStatus.VERIFIED, (), ())
        assert chk.compile_count == size + 1
        store.assert_balanced()

    return _PreparedTrial(run=run, verify=verify)


def _build_refutation_scan(size: int) -> _PreparedTrial:
    claim = _claim("C")
    proof = _proof("p0", target="C")
    refuts = tuple(_refut(f"r{i:04d}", target="C") for i in range(size))
    req = VerificationRequest(context=VerificationContext((claim, proof, *refuts)), root=Ref("C"))
    chk = _BenchChecker("reject_all_except", allowed=frozenset({claim.ref, proof.ref}))
    store = _BenchStore()
    eng = LocalEngine(checker=chk, limits=_BIG_LIMITS, store=store)
    last: list[object] = []

    def run() -> int:
        with eng.operation() as verifier:
            last.append(verifier.verify(req))
        return 1

    def verify() -> None:
        assert last[-1] == AssessmentResult(AssessmentStatus.VERIFIED, (), ())
        assert chk.compile_count == size + 2
        store.assert_balanced()

    return _PreparedTrial(run=run, verify=verify)


def _build_deep_chain(size: int) -> _PreparedTrial:
    defs: list[Definition] = []
    for i in range(size):
        deps = (f"d{i - 1:04d}",) if i > 0 else ()
        defs.append(_defn(f"d{i:04d}", deps=deps, path=f"D{i:04d}.lean"))
    tail = f"d{size - 1:04d}"
    claim = _claim("C", deps=(tail,))
    proof = _proof("pC", target="C", deps=(tail,))
    req = VerificationRequest(context=VerificationContext((*defs, claim, proof)), root=Ref("C"))
    chk = _BenchChecker("ok")
    store = _BenchStore()
    eng = LocalEngine(checker=chk, limits=_BIG_LIMITS, store=store)
    last: list[object] = []

    def run() -> int:
        with eng.operation() as verifier:
            last.append(verifier.verify(req))
        return 1

    def verify() -> None:
        assert last[-1] == AssessmentResult(AssessmentStatus.VERIFIED, (), ())
        assert chk.compile_count == size + 2
        store.assert_balanced()

    return _PreparedTrial(run=run, verify=verify)


def _build_wide_diamond(size: int) -> _PreparedTrial:
    base = _defn("base")
    mids = tuple(_defn(f"m{i:04d}", deps=("base",)) for i in range(size))
    m_refs = tuple(str(item.ref) for item in mids)
    top = _claim("top", deps=m_refs)
    p_top = _proof("p_top", target="top", deps=m_refs)
    req = VerificationRequest(
        context=VerificationContext((base, *mids, top, p_top)), root=Ref("top")
    )
    chk = _BenchChecker("ok")
    store = _BenchStore()
    eng = LocalEngine(checker=chk, limits=_BIG_LIMITS, store=store)
    last: list[object] = []

    def run() -> int:
        with eng.operation() as verifier:
            last.append(verifier.verify(req))
        return 1

    def verify() -> None:
        assert last[-1] == AssessmentResult(AssessmentStatus.VERIFIED, (), ())
        assert chk.compile_count == size + 3
        store.assert_balanced()

    return _PreparedTrial(run=run, verify=verify)


def _build_attempt_storm(size: int) -> _PreparedTrial:
    claim = _claim("C")
    bad = tuple(_proof(f"bad_{i:04d}", target="C") for i in range(size - 1))
    good = _proof("z_good", target="C")
    req = VerificationRequest(context=VerificationContext((claim, *bad, good)), root=Ref("C"))
    chk = _BenchChecker("charge_attempt_except", allowed=frozenset({claim.ref, good.ref}))
    store = _BenchStore()
    attempt = Limits(work=100, transient_bytes=1 * _MIB, seconds=5.0)
    eng = LocalEngine(checker=chk, limits=_BIG_LIMITS, store=store, attempt_limits=attempt)
    last: list[object] = []

    def run() -> int:
        with eng.operation() as verifier:
            last.append(verifier.verify(req))
        return 1

    def verify() -> None:
        assert last[-1] == AssessmentResult(AssessmentStatus.VERIFIED, (), ())
        assert chk.compile_count == size + 1
        store.assert_balanced()

    return _PreparedTrial(run=run, verify=verify)


def _build_call_abort_cleanup(size: int) -> _PreparedTrial:
    deps = tuple(_defn(f"d{i}") for i in range(4))
    dep_names = tuple(str(d.ref) for d in deps)
    claim = _claim("C", deps=dep_names)
    cold = _claim("cold", deps=dep_names)
    proof = _proof("pC", target="C", deps=dep_names)
    warm_req = VerificationRequest(
        context=VerificationContext((*deps, claim, proof)), root=Ref("C")
    )
    abort_req = VerificationRequest(context=VerificationContext((*deps, cold)), root=Ref("cold"))
    chk = _BenchChecker("ok", charge_target=Ref("cold"))
    store = _BenchStore()
    eng = LocalEngine(checker=chk, limits=_BIG_LIMITS, store=store)
    with eng.operation() as verifier:
        assert verifier.verify(warm_req) == AssessmentResult(AssessmentStatus.VERIFIED, (), ())
    tight = Limits(work=200, transient_bytes=1 * _MIB, seconds=5.0)
    expected_abort = LimitExceeded("checking", "call", "work")
    aborted = 0
    final_ok: list[object] = []

    def run() -> int:
        nonlocal aborted
        aborted = 0
        with eng.operation() as verifier:
            hits = [verifier.verify(abort_req, limits=tight) for _ in range(size)]
            aborted = sum(1 for item in hits if item == expected_abort)
            final_ok.append(verifier.verify(warm_req))
        return 1

    def verify() -> None:
        assert aborted == size
        assert final_ok[-1] == AssessmentResult(AssessmentStatus.VERIFIED, (), ())
        store.assert_balanced()

    return _PreparedTrial(run=run, verify=verify)


def _build_invalid_witness_flood(size: int) -> _PreparedTrial:
    d_ok = _defn("d_ok", path="Dok.lean")
    claim = _claim("C", deps=("d_ok",))
    invalids = tuple(_proof(f"inv_{i:04d}", target="C", path="Dok.lean") for i in range(size - 1))
    good = _proof("z_good", target="C")
    req = VerificationRequest(
        context=VerificationContext((d_ok, claim, *invalids, good)), root=Ref("C")
    )
    chk = _BenchChecker("ok")
    store = _BenchStore()
    eng = LocalEngine(checker=chk, limits=_BIG_LIMITS, store=store)
    last: list[object] = []

    def run() -> int:
        with eng.operation() as verifier:
            last.append(verifier.verify(req))
        return 1

    def verify() -> None:
        assert last[-1] == AssessmentResult(AssessmentStatus.VERIFIED, (), ())
        assert chk.compile_count == 3
        store.assert_balanced()

    return _PreparedTrial(run=run, verify=verify)


def _build_operation_churn(size: int) -> _PreparedTrial:
    arts: tuple[Artifact, ...] = (_defn("d"), _claim("C", deps=("d",)), _proof("p", target="C"))
    req = VerificationRequest(context=VerificationContext(arts), root=Ref("C"))
    store = _BenchStore(max_bytes=4 * _MIB, max_entries=64)
    chk = _BenchChecker("ok")
    eng = LocalEngine(checker=chk, limits=_BIG_LIMITS, store=store)
    with eng.operation() as verifier:
        assert verifier.verify(req) == AssessmentResult(AssessmentStatus.VERIFIED, (), ())
    chk.compile_count = 0
    expected_ok = AssessmentResult(AssessmentStatus.VERIFIED, (), ())
    passed = 0

    def run() -> int:
        nonlocal passed
        passed = 0
        for _ in range(size):
            with eng.operation() as verifier:
                passed += int(verifier.verify(req, mode="reuse") == expected_ok)
        return 1

    def verify() -> None:
        # Keep eng referenced here so retained-byte checks catch leaks on LocalEngine.
        assert eng is not None
        assert passed == size
        assert chk.compile_count == 0
        store.assert_balanced()

    return _PreparedTrial(run=run, verify=verify)


_BUILDERS: Final[dict[ScenarioName, _Builder]] = {
    "candidate_flood_single_claim": _build_candidate_flood,
    "refutation_scan_after_proof": _build_refutation_scan,
    "deep_dependency_chain": _build_deep_chain,
    "wide_fanin_diamond": _build_wide_diamond,
    "attempt_timeout_storm": _build_attempt_storm,
    "call_budget_abort_cleanup": _build_call_abort_cleanup,
    "invalid_optional_witness_flood": _build_invalid_witness_flood,
    "operation_churn_no_leak": _build_operation_churn,
}


def _git_metadata() -> tuple[str, str, bool]:
    try:
        sha = subprocess.check_output(
            ["git", "rev-parse", "--short", "HEAD"], text=True, stderr=subprocess.DEVNULL
        ).strip()
        branch = subprocess.check_output(
            ["git", "rev-parse", "--abbrev-ref", "HEAD"], text=True, stderr=subprocess.DEVNULL
        ).strip()
        dirty = bool(
            subprocess.check_output(
                ["git", "status", "--porcelain"], text=True, stderr=subprocess.DEVNULL
            ).strip()
        )
        return sha or "unknown", branch or "unknown", dirty
    except (OSError, subprocess.CalledProcessError):
        return "unknown", "unknown", False


def _time_one_trial(builder: _Builder, size: int) -> float:
    trial = builder(size)
    gc_was_enabled = gc.isenabled()
    gc.disable()
    try:
        start = time.perf_counter_ns()
        trial.run()
        elapsed_ns = time.perf_counter_ns() - start
    finally:
        if gc_was_enabled:
            gc.enable()
    trial.verify()
    return elapsed_ns / _NS_PER_MS


def _measure_samples(builder: _Builder, size: int, warmup: int, trials: int) -> list[float]:
    for _ in range(warmup):
        trial = builder(size)
        trial.run()
        trial.verify()
    return [_time_one_trial(builder, size) for _ in range(trials)]


def _measure_allocs(name: ScenarioName, builder: _Builder, size: int) -> tuple[int, int]:
    trial = builder(size)
    gc.collect()
    tracemalloc.start()
    try:
        gc.collect()
        baseline, _ = tracemalloc.get_traced_memory()
        tracemalloc.reset_peak()
        trial.run()
        _, peak = tracemalloc.get_traced_memory()
        trial.verify()
        if name != "operation_churn_no_leak":
            del trial
        gc.collect()
        current, _ = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    return max(0, peak - baseline), max(0, current - baseline)


def _percentile(ordered: Sequence[float], frac: float) -> float:
    if len(ordered) == 1:
        return ordered[0]
    pos = (len(ordered) - 1) * frac
    lo = math.floor(pos)
    hi = math.ceil(pos)
    return ordered[lo] + (ordered[hi] - ordered[lo]) * (pos - lo)


def _run_scenario(name: ScenarioName, settings: RunSettings) -> ScenarioResult:
    spec = _SPECS[name]
    size_small = max(4, round(spec.size_small * settings.scale))
    size_large = max(8, round(spec.size_large * settings.scale))
    builder = _BUILDERS[name]
    small_samples = _measure_samples(builder, size_small, settings.warmup, settings.trials)
    large_samples = _measure_samples(builder, size_large, settings.warmup, settings.trials)
    peak_bytes, retained_bytes = _measure_allocs(name, builder, size_large)
    ordered = sorted(large_samples)
    small_med = statistics.median(small_samples)
    large_med = statistics.median(ordered)
    ratio = (large_med / small_med) if small_med > 0.0 else 0.0
    return ScenarioResult(
        scenario=name,
        size_small=size_small,
        size_large=size_large,
        trials=settings.trials,
        small_median_ms=small_med,
        median_ms=large_med,
        p25_ms=_percentile(ordered, 0.25),
        p75_ms=_percentile(ordered, 0.75),
        min_ms=ordered[0],
        max_ms=ordered[-1],
        scaling_ratio=ratio,
        peak_alloc_bytes=peak_bytes,
        retained_alloc_bytes=retained_bytes,
    )


def _result_to_dict(item: ScenarioResult) -> dict[str, object]:
    return {
        "scenario": item.scenario,
        "size_small": item.size_small,
        "size_large": item.size_large,
        "trials": item.trials,
        "small_median_ms": round(item.small_median_ms, 4),
        "median_ms": round(item.median_ms, 4),
        "p25_ms": round(item.p25_ms, 4),
        "p75_ms": round(item.p75_ms, 4),
        "min_ms": round(item.min_ms, 4),
        "max_ms": round(item.max_ms, 4),
        "scaling_ratio": round(item.scaling_ratio, 4),
        "peak_alloc_bytes": item.peak_alloc_bytes,
        "retained_alloc_bytes": item.retained_alloc_bytes,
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
        f"=== verification_v2.runtime Benchmark [{report.label}] ===\n"
        f"Git: {report.git_branch}@{report.git_sha}{dirty_tag} | "
        f"Python {report.python_version} | {report.platform_info} | "
        f"CPUs: {report.cpu_count}\n"
        f"Scale: {report.scale:.2f} | Trials: {report.measured_trials} "
        f"(+{report.warmup_trials} warmup) | Time: {report.timestamp_utc}\n",
        flush=True,
    )
    print(
        f"{'Scenario':<30} | {'N -> 2N':<10} | {'Small ms':>8} | {'2N Med ms':>9} | "
        f"{'2N/N':>5} | {'Peak KiB':>9} | {'Ret B':>7}",
        flush=True,
    )
    print("-" * 96, flush=True)


def _print_row(result: ScenarioResult) -> None:
    sizes = f"{result.size_small}->{result.size_large}"
    peak_kib = result.peak_alloc_bytes / 1024.0
    print(
        f"{result.scenario:<30} | {sizes:<10} | {result.small_median_ms:>8.3f} | "
        f"{result.median_ms:>9.3f} | {result.scaling_ratio:>4.2f}x | "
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
    """Executes selected runtime scenarios, prints results, and optionally saves JSON."""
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
        print(f"{name:<30} | {b_col} | {c_col} | {'n/a':>8} | {'n/a':>6} | {'n/a':>9}")
        return
    peak_kib = c_item.peak_alloc_bytes / 1024.0
    print(
        f"{name:<30} | {b_item.median_ms:>9.2f} | {c_item.median_ms:>9.2f} | "
        f"{_format_delta(b_item.median_ms, c_item.median_ms):>8} | "
        f"{c_item.scaling_ratio:>5.2f}x | {peak_kib:>9.1f}"
    )


def compare_reports(args: argparse.Namespace) -> int:
    """Compares two saved runtime benchmark JSON reports side by side."""
    base = _load_report(Path(args.baseline))
    cand = _load_report(Path(args.candidate))
    ordered = [name for name in SCENARIO_NAMES if name in base.rows or name in cand.rows]
    print(f"=== Compare: {base.label} -> {cand.label} ===\n")
    print(
        f"{'Scenario':<30} | {'Base ms':>9} | {'Cand ms':>9} | "
        f"{'Delta':>8} | {'2N/N':>6} | {'Peak KiB':>9}"
    )
    print("-" * 86)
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
    fig.suptitle("verification_v2.runtime Benchmark Comparison", fontweight="bold")
    fig.tight_layout()
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_path)
    print(f"Saved plot to {out_path}")
    return 0


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    run_p = subparsers.add_parser("run", help="run runtime benchmarks")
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
