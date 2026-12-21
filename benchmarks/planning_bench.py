#!/usr/bin/env python3
"""Benchmark suite for verification.planning throughput, scaling, and allocations.

Usage:
    # 1. Run all scenarios and enforce CI-safe thresholds
    .venv/bin/python benchmarks/planning_bench.py run --assert-thresholds

    # 2. Save baseline and candidate JSON reports, then compare side by side
    .venv/bin/python benchmarks/planning_bench.py run --label base --out base.json
    .venv/bin/python benchmarks/planning_bench.py run --label cand --out cand.json
    .venv/bin/python benchmarks/planning_bench.py compare base.json cand.json

    # 3. Render a comparison chart (requires optional matplotlib)
    python3 benchmarks/planning_bench.py plot base.json cand.json --out bench.png
"""

from __future__ import annotations

import argparse
import gc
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
from contextlib import suppress
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final, Literal

_REPO_ROOT = Path(__file__).resolve().parent.parent
_SRC_ROOT = _REPO_ROOT / "src"
if str(_SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(_SRC_ROOT))

from discovery_net.verification.budget import Budget, BudgetExceeded, Limits  # noqa: E402
from discovery_net.verification.models import (  # noqa: E402
    Artifact,
    Checked,
    Claim,
    Definition,
    Observation,
    Proof,
    Ref,
    Source,
    VerificationContext,
)
from discovery_net.verification.planning import Plan, PlanningFailure  # noqa: E402

type ScenarioName = Literal[
    "chain_deep",
    "diamond_dag",
    "shared_blocked_chain",
    "scope_shared_names",
    "premises_chain",
    "header_nested_comments",
    "disconnected_context",
    "extend_rollback",
]
type _Workload = Callable[[], tuple[int, Callable[[], None]]]

SCENARIO_NAMES: Final[tuple[ScenarioName, ...]] = (
    "chain_deep",
    "diamond_dag",
    "shared_blocked_chain",
    "scope_shared_names",
    "premises_chain",
    "header_nested_comments",
    "disconnected_context",
    "extend_rollback",
)
_TC: Final[str] = "leanprover/lean4:v4.36.0"
_NS_PER_MS: Final[float] = 1_000_000.0
_MIB: Final[int] = 1_048_576
_MAX_RETAINED_BYTES: Final[int] = 8_192


@dataclass(frozen=True, slots=True)
class ScenarioSpec:
    """Default sizes and regression thresholds for a single planning benchmark."""

    size_small: int
    size_large: int
    max_median_ms: float
    max_scaling_ratio: float
    max_peak_bytes: int


_SPECS: Final[dict[ScenarioName, ScenarioSpec]] = {
    "chain_deep": ScenarioSpec(512, 1024, 250.0, 3.0, 12 * _MIB),
    "diamond_dag": ScenarioSpec(128, 256, 250.0, 3.0, 12 * _MIB),
    "shared_blocked_chain": ScenarioSpec(128, 256, 200.0, 3.0, 6 * _MIB),
    "scope_shared_names": ScenarioSpec(256, 512, 400.0, 3.0, 12 * _MIB),
    "premises_chain": ScenarioSpec(256, 512, 250.0, 3.0, 8 * _MIB),
    "header_nested_comments": ScenarioSpec(16_384, 32_768, 300.0, 3.0, 4 * _MIB),
    "disconnected_context": ScenarioSpec(512, 1024, 80.0, 1.7, 2 * _MIB),
    "extend_rollback": ScenarioSpec(256, 512, 120.0, 1.7, 2 * _MIB),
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
    """Self-describing JSON report for a complete planning benchmark run."""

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


def _budget(work: int = 50_000_000, mem: int = 256 * _MIB) -> Budget:
    return Budget(Limits(work=work, transient_bytes=mem, seconds=600.0))


def _checked(ref: Ref, premises: tuple[Ref, ...] = ()) -> Observation:
    return Observation(ref, Checked(b"i", b"t"), premises)


def _defn(name: str, deps: tuple[Ref, ...], path: str, content: bytes) -> Definition:
    return Definition(
        ref=Ref(name),
        toolchain=_TC,
        entrypoint=path,
        sources=(Source(path, content),),
        dependencies=deps,
    )


def _claim(name: str, deps: tuple[Ref, ...], path: str, content: bytes) -> Claim:
    return Claim(
        ref=Ref(name),
        toolchain=_TC,
        entrypoint=path,
        sources=(Source(path, content),),
        declaration="c",
        dependencies=deps,
    )


def _proof(
    name: str,
    deps: tuple[Ref, ...],
    assumps: tuple[Ref, ...],
    target: Ref | None,
    src: Source,
) -> Proof:
    return Proof(
        ref=Ref(name),
        toolchain=_TC,
        entrypoint=src.path,
        sources=(src,),
        declaration="p",
        dependencies=deps,
        assumptions=assumps,
        target=target,
    )


def _make_chain_deep(n: int) -> _Workload:
    nodes: list[Artifact] = []
    for i in range(n):
        deps = (Ref(f"d{i - 1}"),) if i > 0 else ()
        imp = f"import M_d{i - 1}\n".encode() if i > 0 else b""
        nodes.append(_defn(f"d{i}", deps, f"M_d{i}.lean", imp + b"def x := 1\n"))
    ctx = VerificationContext(tuple(nodes))
    root = Ref(f"d{n - 1}")

    def _run() -> tuple[int, Callable[[], None]]:
        b = _budget()
        start = time.perf_counter_ns()
        plan = Plan(ctx, budget=b)
        closure = plan.required_closure(frozenset({root}), budget=b)
        jobs = plan.extend(root, {}, budget=b)
        elapsed = time.perf_counter_ns() - start

        def _verify() -> None:
            if len(closure) != n or not isinstance(jobs, tuple) or len(jobs) != n:
                raise AssertionError(f"chain_deep invariant failed at n={n}")

        return elapsed, _verify

    return _run


def _make_diamond_dag(n: int) -> _Workload:
    nodes: list[Artifact] = [_defn("j0", (), "J0.lean", b"def x := 1\n")]
    for i in range(1, n + 1):
        prev = Ref(f"j{i - 1}")
        imp_p = f"import J{i - 1}\n".encode()
        nodes.append(_defn(f"l{i}", (prev,), f"L{i}.lean", imp_p + b"def l := 1\n"))
        nodes.append(_defn(f"r{i}", (prev,), f"R{i}.lean", imp_p + b"def r := 1\n"))
        imp_lr = f"import L{i}\nimport R{i}\n".encode()
        nodes.append(_defn(f"j{i}", (Ref(f"l{i}"), Ref(f"r{i}")), f"J{i}.lean", imp_lr))
    ctx = VerificationContext(tuple(nodes))
    root = Ref(f"j{n}")
    checked = {art.ref: _checked(art.ref) for art in nodes}

    def _run() -> tuple[int, Callable[[], None]]:
        b = _budget()
        start = time.perf_counter_ns()
        plan = Plan(ctx, budget=b)
        jobs = plan.extend(root, {}, budget=b)
        again = plan.extend(root, checked, budget=b)
        elapsed = time.perf_counter_ns() - start

        def _verify() -> None:
            if not isinstance(jobs, tuple) or len(jobs) != 3 * n + 1 or again != ():
                raise AssertionError(f"diamond_dag invariant failed at n={n}")

        return elapsed, _verify

    return _run


def _make_shared_blocked_chain(n: int) -> _Workload:
    missing = Ref("m_missing")
    nodes: list[Artifact] = [_defn("d0", (missing,), "M_d0.lean", b"import MissingMod\n")]
    for i in range(1, n):
        nodes.append(
            _defn(f"d{i}", (Ref(f"d{i - 1}"),), f"M_d{i}.lean", f"import M_d{i - 1}\n".encode())
        )
    tail = Ref(f"d{n - 1}")
    witnesses = [
        _proof(f"w{k}", (tail,), (), None, Source(f"W{k}.lean", f"import M_d{n - 1}\n".encode()))
        for k in range(n)
    ]
    ctx = VerificationContext((*nodes, *witnesses))

    def _run() -> tuple[int, Callable[[], None]]:
        b = _budget()
        expected = PlanningFailure(missing, "missing", "missing_input", ())
        start = time.perf_counter_ns()
        plan = Plan(ctx, budget=b)
        outcomes = [plan.extend(w.ref, {}, budget=b) for w in witnesses]
        elapsed = time.perf_counter_ns() - start

        def _verify() -> None:
            if any(item != expected for item in outcomes):
                raise AssertionError("shared_blocked_chain invariant failed")

        return elapsed, _verify

    return _run


def _build_scope_shared_ctx(n: int) -> tuple[VerificationContext, list[Ref]]:
    nodes: list[Artifact] = []
    targets: list[Ref] = []
    for i in range(n):
        deps = (Ref(f"d{i - 1}"),) if i > 0 else ()
        imp = f"import M_d{i - 1}\n".encode() if i > 0 else b""
        nodes.append(_defn(f"d{i}", deps, f"M_d{i}.lean", imp + b"def x := 1\n"))
        nodes.append(_defn(f"s{i}", (), f"M_d{i}.lean", b"def shadow := 1\n"))
    for i in range(7, n, 8):
        c_ref = Ref(f"c{i}")
        nodes.append(
            _claim(f"c{i}", (Ref("d0"),), "Main.lean", b"import M_d0\ndef c : Prop := True\n")
        )
        p = _proof(
            f"p{i}", (Ref(f"d{i}"),), (), c_ref, Source("Main.lean", f"import M_d{i}\n".encode())
        )
        nodes.append(p)
        targets.append(p.ref)
    return VerificationContext(tuple(nodes)), targets


def _make_scope_shared_names(n: int) -> _Workload:
    ctx, targets = _build_scope_shared_ctx(n)
    expected_total = (targets and (int(str(targets[-1])[1:]) + 1) + 2 * len(targets)) or 0

    def _run() -> tuple[int, Callable[[], None]]:
        b = _budget()
        obs: dict[Ref, Observation] = {}
        total_jobs = 0
        start = time.perf_counter_ns()
        plan = Plan(ctx, budget=b)
        for ref in targets:
            jobs = plan.extend(ref, obs, budget=b)
            if not isinstance(jobs, tuple):
                raise AssertionError(f"unexpected failure in scope_shared_names: {jobs}")
            total_jobs += len(jobs)
            for job in jobs:
                obs[job.artifact.ref] = _checked(job.artifact.ref, job.premises)
        elapsed = time.perf_counter_ns() - start

        def _verify() -> None:
            if total_jobs != expected_total:
                raise AssertionError(f"scope_shared_names emitted {total_jobs} != {expected_total}")

        return elapsed, _verify

    return _run


def _assert_dos_exceeded(plan: Plan, root: Ref, cause: str, budget: Budget) -> None:
    try:
        plan.extend(root, {}, budget=budget)
    except BudgetExceeded as err:
        if err.cause != cause:
            raise AssertionError(f"expected {cause}, got {err.cause}") from err
        return
    raise AssertionError(f"expected BudgetExceeded({cause!r}) on expanding premises")


def _verify_expanding_premises_dos() -> None:
    n = 256
    claims = [_claim(f"dc{i}", (), f"DC{i}.lean", b"def c : Prop := True\n") for i in range(n)]
    proofs = [
        _proof(
            f"dp{i}",
            (Ref(f"dp{i - 1}"),) if i > 0 else (),
            (Ref(f"dc{i}"),),
            None,
            Source(f"DP{i}.lean", b"theorem p : True := trivial\n"),
        )
        for i in range(n)
    ]
    plan = Plan(VerificationContext((*claims, *proofs)), budget=_budget())
    _assert_dos_exceeded(
        plan,
        proofs[-1].ref,
        "work",
        Budget(Limits(work=5_000, transient_bytes=64 * _MIB, seconds=30.0)),
    )
    _assert_dos_exceeded(
        plan,
        proofs[-1].ref,
        "transient_bytes",
        Budget(Limits(work=5_000_000, transient_bytes=120_000, seconds=30.0)),
    )


def _build_premises_chain_ctx(n: int) -> tuple[VerificationContext, Ref, int]:
    extra = (n - 1) // 16
    claims = [
        _claim(f"c{i}", (), f"C{i}.lean", b"def c : Prop := True\n") for i in range(16 + extra)
    ]
    proofs: list[Proof] = [
        _proof(
            "p0",
            (),
            tuple(Ref(f"c{i}") for i in range(16)),
            None,
            Source("P0.lean", b"theorem p : True := trivial\n"),
        )
    ]
    for i in range(1, n):
        assumps = (Ref(f"c{16 + i // 16 - 1}"),) if i % 16 == 0 else ()
        proofs.append(
            _proof(
                f"p{i}",
                (Ref(f"p{i - 1}"),),
                assumps,
                None,
                Source(f"P{i}.lean", f"import P{i - 1}\n".encode()),
            )
        )
    return VerificationContext((*claims, *proofs)), proofs[-1].ref, 16 + extra


def _make_premises_chain(n: int) -> _Workload:
    ctx, root, expected_prem = _build_premises_chain_ctx(n)

    def _run() -> tuple[int, Callable[[], None]]:
        b = _budget()
        start = time.perf_counter_ns()
        plan = Plan(ctx, budget=b)
        jobs = plan.extend(root, {}, budget=b)
        elapsed = time.perf_counter_ns() - start

        def _verify() -> None:
            if not isinstance(jobs, tuple) or len(jobs[-1].premises) != expected_prem:
                raise AssertionError("premises_chain count mismatch")
            by_ref = {j.artifact.ref: j for j in jobs}
            if n > 2 and by_ref[Ref("p1")].premises is not by_ref[Ref("p0")].premises:
                raise AssertionError("premises_chain expected identity reuse")

        return elapsed, _verify

    return _run


def _make_header_nested_comments(file_bytes: int) -> _Workload:
    files = 8
    depth = max(16, (file_bytes - 128) // 4)
    comment = (b"/-" * depth) + (b"-/" * depth) + b"\n"
    nodes: list[Artifact] = []
    for i in range(files):
        deps = (Ref(f"f{i - 1}"),) if i > 0 else ()
        imp = f"public import F{i - 1}\n".encode() if i > 0 else b"public import Init.Core\n"
        raw = b"module\n" + comment + imp + b"def x := 1\n"
        nodes.append(_defn(f"f{i}", deps, f"F{i}.lean", raw))
    ctx = VerificationContext(tuple(nodes))
    root = Ref(f"f{files - 1}")

    def _run() -> tuple[int, Callable[[], None]]:
        b = _budget()
        start = time.perf_counter_ns()
        plan = Plan(ctx, budget=b)
        jobs = plan.extend(root, {}, budget=b)
        elapsed = time.perf_counter_ns() - start

        def _verify() -> None:
            if not isinstance(jobs, tuple) or len(jobs) != files:
                raise AssertionError("header_nested_comments invariant failed")

        return elapsed, _verify

    return _run


def _make_disconnected_context(n: int) -> _Workload:
    pad = b"-- " + (b"x" * 60 + b"\n") * 64
    nodes: list[Artifact] = [_defn(f"bg{i}", (), f"BG{i}.lean", pad) for i in range(n)]
    roots: list[Ref] = []
    for g in range(16):
        for step in range(4):
            deps = (Ref(f"g{g}_{step - 1}"),) if step > 0 else ()
            imp = f"import G{g}_{step - 1}\n".encode() if step > 0 else b""
            nodes.append(_defn(f"g{g}_{step}", deps, f"G{g}_{step}.lean", imp + b"def a := 1\n"))
        roots.append(Ref(f"g{g}_3"))
    ctx = VerificationContext(tuple(nodes))

    def _run() -> tuple[int, Callable[[], None]]:
        b = _budget()
        plan = Plan(ctx, budget=b)
        start = time.perf_counter_ns()
        results = [plan.extend(r, {}, budget=b) for r in roots]
        elapsed = time.perf_counter_ns() - start

        def _verify() -> None:
            if any(not isinstance(item, tuple) or len(item) != 4 for item in results):
                raise AssertionError("disconnected_context invariant failed")

        return elapsed, _verify

    return _run


@dataclass(frozen=True, slots=True)
class _RollbackFixture:
    ctx: VerificationContext
    tail: Ref
    bad_struct: tuple[Proof, ...]
    bad_budget: tuple[Proof, ...]
    base_checked: dict[Ref, Observation]


def _build_rollback_fixture(n: int) -> _RollbackFixture:
    base = [
        _defn(
            f"b{i}",
            (Ref(f"b{i - 1}"),) if i > 0 else (),
            f"B{i}.lean",
            (f"import B{i - 1}\n".encode() if i > 0 else b"") + b"def x := 1\n",
        )
        for i in range(n)
    ]
    tail = Ref(f"b{n - 1}")
    bad_s = tuple(
        _proof(f"bs{k}", (tail,), (), None, Source("B0.lean", b"def dup := 1\n")) for k in range(32)
    )
    bad_b = tuple(
        _proof(f"bb{k}", (tail,), (), None, Source(f"BB{k}.lean", b"def ok := 1\n"))
        for k in range(32)
    )
    return _RollbackFixture(
        ctx=VerificationContext((*base, *bad_s, *bad_b)),
        tail=tail,
        bad_struct=bad_s,
        bad_budget=bad_b,
        base_checked={art.ref: _checked(art.ref) for art in base},
    )


def _run_rollback_batch(
    plan: Plan,
    fx: _RollbackFixture,
    budget: Budget,
) -> tuple[Sequence[object], int]:
    struct_fails = [plan.extend(w.ref, fx.base_checked, budget=budget) for w in fx.bad_struct]
    exceeded = 0
    for w in fx.bad_budget:
        tight = Budget(Limits(work=2, transient_bytes=_MIB, seconds=10.0))
        try:
            plan.extend(w.ref, fx.base_checked, budget=tight)
        except BudgetExceeded:
            exceeded += 1
    return struct_fails, exceeded


def _verify_rollbacks(
    plan: Plan,
    fx: _RollbackFixture,
    struct_fails: Sequence[object],
    exceeded: int,
    budget: Budget,
) -> None:
    if exceeded != 32:
        raise AssertionError(f"expected 32 BudgetExceeded, got {exceeded}")
    for w, res in zip(fx.bad_struct, struct_fails, strict=True):
        if res != PlanningFailure(w.ref, "invalid", "module_collision", ()):
            raise AssertionError(f"unexpected rollback result: {res}")
    if plan.extend(fx.tail, fx.base_checked, budget=budget) != ():
        raise AssertionError("committed base corrupted after rollbacks")


def _make_extend_rollback(n: int) -> _Workload:
    fx = _build_rollback_fixture(n)

    def _run() -> tuple[int, Callable[[], None]]:
        b = _budget()
        plan = Plan(fx.ctx, budget=b)
        init_jobs = plan.extend(fx.tail, {}, budget=b)
        if not isinstance(init_jobs, tuple) or len(init_jobs) != n:
            raise AssertionError("extend_rollback base setup failed")
        start = time.perf_counter_ns()
        struct_fails, exceeded = _run_rollback_batch(plan, fx, b)
        elapsed = time.perf_counter_ns() - start
        return elapsed, lambda: _verify_rollbacks(plan, fx, struct_fails, exceeded, b)

    return _run


_BUILDERS: Final[dict[ScenarioName, Callable[[int], _Workload]]] = {
    "chain_deep": _make_chain_deep,
    "diamond_dag": _make_diamond_dag,
    "shared_blocked_chain": _make_shared_blocked_chain,
    "scope_shared_names": _make_scope_shared_names,
    "premises_chain": _make_premises_chain,
    "header_nested_comments": _make_header_nested_comments,
    "disconnected_context": _make_disconnected_context,
    "extend_rollback": _make_extend_rollback,
}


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
    workload = _BUILDERS[scenario](size)
    _elapsed, verify = workload()
    verify()
    gc.collect()
    tracemalloc.start()
    try:
        gc.collect()
        baseline, _ = tracemalloc.get_traced_memory()
        tracemalloc.reset_peak()
        peak_delta = _run_alloc_once(scenario, size, workload, baseline)
        gc.collect()
        current, _ = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    return max(0, peak_delta), max(0, current - baseline)


def _run_alloc_once(
    scenario: ScenarioName,
    size: int,
    workload: _Workload,
    baseline: int,
) -> int:
    if scenario == "disconnected_context":
        return _measure_disconnected_alloc(size)
    if scenario == "extend_rollback":
        return _measure_rollback_alloc(size)
    _elapsed, verify = workload()
    verify()
    _, peak = tracemalloc.get_traced_memory()
    return peak - baseline


def _measure_disconnected_alloc(n: int) -> int:
    pad = b"-- " + (b"x" * 60 + b"\n") * 64
    nodes: list[Artifact] = [_defn(f"bg{i}", (), f"BG{i}.lean", pad) for i in range(n)]
    roots: list[Ref] = []
    for g in range(16):
        for step in range(4):
            deps = (Ref(f"g{g}_{step - 1}"),) if step > 0 else ()
            imp = f"import G{g}_{step - 1}\n".encode() if step > 0 else b""
            nodes.append(_defn(f"g{g}_{step}", deps, f"G{g}_{step}.lean", imp + b"def a := 1\n"))
        roots.append(Ref(f"g{g}_3"))
    b = _budget()
    plan = Plan(VerificationContext(tuple(nodes)), budget=b)
    before, _ = tracemalloc.get_traced_memory()
    tracemalloc.reset_peak()
    for root in roots:
        plan.extend(root, {}, budget=b)
    _, peak = tracemalloc.get_traced_memory()
    return peak - before


def _measure_rollback_alloc(n: int) -> int:
    fx = _build_rollback_fixture(n)
    b = _budget()
    plan = Plan(fx.ctx, budget=b)
    plan.extend(fx.tail, {}, budget=b)
    before, _ = tracemalloc.get_traced_memory()
    tracemalloc.reset_peak()
    for w in fx.bad_struct:
        plan.extend(w.ref, fx.base_checked, budget=b)
    for w in fx.bad_budget:
        with suppress(BudgetExceeded):
            plan.extend(
                w.ref,
                fx.base_checked,
                budget=Budget(Limits(work=2, transient_bytes=_MIB, seconds=10.0)),
            )
    _, peak = tracemalloc.get_traced_memory()
    return peak - before


def _scaled_sizes(spec: ScenarioSpec, scale: float) -> tuple[int, int]:
    small = max(16, round(spec.size_small * scale))
    large = max(32, round(spec.size_large * scale))
    return small, large


def _run_scenario(scenario: ScenarioName, settings: RunSettings) -> ScenarioResult:
    spec = _SPECS[scenario]
    size_small, size_large = _scaled_sizes(spec, settings.scale)
    builder = _BUILDERS[scenario]
    small_samples = _measure_samples(builder(size_small), settings.trials, settings.warmup)
    large_samples = _measure_samples(builder(size_large), settings.trials, settings.warmup)
    if scenario == "premises_chain":
        _verify_expanding_premises_dos()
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
        f"=== verification.planning Benchmark [{report.label}] ===\n"
        f"Git: {report.git_branch}@{report.git_sha}{dirty_tag} | "
        f"Python {report.python_version} | {report.platform_info} | "
        f"CPUs: {report.cpu_count}\n"
        f"Scale: {report.scale:.2f} | Trials: {report.measured_trials} "
        f"(+{report.warmup_trials} warmup) | Time: {report.timestamp_utc}\n",
        flush=True,
    )
    print(
        f"{'Scenario':<23} | {'N -> 2N':<13} | {'Small ms':>8} | {'2N Med ms':>9} | "
        f"{'2N/N':>5} | {'Peak KiB':>9} | {'Ret B':>7}",
        flush=True,
    )
    print("-" * 92, flush=True)


def _print_row(result: ScenarioResult) -> None:
    sizes = f"{result.size_small}->{result.size_large}"
    peak_kib = result.peak_alloc_bytes / 1024.0
    print(
        f"{result.scenario:<23} | {sizes:<13} | {result.small_median_ms:>8.2f} | "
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
    if args.scale <= 0.0 or args.trials <= 0 or args.warmup < 0:
        raise ValueError("scale and trials must be positive; warmup must be non-negative")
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
    """Executes selected planning scenarios, prints results, and optionally saves JSON."""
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


def _load_json(path: Path) -> dict[str, Any]:
    data: Any = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"invalid benchmark JSON in {path}")
    return data


def _format_delta(base_ms: float, cand_ms: float) -> str:
    if base_ms <= 0.0:
        return "n/a"
    return f"{((cand_ms - base_ms) / base_ms) * 100.0:+6.1f}%"


def _print_compare_row(
    name: str,
    b_item: dict[str, Any] | None,
    c_item: dict[str, Any] | None,
) -> None:
    if b_item is None or c_item is None:
        b_col = f"{float(b_item['median_ms']):>9.2f}" if b_item is not None else "  missing"
        c_col = f"{float(c_item['median_ms']):>9.2f}" if c_item is not None else "  missing"
        print(f"{name:<23} | {b_col} | {c_col} | {'n/a':>8} | {'n/a':>6} | {'n/a':>9}")
        return
    b_ms = float(b_item["median_ms"])
    c_ms = float(c_item["median_ms"])
    ratio = float(c_item["scaling_ratio"])
    peak_kib = int(c_item["peak_alloc_bytes"]) / 1024.0
    print(
        f"{name:<23} | {b_ms:>9.2f} | {c_ms:>9.2f} | "
        f"{_format_delta(b_ms, c_ms):>8} | {ratio:>5.2f}x | {peak_kib:>9.1f}"
    )


def compare_reports(args: argparse.Namespace) -> int:
    """Compares two saved planning benchmark JSON reports side by side."""
    base = _load_json(Path(args.baseline))
    cand = _load_json(Path(args.candidate))
    base_map = {str(item["scenario"]): item for item in base["results"]}
    cand_map = {str(item["scenario"]): item for item in cand["results"]}
    ordered = [name for name in SCENARIO_NAMES if name in base_map or name in cand_map]
    print(f"=== Compare: {base['label']} -> {cand['label']} ===\n")
    print(
        f"{'Scenario':<23} | {'Base ms':>9} | {'Cand ms':>9} | "
        f"{'Delta':>8} | {'2N/N':>6} | {'Peak KiB':>9}"
    )
    print("-" * 79)
    for name in ordered:
        _print_compare_row(name, base_map.get(name), cand_map.get(name))
    return 0


def _load_matplotlib() -> Any:
    try:
        import matplotlib  # type: ignore[import-not-found]

        matplotlib.use("Agg")
        import matplotlib.pyplot as plt  # type: ignore[import-not-found]
    except ImportError as err:
        print("matplotlib is required for plotting.", file=sys.stderr)
        raise SystemExit(1) from err
    return plt


# lint-reason: optional matplotlib Axes dependency is untyped
def _plot_bar_panel(
    ax: Any,
    runs: Sequence[dict[str, Any]],
    scenarios: Sequence[str],
    metric_key: str,
) -> None:
    palette = ("#0072B2", "#D55E00", "#009E73", "#CC79A7", "#E69F00")
    width = 0.8 / max(1, len(runs))
    for idx, run in enumerate(runs):
        by_name = {str(item["scenario"]): item for item in run["results"]}
        xs = [pos + (idx - (len(runs) - 1) / 2.0) * width for pos in range(len(scenarios))]
        ys = [float(by_name[name][metric_key]) for name in scenarios]
        ax.bar(xs, ys, width=width, color=palette[idx % len(palette)], label=str(run["label"]))
    ax.set_xticks(range(len(scenarios)))
    ax.set_xticklabels(scenarios, rotation=30, ha="right")
    ax.grid(True, axis="y", linestyle=":", alpha=0.6)
    ax.legend(frameon=True, fontsize=8.5)


def plot_reports(args: argparse.Namespace) -> int:
    """Renders latency and 2N/N scaling comparison bars from saved JSON reports."""
    plt = _load_matplotlib()
    runs = [_load_json(Path(path)) for path in args.inputs]
    common = [
        name
        for name in SCENARIO_NAMES
        if all(any(item["scenario"] == name for item in run["results"]) for run in runs)
    ]
    if not common:
        raise ValueError("no common scenarios across input JSON reports")
    fig, (ax_ms, ax_ratio) = plt.subplots(1, 2, figsize=(13.5, 5.2), dpi=160)
    _plot_bar_panel(ax_ms, runs, common, "median_ms")
    ax_ms.set_title("2N Median Latency (ms, lower is better)")
    ax_ms.set_ylabel("ms")
    _plot_bar_panel(ax_ratio, runs, common, "scaling_ratio")
    ax_ratio.set_title("2N / N Scaling Ratio (lower is better)")
    ax_ratio.set_ylabel("ratio")
    fig.suptitle("verification.planning Benchmark Comparison", fontweight="bold")
    fig.tight_layout()
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_path)
    print(f"Saved plot to {out_path}")
    return 0


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    run_p = subparsers.add_parser("run", help="run planning benchmarks")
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
