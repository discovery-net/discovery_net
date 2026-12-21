#!/usr/bin/env python3
"""Microbenchmark suite for verification.evaluation latency, scaling, and memory.

Usage:
    # 1. Run all scenarios and enforce CI-safe thresholds
    .venv/bin/python benchmarks/evaluation_bench.py run --assert-thresholds

    # 2. Save baseline and candidate JSON reports, then compare side by side
    .venv/bin/python benchmarks/evaluation_bench.py run --label main --out base.json
    .venv/bin/python benchmarks/evaluation_bench.py run --label cand --out cand.json
    .venv/bin/python benchmarks/evaluation_bench.py compare base.json cand.json

    # 3. Render a comparison chart (requires optional matplotlib)
    python3 benchmarks/evaluation_bench.py plot base.json cand.json --out bench.png
"""

from __future__ import annotations

import argparse
import gc
import itertools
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
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final, Literal

_REPO_ROOT = Path(__file__).resolve().parent.parent
_SRC_ROOT = _REPO_ROOT / "src"
if str(_SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(_SRC_ROOT))

from discovery_net.verification.budget import Budget, BudgetExceeded, Limits  # noqa: E402
from discovery_net.verification.evaluation import (  # noqa: E402
    AssessmentStatus,
    DerivationStatus,
    assess,
    check_derivation,
)
from discovery_net.verification.models import (  # noqa: E402
    Artifact,
    Checked,
    Claim,
    Derivation,
    Discharge,
    Observation,
    Proof,
    Ref,
    Refutation,
    Source,
    VerificationContext,
    VerificationRequest,
)

type ScenarioName = Literal[
    "neg_chain_alternating",
    "pos_closure_chain",
    "diamond_and_or",
    "wide_fan_in_conflict",
    "derivation_shared_dag",
    "cycle_oscillation",
    "budget_abort_sweep",
    "disconnected_obs",
]
type _CallableTrial = Callable[[], None]
type _FixtureBuilder = Callable[[int], _CallableTrial]

SCENARIO_NAMES: Final[tuple[ScenarioName, ...]] = (
    "neg_chain_alternating",
    "pos_closure_chain",
    "diamond_and_or",
    "wide_fan_in_conflict",
    "derivation_shared_dag",
    "cycle_oscillation",
    "budget_abort_sweep",
    "disconnected_obs",
)

_PIN: Final[str] = "leanprover/lean4:v4.36.0"
_SRC: Final[tuple[Source, ...]] = (Source("Main.lean", b"theorem ok : True := trivial\n"),)
_OK: Final[Checked] = Checked(b"inst-1", b"type-1")
_NS_PER_MS: Final[float] = 1_000_000.0
_MAX_RETAINED_BYTES: Final[int] = 16_384
_MAX_MEDIAN_MS: Final[dict[ScenarioName, float]] = {
    "neg_chain_alternating": 250.0,
    "pos_closure_chain": 100.0,
    "diamond_and_or": 150.0,
    "wide_fan_in_conflict": 100.0,
    "derivation_shared_dag": 150.0,
    "cycle_oscillation": 150.0,
    "budget_abort_sweep": 100.0,
    "disconnected_obs": 200.0,
}
_MAX_SCALING_RATIO: Final[dict[ScenarioName, float]] = {
    "neg_chain_alternating": 6.5,
    "pos_closure_chain": 3.8,
    "diamond_and_or": 3.8,
    "wide_fan_in_conflict": 3.8,
    "derivation_shared_dag": 3.8,
    "cycle_oscillation": 3.8,
    "budget_abort_sweep": 4.5,
    "disconnected_obs": 3.8,
}


@dataclass(frozen=True, slots=True)
class RunSettings:
    """Validated parameters for a single evaluation benchmark invocation."""

    label: str
    out: Path | None
    size: int
    trials: int
    warmup: int
    scenarios: tuple[ScenarioName, ...]
    assert_thresholds: bool


@dataclass(frozen=True, slots=True)
class ScenarioResult:
    """Measured latency, scaling ratio, and memory statistics for one scenario."""

    scenario: ScenarioName
    size: int
    trials: int
    median_ms: float
    p25_ms: float
    p75_ms: float
    min_ms: float
    max_ms: float
    median_2n_ms: float
    scaling_ratio: float
    peak_alloc_bytes: int
    retained_alloc_bytes: int


@dataclass(frozen=True, slots=True)
class BenchmarkReport:
    """Self-describing JSON report for a complete evaluation benchmark run."""

    schema_version: int
    label: str
    timestamp_utc: str
    git_sha: str
    git_branch: str
    git_dirty: bool
    python_version: str
    platform_info: str
    cpu_count: int | None
    size_requested: int
    warmup_trials: int
    measured_trials: int
    results: list[ScenarioResult]


def _claim(name: str) -> Claim:
    return Claim(
        ref=Ref(name), toolchain=_PIN, entrypoint="Main.lean", sources=_SRC, declaration=f"C.{name}"
    )


def _proof(name: str, target: str | None, assumptions: tuple[str, ...] = ()) -> Proof:
    return Proof(
        ref=Ref(name),
        toolchain=_PIN,
        entrypoint="Main.lean",
        sources=_SRC,
        declaration=f"P.{name}",
        assumptions=tuple(Ref(a) for a in assumptions),
        target=None if target is None else Ref(target),
    )


def _refut(name: str, target: str, assumptions: tuple[str, ...] = ()) -> Refutation:
    return Refutation(
        ref=Ref(name),
        toolchain=_PIN,
        entrypoint="Main.lean",
        sources=_SRC,
        declaration=f"R.{name}",
        target=Ref(target),
        assumptions=tuple(Ref(a) for a in assumptions),
    )


def _fresh_budget(work: int = 50_000_000, transient_bytes: int = 64_000_000) -> Budget:
    return Budget(Limits(work=work, transient_bytes=transient_bytes, seconds=60.0))


def _build_neg_chain_alternating(size: int) -> _CallableTrial:
    arts: list[Artifact] = []
    obs: dict[Ref, Observation] = {}
    for idx in range(size):
        c = _claim(f"X{idx}")
        p = _proof(f"p{idx}", f"X{idx}")
        arts.extend((c, p))
        obs[c.ref] = Observation(c.ref, _OK, ())
        obs[p.ref] = Observation(p.ref, _OK, ())
        if idx > 0:
            r = _refut(f"r{idx}", f"X{idx}", (f"X{idx - 1}",))
            arts.append(r)
            obs[r.ref] = Observation(r.ref, _OK, r.assumptions)
    req = VerificationRequest(context=VerificationContext(tuple(arts)), root=Ref(f"X{size - 1}"))
    expected = AssessmentStatus.VERIFIED if (size - 1) % 2 == 0 else AssessmentStatus.FAILED

    def _run() -> None:
        res = assess(req, obs, budget=_fresh_budget())
        if res.status is not expected:
            raise AssertionError(f"neg_chain_alternating expected {expected}, got {res.status}")

    return _run


def _build_pos_closure_chain(size: int) -> _CallableTrial:
    arts: list[Artifact] = []
    obs: dict[Ref, Observation] = {}
    for idx in range(size):
        c = _claim(f"C{idx}")
        prems = () if idx == 0 else (f"C{idx - 1}",)
        p = _proof(f"p{idx}", f"C{idx}", prems)
        arts.extend((c, p))
        obs[c.ref] = Observation(c.ref, _OK, ())
        obs[p.ref] = Observation(p.ref, _OK, p.assumptions)
    req = VerificationRequest(context=VerificationContext(tuple(arts)), root=Ref(f"C{size - 1}"))

    def _run() -> None:
        res = assess(req, obs, budget=_fresh_budget())
        if res.status is not AssessmentStatus.VERIFIED:
            raise AssertionError(f"pos_closure_chain expected VERIFIED, got {res.status}")

    return _run


def _build_diamond_graph(
    size: int,
) -> tuple[VerificationRequest, dict[Ref, Observation], Derivation]:
    top, p_top = _claim("TOP"), _proof("pTOP", "TOP", ("L0", "R0"))
    base, p_base = _claim("BASE"), _proof("pBASE", "BASE")
    arts: list[Artifact] = [top, p_top, base, p_base]
    obs: dict[Ref, Observation] = {
        top.ref: Observation(top.ref, _OK, ()),
        p_top.ref: Observation(p_top.ref, _OK, p_top.assumptions),
        base.ref: Observation(base.ref, _OK, ()),
        p_base.ref: Observation(p_base.ref, _OK, ()),
    }
    discharges: list[Discharge] = [
        Discharge(p_top.ref, Ref("L0"), Ref("pL0")),
        Discharge(p_top.ref, Ref("R0"), Ref("pR0")),
    ]
    for lvl in range(size):
        cl_l, cl_r = _claim(f"L{lvl}"), _claim(f"R{lvl}")
        prems = ("BASE",) if lvl == size - 1 else (f"L{lvl + 1}", f"R{lvl + 1}")
        pl, pr = _proof(f"pL{lvl}", f"L{lvl}", prems), _proof(f"pR{lvl}", f"R{lvl}", prems)
        arts.extend((cl_l, cl_r, pl, pr))
        obs[cl_l.ref] = Observation(cl_l.ref, _OK, ())
        obs[cl_r.ref] = Observation(cl_r.ref, _OK, ())
        obs[pl.ref] = Observation(pl.ref, _OK, pl.assumptions)
        obs[pr.ref] = Observation(pr.ref, _OK, pr.assumptions)
        targets = (
            ((Ref("BASE"), Ref("pBASE")),)
            if lvl == size - 1
            else (
                (Ref(f"L{lvl + 1}"), Ref(f"pL{lvl + 1}")),
                (Ref(f"R{lvl + 1}"), Ref(f"pR{lvl + 1}")),
            )
        )
        for witness, (prem, child) in itertools.product((pl, pr), targets):
            discharges.append(Discharge(witness.ref, prem, child))
    req = VerificationRequest(context=VerificationContext(tuple(arts)), root=top.ref)
    return req, obs, Derivation(p_top.ref, tuple(discharges))


def _build_diamond_and_or(size: int) -> _CallableTrial:
    req, obs, _ = _build_diamond_graph(size)

    def _run() -> None:
        res = assess(req, obs, budget=_fresh_budget())
        if res.status is not AssessmentStatus.VERIFIED:
            raise AssertionError(f"diamond_and_or expected VERIFIED, got {res.status}")

    return _run


def _build_derivation_shared_dag(size: int) -> _CallableTrial:
    req, obs, deriv = _build_diamond_graph(size)

    def _run() -> None:
        res = check_derivation(req, deriv, obs, budget=_fresh_budget())
        if res.status is not DerivationStatus.CLOSED:
            raise AssertionError(f"derivation_shared_dag expected CLOSED, got {res.status}")

    return _run


def _build_wide_fan_in_conflict(size: int) -> _CallableTrial:
    target = _claim("C")
    arts: list[Artifact] = [target]
    obs: dict[Ref, Observation] = {target.ref: Observation(target.ref, _OK, ())}
    for idx in range(size):
        a = _claim(f"A{idx}")
        pa = _proof(f"pA{idx}", f"A{idx}")
        pc = _proof(f"pC{idx}", "C", (f"A{idx}",))
        arts.extend((a, pa, pc))
        obs[a.ref] = Observation(a.ref, _OK, ())
        obs[pa.ref] = Observation(pa.ref, _OK, ())
        obs[pc.ref] = Observation(pc.ref, _OK, pc.assumptions)
    rc = _refut("rC", "C", (f"A{size - 1}",))
    arts.append(rc)
    obs[rc.ref] = Observation(rc.ref, _OK, rc.assumptions)
    req = VerificationRequest(context=VerificationContext(tuple(arts)), root=target.ref)

    def _run() -> None:
        res = assess(req, obs, budget=_fresh_budget())
        if res.status is not AssessmentStatus.FAILED or res.conflicts != (target.ref,):
            raise AssertionError(f"wide_fan_in_conflict unexpected result: {res}")

    return _run


def _build_cycle_oscillation(size: int) -> _CallableTrial:
    arts: list[Artifact] = []
    obs: dict[Ref, Observation] = {}
    a_names: list[str] = []
    for idx in range(size):
        a, b = _claim(f"A{idx}"), _claim(f"B{idx}")
        pa, pb = _proof(f"pA{idx}", f"A{idx}"), _proof(f"pB{idx}", f"B{idx}")
        ra = _refut(f"rA{idx}", f"A{idx}", (f"B{idx}",))
        rb = _refut(f"rB{idx}", f"B{idx}", (f"A{idx}",))
        arts.extend((a, b, pa, pb, ra, rb))
        obs[a.ref] = Observation(a.ref, _OK, ())
        obs[b.ref] = Observation(b.ref, _OK, ())
        obs[pa.ref] = Observation(pa.ref, _OK, ())
        obs[pb.ref] = Observation(pb.ref, _OK, ())
        obs[ra.ref] = Observation(ra.ref, _OK, ra.assumptions)
        obs[rb.ref] = Observation(rb.ref, _OK, rb.assumptions)
        a_names.append(f"A{idx}")
    w = _proof("W", None, tuple(a_names))
    arts.append(w)
    obs[w.ref] = Observation(w.ref, _OK, w.assumptions)
    req = VerificationRequest(context=VerificationContext(tuple(arts)), root=w.ref)

    def _run() -> None:
        res = assess(req, obs, budget=_fresh_budget())
        if res.status is not AssessmentStatus.CONDITIONAL or len(res.open_premises) != size:
            raise AssertionError(f"cycle_oscillation unexpected result: {res}")

    return _run


def _build_budget_abort_sweep(size: int) -> _CallableTrial:
    arts: list[Artifact] = []
    obs: dict[Ref, Observation] = {}
    for idx in range(size):
        c = _claim(f"C{idx}")
        prems = () if idx == 0 else (f"C{idx - 1}",)
        p = _proof(f"p{idx}", f"C{idx}", prems)
        arts.extend((c, p))
        obs[c.ref] = Observation(c.ref, _OK, ())
        obs[p.ref] = Observation(p.ref, _OK, p.assumptions)
    req = VerificationRequest(context=VerificationContext(tuple(arts)), root=Ref(f"C{size - 1}"))
    cut_work = max(2, size * 4)

    def _run() -> None:
        budget = _fresh_budget(work=cut_work, transient_bytes=64_000_000)
        try:
            assess(req, obs, budget=budget)
        except BudgetExceeded as err:
            if err.cause != "work":
                raise AssertionError(f"expected work abort, got {err.cause}") from err
            with budget.reserve(64_000_000):
                pass
            return
        raise AssertionError("expected BudgetExceeded on tight work cut-point")

    return _run


def _build_disconnected_obs(size: int) -> _CallableTrial:
    root_c = _claim("ROOT")
    root_p = _proof("pROOT", "ROOT")
    arts: list[Artifact] = [root_c, root_p]
    obs: dict[Ref, Observation] = {
        root_c.ref: Observation(root_c.ref, _OK, ()),
        root_p.ref: Observation(root_p.ref, _OK, ()),
    }
    for idx in range(size * 8):
        dc = _claim(f"D{idx}")
        arts.append(dc)
        obs[dc.ref] = Observation(dc.ref, _OK, ())
    for idx in range(size * 4):
        ext = Ref(f"EXT{idx}")
        obs[ext] = Observation(ext, _OK, (Ref("OUTSIDE_PREM"),))
    req = VerificationRequest(context=VerificationContext(tuple(arts)), root=root_c.ref)

    def _run() -> None:
        res = assess(req, obs, budget=_fresh_budget())
        if res.status is not AssessmentStatus.VERIFIED or res.conflicts != ():
            raise AssertionError(f"disconnected_obs unexpected result: {res}")

    return _run


_BUILDERS: Final[dict[ScenarioName, _FixtureBuilder]] = {
    "neg_chain_alternating": _build_neg_chain_alternating,
    "pos_closure_chain": _build_pos_closure_chain,
    "diamond_and_or": _build_diamond_and_or,
    "wide_fan_in_conflict": _build_wide_fan_in_conflict,
    "derivation_shared_dag": _build_derivation_shared_dag,
    "cycle_oscillation": _build_cycle_oscillation,
    "budget_abort_sweep": _build_budget_abort_sweep,
    "disconnected_obs": _build_disconnected_obs,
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
    lower, upper = math.floor(pos), math.ceil(pos)
    if lower == upper:
        return sorted_values[lower]
    weight = pos - lower
    return sorted_values[lower] * (1.0 - weight) + sorted_values[upper] * weight


def _measure_trial_ms(fn: _CallableTrial, warmup: int, trials: int) -> list[float]:
    samples: list[float] = []
    gc_was_enabled = gc.isenabled()
    gc.collect()
    gc.disable()
    try:
        for _ in range(warmup):
            fn()
        for _ in range(trials):
            start = time.perf_counter_ns()
            fn()
            samples.append((time.perf_counter_ns() - start) / _NS_PER_MS)
    finally:
        if gc_was_enabled:
            gc.enable()
    return sorted(samples)


def _measure_allocations(fn: _CallableTrial) -> tuple[int, int]:
    fn()
    gc.collect()
    tracemalloc.start()
    try:
        gc.collect()
        baseline, _ = tracemalloc.get_traced_memory()
        tracemalloc.reset_peak()
        fn()
        gc.collect()
        current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    return max(0, peak - baseline), max(0, current - baseline)


def _run_scenario(scenario: ScenarioName, run_settings: RunSettings) -> ScenarioResult:
    builder = _BUILDERS[scenario]
    fn_n = builder(run_settings.size)
    fn_2n = builder(run_settings.size * 2)
    samples_n = _measure_trial_ms(fn_n, run_settings.warmup, run_settings.trials)
    samples_2n = _measure_trial_ms(fn_2n, run_settings.warmup, run_settings.trials)
    peak_bytes, retained_bytes = _measure_allocations(fn_n)
    med_n = statistics.median(samples_n)
    med_2n = statistics.median(samples_2n)
    ratio = med_2n / med_n if med_n > 0.0 else 0.0
    return ScenarioResult(
        scenario=scenario,
        size=run_settings.size,
        trials=len(samples_n),
        median_ms=round(med_n, 3),
        p25_ms=round(_percentile(samples_n, 0.25), 3),
        p75_ms=round(_percentile(samples_n, 0.75), 3),
        min_ms=round(samples_n[0], 3),
        max_ms=round(samples_n[-1], 3),
        median_2n_ms=round(med_2n, 3),
        scaling_ratio=round(ratio, 2),
        peak_alloc_bytes=peak_bytes,
        retained_alloc_bytes=retained_bytes,
    )


def _result_to_dict(result: ScenarioResult) -> dict[str, object]:
    return {
        "scenario": result.scenario,
        "size": result.size,
        "trials": result.trials,
        "median_ms": result.median_ms,
        "p25_ms": result.p25_ms,
        "p75_ms": result.p75_ms,
        "min_ms": result.min_ms,
        "max_ms": result.max_ms,
        "median_2n_ms": result.median_2n_ms,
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
        "size_requested": report.size_requested,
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
        f"=== verification.evaluation Benchmark [{report.label}] ===\n"
        f"Git: {report.git_branch}@{report.git_sha}{dirty_tag} | "
        f"Python {report.python_version} | {report.platform_info} | "
        f"CPUs: {report.cpu_count}\n"
        f"Size: N={report.size_requested} (2N={report.size_requested * 2}) | "
        f"Trials: {report.measured_trials} (+{report.warmup_trials} warmup) | "
        f"Time: {report.timestamp_utc}\n",
        flush=True,
    )
    print(
        f"{'Scenario':<22} | {'Median ms':>9} | {'IQR [p25, p75]':<19} | "
        f"{'2N ms':>8} | {'2N/N':>6} | {'Peak B':>10} | {'Retained B':>10}",
        flush=True,
    )
    print("-" * 102, flush=True)


def _print_row(result: ScenarioResult) -> None:
    iqr = f"[{result.p25_ms:>7.3f}, {result.p75_ms:>7.3f}]"
    print(
        f"{result.scenario:<22} | {result.median_ms:>9.3f} | {iqr:<19} | "
        f"{result.median_2n_ms:>8.3f} | {result.scaling_ratio:>5.2f}x | "
        f"{result.peak_alloc_bytes:>10,d} | {result.retained_alloc_bytes:>10,d}",
        flush=True,
    )


def _check_thresholds(results: Sequence[ScenarioResult]) -> list[str]:
    failures: list[str] = []
    for item in results:
        max_ms = _MAX_MEDIAN_MS[item.scenario]
        max_ratio = _MAX_SCALING_RATIO[item.scenario]
        if item.median_ms > max_ms:
            failures.append(f"{item.scenario}: median {item.median_ms:.3f} ms > {max_ms} ms")
        if item.scaling_ratio > max_ratio:
            failures.append(f"{item.scenario}: scaling {item.scaling_ratio:.2f}x > {max_ratio}x")
        if item.retained_alloc_bytes > _MAX_RETAINED_BYTES:
            failures.append(
                f"{item.scenario}: retained {item.retained_alloc_bytes} B > {_MAX_RETAINED_BYTES} B"
            )
    return failures


def _build_settings(args: argparse.Namespace, sha: str, branch: str) -> RunSettings:
    if args.size < 2 or args.trials <= 0 or args.warmup < 0:
        raise ValueError("size must be >= 2, trials positive, and warmup non-negative")
    selected: tuple[ScenarioName, ...] = tuple(args.scenarios) if args.scenarios else SCENARIO_NAMES
    return RunSettings(
        label=args.label or f"{branch}@{sha}",
        out=Path(args.out) if args.out else None,
        size=args.size,
        trials=args.trials,
        warmup=args.warmup,
        scenarios=selected,
        assert_thresholds=args.assert_thresholds,
    )


def _enforce_thresholds(results: Sequence[ScenarioResult]) -> int:
    failures = _check_thresholds(results)
    if not failures:
        return 0
    print("\nThreshold assertion failed:", file=sys.stderr)
    for message in failures:
        print(f"  - {message}", file=sys.stderr)
    return 1


def run_benchmark(args: argparse.Namespace) -> int:
    """Execute selected evaluation scenarios, print results, and optionally save JSON."""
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
        size_requested=run_settings.size,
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
        return _enforce_thresholds(report.results)
    return 0


def _load_json(path: Path) -> dict[str, Any]:
    data: Any = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"invalid benchmark JSON in {path}")
    return data


def _format_delta(base_ms: float, cand_ms: float) -> str:
    if base_ms <= 0.0:
        return "n/a"
    pct = ((cand_ms - base_ms) / base_ms) * 100.0
    return f"{pct:+6.1f}%"


def _print_compare_row(
    name: str,
    b_item: dict[str, Any] | None,
    c_item: dict[str, Any] | None,
) -> None:
    if b_item is None or c_item is None:
        b_col = f"{float(b_item['median_ms']):>9.3f}" if b_item is not None else "  missing"
        c_col = f"{float(c_item['median_ms']):>9.3f}" if c_item is not None else "  missing"
        print(f"{name:<22} | {b_col} | {c_col} | {'n/a':>8} | {'n/a':>7} | {'n/a':>10}")
        return
    b_ms, c_ms = float(b_item["median_ms"]), float(c_item["median_ms"])
    ratio = float(c_item["scaling_ratio"])
    retained = int(c_item["retained_alloc_bytes"])
    print(
        f"{name:<22} | {b_ms:>9.3f} | {c_ms:>9.3f} | "
        f"{_format_delta(b_ms, c_ms):>8} | {ratio:>6.2f}x | {retained:>10,d}"
    )


def compare_reports(args: argparse.Namespace) -> int:
    """Compare two saved benchmark JSON reports side by side."""
    base = _load_json(Path(args.baseline))
    cand = _load_json(Path(args.candidate))
    base_map = {str(item["scenario"]): item for item in base["results"]}
    cand_map = {str(item["scenario"]): item for item in cand["results"]}
    ordered = [name for name in SCENARIO_NAMES if name in base_map or name in cand_map]
    print(f"=== Compare: {base['label']} -> {cand['label']} ===\n")
    print(
        f"{'Scenario':<22} | {'Base ms':>9} | {'Cand ms':>9} | "
        f"{'Delta':>8} | {'2N/N':>7} | {'Retained B':>10}"
    )
    print("-" * 80)
    for name in ordered:
        _print_compare_row(name, base_map.get(name), cand_map.get(name))
    return 0


def _load_matplotlib() -> Any:
    try:
        import matplotlib  # type: ignore[import-not-found]

        matplotlib.use("Agg")
        import matplotlib.pyplot as plt  # type: ignore[import-not-found]
    except ImportError as err:
        print(
            "matplotlib is required for plotting. Run with an interpreter that has matplotlib "
            "(e.g. `python3 benchmarks/evaluation_bench.py plot ...`).",
            file=sys.stderr,
        )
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
    """Render latency and scaling comparison bars from one or more saved JSON reports."""
    plt = _load_matplotlib()
    runs = [_load_json(Path(path)) for path in args.inputs]
    common = [
        name
        for name in SCENARIO_NAMES
        if all(any(item["scenario"] == name for item in run["results"]) for run in runs)
    ]
    if not common:
        raise ValueError("no common scenarios across input JSON reports")
    fig, (ax_ms, ax_ratio) = plt.subplots(1, 2, figsize=(13.0, 5.2), dpi=160)
    _plot_bar_panel(ax_ms, runs, common, "median_ms")
    ax_ms.set_title("Median Latency at Size N (ms, lower is better)")
    ax_ms.set_ylabel("ms")
    _plot_bar_panel(ax_ratio, runs, common, "scaling_ratio")
    ax_ratio.set_title("Scaling Ratio (2N / N, lower is better)")
    ax_ratio.set_ylabel("ratio")
    fig.suptitle("verification.evaluation Benchmark Comparison", fontweight="bold")
    fig.tight_layout()
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_path)
    print(f"Saved plot to {out_path}")
    return 0


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    run_p = subparsers.add_parser("run", help="run evaluation microbenchmarks")
    run_p.add_argument("--label", help="run label (default: <branch>@<sha>)")
    run_p.add_argument("--out", help="optional path to save JSON report")
    run_p.add_argument("--size", type=int, default=64, help="base graph size N (default: 64)")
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
    """Parse CLI arguments and dispatch to the requested benchmark subcommand."""
    args = _build_parser().parse_args(argv)
    if args.command == "run":
        return run_benchmark(args)
    if args.command == "compare":
        return compare_reports(args)
    return plot_reports(args)


if __name__ == "__main__":
    raise SystemExit(main())
