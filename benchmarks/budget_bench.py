#!/usr/bin/env python3
"""Microbenchmark suite for verification.budget throughput, latency, and allocations.

Usage:
    # 1. Run all scenarios and enforce CI-safe thresholds
    .venv/bin/python benchmarks/budget_bench.py run --assert-thresholds

    # 2. Save baseline and candidate JSON reports, then compare side by side
    .venv/bin/python benchmarks/budget_bench.py run --label main --out base.json
    .venv/bin/python benchmarks/budget_bench.py run --label cand --out cand.json
    .venv/bin/python benchmarks/budget_bench.py compare base.json cand.json

    # 3. Render a comparison chart (requires optional matplotlib)
    python3 benchmarks/budget_bench.py plot base.json cand.json --out bench.png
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
import threading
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

type ScenarioName = Literal[
    "charge_flat",
    "charge_nested",
    "reserve_flat",
    "reserve_nested",
    "check_flat",
    "check_nested",
    "restrict_churn",
    "threaded_charge",
]
type _Runner = Callable[[int, int], tuple[int, int]]

SCENARIO_NAMES: Final[tuple[ScenarioName, ...]] = (
    "charge_flat",
    "charge_nested",
    "reserve_flat",
    "reserve_nested",
    "check_flat",
    "check_nested",
    "restrict_churn",
    "threaded_charge",
)
_ALLOC_OPS: Final[int] = 1_000
_MAX_RETAINED_BYTES: Final[int] = 4_096
_NS_PER_SECOND: Final[float] = 1_000_000_000.0
_MAX_MEDIAN_NS: Final[dict[ScenarioName, float]] = {
    "charge_flat": 20_000.0,
    "charge_nested": 30_000.0,
    "reserve_flat": 40_000.0,
    "reserve_nested": 50_000.0,
    "check_flat": 10_000.0,
    "check_nested": 10_000.0,
    "restrict_churn": 50_000.0,
    "threaded_charge": 100_000.0,
}


@dataclass(frozen=True, slots=True)
class RunSettings:
    """Validated parameters for a single benchmark invocation."""

    label: str
    out: Path | None
    ops: int
    trials: int
    warmup: int
    threads: int
    scenarios: tuple[ScenarioName, ...]
    assert_thresholds: bool


@dataclass(frozen=True, slots=True)
class ScenarioResult:
    """Measured latency, throughput, and allocation statistics for one scenario."""

    scenario: ScenarioName
    ops: int
    trials: int
    median_ns_per_op: float
    p25_ns_per_op: float
    p75_ns_per_op: float
    min_ns_per_op: float
    max_ns_per_op: float
    ops_per_sec: float
    peak_alloc_bytes: int
    retained_alloc_bytes: int


@dataclass(frozen=True, slots=True)
class BenchmarkReport:
    """Self-describing JSON report for a complete benchmark run."""

    schema_version: int
    label: str
    timestamp_utc: str
    git_sha: str
    git_branch: str
    git_dirty: bool
    python_version: str
    platform_info: str
    cpu_count: int | None
    ops_requested: int
    warmup_trials: int
    measured_trials: int
    threads: int
    results: list[ScenarioResult]


def _expect_exceeded(fn: Callable[[], None], scope: str, cause: str) -> None:
    try:
        fn()
    except BudgetExceeded as err:
        if err.scope != scope or err.cause != cause:
            raise AssertionError(
                f"expected ({scope}, {cause}), got ({err.scope}, {err.cause})"
            ) from err
        return
    raise AssertionError(f"expected BudgetExceeded({scope!r}, {cause!r})")


def _build_nested(work: int, transient_bytes: int) -> Budget:
    root = Budget(Limits(work=work, transient_bytes=transient_bytes, seconds=3600.0))
    call = root.restrict(
        Limits(work=work + 1, transient_bytes=transient_bytes + 1, seconds=3600.0),
        scope="call",
    )
    return call.restrict(
        Limits(work=work + 2, transient_bytes=transient_bytes + 2, seconds=3600.0),
        scope="attempt",
    )


def _bench_charge_flat(ops: int, _threads: int) -> tuple[int, int]:
    budget = Budget(Limits(work=ops, transient_bytes=64, seconds=3600.0))
    charge = budget.charge
    start = time.perf_counter_ns()
    for _ in range(ops):
        charge(1)
    elapsed = time.perf_counter_ns() - start
    _expect_exceeded(lambda: budget.charge(1), "operation", "work")
    return elapsed, ops


def _bench_charge_nested(ops: int, _threads: int) -> tuple[int, int]:
    attempt = _build_nested(work=ops, transient_bytes=64)
    charge = attempt.charge
    start = time.perf_counter_ns()
    for _ in range(ops):
        charge(1)
    elapsed = time.perf_counter_ns() - start
    _expect_exceeded(lambda: attempt.charge(1), "operation", "work")
    return elapsed, ops


def _verify_reserve_invariant(budget: Budget) -> None:
    with budget.reserve(64):
        pass

    def _over_limit() -> None:
        with budget.reserve(65):
            pass

    _expect_exceeded(_over_limit, "operation", "transient_bytes")


def _bench_reserve_flat(ops: int, _threads: int) -> tuple[int, int]:
    budget = Budget(Limits(work=10, transient_bytes=64, seconds=3600.0))
    reserve = budget.reserve
    start = time.perf_counter_ns()
    for _ in range(ops):
        with reserve(64):
            pass
    elapsed = time.perf_counter_ns() - start
    _verify_reserve_invariant(budget)
    return elapsed, ops


def _bench_reserve_nested(ops: int, _threads: int) -> tuple[int, int]:
    attempt = _build_nested(work=10, transient_bytes=64)
    reserve = attempt.reserve
    start = time.perf_counter_ns()
    for _ in range(ops):
        with reserve(64):
            pass
    elapsed = time.perf_counter_ns() - start
    _verify_reserve_invariant(attempt)
    return elapsed, ops


def _bench_check_flat(ops: int, _threads: int) -> tuple[int, int]:
    budget = Budget(Limits(work=10, transient_bytes=64, seconds=3600.0))
    check = budget.check
    start = time.perf_counter_ns()
    for _ in range(ops):
        check()
    elapsed = time.perf_counter_ns() - start
    if budget.seconds_remaining <= 0.0:
        raise AssertionError("expected positive seconds_remaining")
    return elapsed, ops


def _bench_check_nested(ops: int, _threads: int) -> tuple[int, int]:
    attempt = _build_nested(work=10, transient_bytes=64)
    check = attempt.check
    start = time.perf_counter_ns()
    for _ in range(ops):
        check()
    elapsed = time.perf_counter_ns() - start
    if attempt.seconds_remaining <= 0.0:
        raise AssertionError("expected positive seconds_remaining")
    return elapsed, ops


def _bench_restrict_churn(ops: int, _threads: int) -> tuple[int, int]:
    pairs = max(1, ops // 2)
    actual_ops = pairs * 2
    root = Budget(Limits(work=1, transient_bytes=64, seconds=3600.0))
    child_limits = Limits(work=1, transient_bytes=64, seconds=3600.0)
    last = root
    start = time.perf_counter_ns()
    for _ in range(pairs):
        call = root.restrict(child_limits, scope="call")
        last = call.restrict(child_limits, scope="attempt")
    elapsed = time.perf_counter_ns() - start
    last.charge(1)
    _expect_exceeded(lambda: root.charge(1), "operation", "work")
    return elapsed, actual_ops


def _bench_threaded_charge(ops: int, threads: int) -> tuple[int, int]:
    per_thread = max(1, ops // threads)
    actual_ops = per_thread * threads
    attempt = _build_nested(work=actual_ops, transient_bytes=64)
    start_box = [0]

    def _record_start() -> None:
        start_box[0] = time.perf_counter_ns()

    barrier = threading.Barrier(threads, action=_record_start)

    def _worker() -> None:
        charge = attempt.charge
        barrier.wait()
        for _ in range(per_thread):
            charge(1)

    workers = [threading.Thread(target=_worker) for _ in range(threads)]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join()
    elapsed = time.perf_counter_ns() - start_box[0]
    _expect_exceeded(lambda: attempt.charge(1), "operation", "work")
    return elapsed, actual_ops


_RUNNERS: Final[dict[ScenarioName, _Runner]] = {
    "charge_flat": _bench_charge_flat,
    "charge_nested": _bench_charge_nested,
    "reserve_flat": _bench_reserve_flat,
    "reserve_nested": _bench_reserve_nested,
    "check_flat": _bench_check_flat,
    "check_nested": _bench_check_nested,
    "restrict_churn": _bench_restrict_churn,
    "threaded_charge": _bench_threaded_charge,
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
    status = _run(["status", "--porcelain"])
    dirty = bool(status)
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


def _measure_samples(
    scenario: ScenarioName,
    runner: _Runner,
    run_settings: RunSettings,
) -> tuple[list[float], int]:
    samples: list[float] = []
    actual_ops = run_settings.ops
    disable_gc = scenario != "threaded_charge"
    gc_was_enabled = gc.isenabled()
    if disable_gc:
        gc.collect()
        gc.disable()
    try:
        for _ in range(run_settings.warmup):
            runner(run_settings.ops, run_settings.threads)
        for _ in range(run_settings.trials):
            elapsed_ns, actual_ops = runner(run_settings.ops, run_settings.threads)
            samples.append(elapsed_ns / actual_ops)
    finally:
        if disable_gc and gc_was_enabled:
            gc.enable()
    return samples, actual_ops


def _measure_allocations(runner: _Runner, threads: int) -> tuple[int, int]:
    runner(_ALLOC_OPS, threads)
    gc.collect()
    tracemalloc.start()
    try:
        gc.collect()
        baseline, _ = tracemalloc.get_traced_memory()
        tracemalloc.reset_peak()
        runner(_ALLOC_OPS, threads)
        gc.collect()
        current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    return max(0, peak - baseline), max(0, current - baseline)


def _run_scenario(scenario: ScenarioName, run_settings: RunSettings) -> ScenarioResult:
    runner = _RUNNERS[scenario]
    samples, actual_ops = _measure_samples(scenario, runner, run_settings)
    peak_bytes, retained_bytes = _measure_allocations(runner, run_settings.threads)
    ordered = sorted(samples)
    median_ns = statistics.median(ordered)
    ops_per_sec = _NS_PER_SECOND / median_ns if median_ns > 0.0 else 0.0
    return ScenarioResult(
        scenario=scenario,
        ops=actual_ops,
        trials=len(ordered),
        median_ns_per_op=round(median_ns, 2),
        p25_ns_per_op=round(_percentile(ordered, 0.25), 2),
        p75_ns_per_op=round(_percentile(ordered, 0.75), 2),
        min_ns_per_op=round(ordered[0], 2),
        max_ns_per_op=round(ordered[-1], 2),
        ops_per_sec=round(ops_per_sec, 1),
        peak_alloc_bytes=peak_bytes,
        retained_alloc_bytes=retained_bytes,
    )


def _result_to_dict(result: ScenarioResult) -> dict[str, object]:
    return {
        "scenario": result.scenario,
        "ops": result.ops,
        "trials": result.trials,
        "median_ns_per_op": result.median_ns_per_op,
        "p25_ns_per_op": result.p25_ns_per_op,
        "p75_ns_per_op": result.p75_ns_per_op,
        "min_ns_per_op": result.min_ns_per_op,
        "max_ns_per_op": result.max_ns_per_op,
        "ops_per_sec": result.ops_per_sec,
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
        "ops_requested": report.ops_requested,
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
        f"=== verification.budget Benchmark [{report.label}] ===\n"
        f"Git: {report.git_branch}@{report.git_sha}{dirty_tag} | "
        f"Python {report.python_version} | {report.platform_info} | "
        f"CPUs: {report.cpu_count}\n"
        f"Ops: {report.ops_requested:,} | Trials: {report.measured_trials} "
        f"(+{report.warmup_trials} warmup) | Threads: {report.threads} | "
        f"Time: {report.timestamp_utc}\n",
        flush=True,
    )
    print(
        f"{'Scenario':<17} | {'Median':>10} | {'IQR [p25, p75]':<21} | "
        f"{'Throughput':>13} | {'Peak B':>8} | {'Retained B':>10}",
        flush=True,
    )
    print("-" * 93, flush=True)


def _print_row(result: ScenarioResult) -> None:
    mops = result.ops_per_sec / 1_000_000.0
    iqr = f"[{result.p25_ns_per_op:>8.1f}, {result.p75_ns_per_op:>8.1f}]"
    print(
        f"{result.scenario:<17} | {result.median_ns_per_op:>7.1f} ns | "
        f"{iqr:<21} | {mops:>7.2f} Mops/s | {result.peak_alloc_bytes:>8,d} | "
        f"{result.retained_alloc_bytes:>10,d}",
        flush=True,
    )


def _check_thresholds(results: Sequence[ScenarioResult]) -> list[str]:
    failures: list[str] = []
    for item in results:
        max_ns = _MAX_MEDIAN_NS[item.scenario]
        if item.median_ns_per_op > max_ns:
            failures.append(f"{item.scenario}: median {item.median_ns_per_op:.1f} ns > {max_ns} ns")
        if item.retained_alloc_bytes > _MAX_RETAINED_BYTES:
            failures.append(
                f"{item.scenario}: retained {item.retained_alloc_bytes} B > {_MAX_RETAINED_BYTES} B"
            )
    return failures


def _build_settings(args: argparse.Namespace, sha: str, branch: str) -> RunSettings:
    if args.ops <= 0 or args.trials <= 0 or args.warmup < 0 or args.threads <= 0:
        raise ValueError("ops, trials, and threads must be positive; warmup must be non-negative")
    selected: tuple[ScenarioName, ...] = tuple(args.scenarios) if args.scenarios else SCENARIO_NAMES
    return RunSettings(
        label=args.label or f"{branch}@{sha}",
        out=Path(args.out) if args.out else None,
        ops=args.ops,
        trials=args.trials,
        warmup=args.warmup,
        threads=args.threads,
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
    """Execute selected budget scenarios, print results, and optionally save JSON."""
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
        ops_requested=run_settings.ops,
        warmup_trials=run_settings.warmup,
        measured_trials=run_settings.trials,
        threads=run_settings.threads,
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


def _format_delta(base_ns: float, cand_ns: float) -> str:
    if base_ns <= 0.0:
        return "n/a"
    pct = ((cand_ns - base_ns) / base_ns) * 100.0
    return f"{pct:+6.1f}%"


def _print_compare_row(
    name: str,
    b_item: dict[str, Any] | None,
    c_item: dict[str, Any] | None,
) -> None:
    if b_item is None or c_item is None:
        b_col = (
            f"{float(b_item['median_ns_per_op']):>10.1f}" if b_item is not None else "   missing"
        )
        c_col = (
            f"{float(c_item['median_ns_per_op']):>10.1f}" if c_item is not None else "   missing"
        )
        print(f"{name:<17} | {b_col} | {c_col} | {'n/a':>8} | {'n/a':>11} | {'n/a':>10}")
        return
    b_ns = float(b_item["median_ns_per_op"])
    c_ns = float(c_item["median_ns_per_op"])
    mops = float(c_item["ops_per_sec"]) / 1_000_000.0
    retained = int(c_item["retained_alloc_bytes"])
    print(
        f"{name:<17} | {b_ns:>10.1f} | {c_ns:>10.1f} | "
        f"{_format_delta(b_ns, c_ns):>8} | {mops:>11.2f} | {retained:>10,d}"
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
        f"{'Scenario':<17} | {'Base ns/op':>10} | {'Cand ns/op':>10} | "
        f"{'Delta':>8} | {'Cand Mops/s':>11} | {'Retained B':>10}"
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
            "(e.g. `python3 benchmarks/budget_bench.py plot ...` or "
            "`uv run --with matplotlib ...`).",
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
    scale = 1_000_000.0 if metric_key == "ops_per_sec" else 1.0
    for idx, run in enumerate(runs):
        by_name = {str(item["scenario"]): item for item in run["results"]}
        xs = [pos + (idx - (len(runs) - 1) / 2.0) * width for pos in range(len(scenarios))]
        ys = [float(by_name[name][metric_key]) / scale for name in scenarios]
        ax.bar(xs, ys, width=width, color=palette[idx % len(palette)], label=str(run["label"]))
    ax.set_xticks(range(len(scenarios)))
    ax.set_xticklabels(scenarios, rotation=30, ha="right")
    ax.grid(True, axis="y", linestyle=":", alpha=0.6)
    ax.legend(frameon=True, fontsize=8.5)


def plot_reports(args: argparse.Namespace) -> int:
    """Render latency and throughput comparison bars from one or more saved JSON reports."""
    plt = _load_matplotlib()
    runs = [_load_json(Path(path)) for path in args.inputs]
    common = [
        name
        for name in SCENARIO_NAMES
        if all(any(item["scenario"] == name for item in run["results"]) for run in runs)
    ]
    if not common:
        raise ValueError("no common scenarios across input JSON reports")
    fig, (ax_ns, ax_ops) = plt.subplots(1, 2, figsize=(13.0, 5.2), dpi=160)
    _plot_bar_panel(ax_ns, runs, common, "median_ns_per_op")
    ax_ns.set_title("Median Latency per Operation (ns, lower is better)")
    ax_ns.set_ylabel("ns / op")
    _plot_bar_panel(ax_ops, runs, common, "ops_per_sec")
    ax_ops.set_title("Throughput (Mops/s, higher is better)")
    ax_ops.set_ylabel("Mops / s")
    fig.suptitle("verification.budget Benchmark Comparison", fontweight="bold")
    fig.tight_layout()
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_path)
    print(f"Saved plot to {out_path}")
    return 0


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    run_p = subparsers.add_parser("run", help="run budget microbenchmarks")
    run_p.add_argument("--label", help="run label (default: <branch>@<sha>)")
    run_p.add_argument("--out", help="optional path to save JSON report")
    run_p.add_argument("--ops", type=int, default=20_000, help="operations per trial")
    run_p.add_argument("--trials", type=int, default=7, help="measured trials per scenario")
    run_p.add_argument("--warmup", type=int, default=2, help="warmup trials per scenario")
    run_p.add_argument("--threads", type=int, default=4, help="worker threads for threaded_charge")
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
