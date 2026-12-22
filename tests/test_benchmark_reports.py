"""Regression checks for benchmark statistics and saved JSON reports."""

import json
from dataclasses import asdict, replace
from pathlib import Path

import pytest

from benchmarks import lean_bench, runtime_bench
from benchmarks._stats import quartiles
from benchmarks.sqlite_commit_bench import _fit_log_slope


def test_quartiles_include_endpoints_and_allow_a_single_trial() -> None:
    assert quartiles([4.5]) == (4.5, 4.5, 4.5)
    assert quartiles([8.0, 4.0]) == (5.0, 6.0, 7.0)
    assert quartiles([9.0, 3.0, 1.0, 5.0]) == (2.5, 4.0, 6.0)
    with pytest.raises(ValueError, match="must not be empty"):
        quartiles([])


def test_sqlite_slope_prefers_large_sizes_then_falls_back_to_all_positive_timings() -> None:
    assert _fit_log_slope([256, 1024, 2048], [100.0, 2.0, 8.0]) == pytest.approx(2.0)
    assert _fit_log_slope([256, 1024, 2048], [1.0, 4.0, 0.0]) == pytest.approx(1.0)


def test_sqlite_slope_requires_two_distinct_sizes() -> None:
    assert _fit_log_slope([], []) is None
    assert _fit_log_slope([1024], [1.0]) is None
    assert _fit_log_slope([4096] * 3, [1.0, 2.0, 3.0]) is None


@pytest.fixture
def runtime_report() -> runtime_bench.BenchmarkReport:
    result = runtime_bench.ScenarioResult(
        scenario="deep_dependency_chain",
        size_small=16,
        size_large=32,
        trials=5,
        small_median_ms=1.11111,
        median_ms=3.33333,
        p25_ms=2.22222,
        p75_ms=4.44444,
        min_ms=1.66666,
        max_ms=5.77777,
        scaling_ratio=2.99999,
        peak_alloc_bytes=128,
        retained_alloc_bytes=64,
    )
    return runtime_bench.BenchmarkReport(
        schema_version=1,
        label="test",
        timestamp_utc="2026-01-01",
        git_sha="sha",
        git_branch="branch",
        git_dirty=False,
        python_version="3.12",
        platform_info="test",
        cpu_count=None,
        scale=0.123456,
        warmup_trials=0,
        measured_trials=5,
        results=[result],
    )


def test_runtime_rounds_only_the_saved_measurements(
    tmp_path: Path, runtime_report: runtime_bench.BenchmarkReport
) -> None:
    out = tmp_path / "runtime.json"
    runtime_bench._write_report(out, runtime_report)
    saved = json.loads(out.read_text())
    assert saved["scale"] == runtime_report.scale
    assert saved["results"] == [
        {
            **asdict(runtime_report.results[0]),
            "small_median_ms": 1.1111,
            "median_ms": 3.3333,
            "p25_ms": 2.2222,
            "p75_ms": 4.4444,
            "min_ms": 1.6667,
            "max_ms": 5.7778,
            "scaling_ratio": 3.0,
        }
    ]
    assert runtime_report.results[0].scaling_ratio == 2.99999


def test_lean_omits_live_summary_only_when_absent(tmp_path: Path) -> None:
    out = tmp_path / "lean.json"
    settings = lean_bench.RunSettings("test", out, 1.0, 1, 0, (), False, False)
    report = lean_bench._make_report(settings, ("sha", "branch", False), [])
    lean_bench._write_report(out, report)
    assert "live_lean" not in json.loads(out.read_text())
    live = lean_bench.LiveLeanSummary("lean", 1, 8.0, 2.0, 4.0, "sandbox", 0.5, 9.0, 3.0, 3.0)
    lean_bench._write_report(out, replace(report, live_lean=live))
    assert json.loads(out.read_text())["live_lean"] == asdict(live)
