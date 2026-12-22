"""Command-line reporting for verification benchmarks.

A suite supplies its run function and scenario order to BenchmarkCLI.
Comparisons include scenarios present in either report. Plots require
Matplotlib and show only scenarios shared by every input report.
"""

from __future__ import annotations

import argparse
import importlib
import json
import math
import subprocess
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, NamedTuple, Protocol, cast


class GitMetadata(NamedTuple):
    """Revision, branch and working tree status of the benchmark checkout."""

    sha: str
    branch: str
    dirty: bool


def git_metadata(*, short: int | None = None) -> GitMetadata:
    """Returns Git metadata with an optional minimum SHA length.

    Git chooses the abbreviation length by default. Missing revisions and
    branches are reported as unknown. An unavailable status is treated as clean.
    """
    root = Path(__file__).resolve().parent.parent

    def git(*args: str) -> str:
        """Returns stripped Git output or an empty string on lookup failure."""
        try:
            return subprocess.check_output(
                ["git", *args], cwd=root, stderr=subprocess.DEVNULL, text=True
            ).strip()
        except (OSError, subprocess.CalledProcessError):
            return ""

    abbrev = "--short" if short is None else f"--short={short}"
    return GitMetadata(
        sha=git("rev-parse", abbrev, "HEAD") or "unknown",
        branch=git("rev-parse", "--abbrev-ref", "HEAD") or "unknown",
        dirty=bool(git("status", "--porcelain")),
    )


@dataclass(frozen=True, slots=True)
class _LoadedRow:
    """Measurements used by the comparison table and charts."""

    scenario: str
    median_ms: float
    scaling_ratio: float
    peak_alloc_bytes: int


@dataclass(frozen=True, slots=True)
class _LoadedReport:
    """Saved benchmark results indexed by scenario name."""

    label: str
    rows: dict[str, _LoadedRow]


# lint-reason: decodes an untrusted JSON scalar at the CLI boundary
def _decode_finite_float(value: object) -> float | None:
    """Accepts finite JSON numbers, excluding booleans."""
    match value:
        case bool():
            return None
        case int() | float():
            num = float(value)
            return num if math.isfinite(num) else None
        case _:
            return None


# lint-reason: decodes untrusted JSON report rows at the CLI boundary
def _decode_row(raw: object) -> _LoadedRow:
    """Reads the comparison fields from a saved scenario result."""
    if not isinstance(raw, dict):
        raise ValueError("invalid benchmark row in JSON report")
    match raw:
        case {
            "scenario": str() as scenario,
            "median_ms": median,
            "scaling_ratio": ratio,
            "peak_alloc_bytes": int() as peak,
        } if not isinstance(peak, bool):
            ms = _decode_finite_float(median)
            scaling = _decode_finite_float(ratio)
            if ms is not None and scaling is not None:
                return _LoadedRow(scenario, ms, scaling, peak)
    raise ValueError("malformed benchmark row fields in JSON report")


def _load_report(path: Path) -> _LoadedReport:
    """Reads a benchmark label and the last result for each scenario.

    Raises:
        ValueError: If the JSON or any required comparison field is invalid.
    """
    raw: object = json.loads(path.read_text(encoding="utf-8"))
    match raw:
        case {"label": str() as label, "results": list() as results}:
            rows = {row.scenario: row for row in map(_decode_row, results)}
            return _LoadedReport(label, rows)
        case dict():
            raise ValueError(f"malformed benchmark JSON in {path}")
        case _:
            raise ValueError(f"invalid benchmark JSON in {path}")


def _print_compare_row(
    name: str, width: int, base: _LoadedRow | None, cand: _LoadedRow | None
) -> None:
    """Prints a scenario row, marking missing measurements and undefined deltas."""
    base_ms = f"{base.median_ms:>9.2f}" if base else "  missing"
    cand_ms = f"{cand.median_ms:>9.2f}" if cand else "  missing"
    delta = ratio = peak = "n/a"
    if base and cand:
        if base.median_ms > 0.0:
            change = (cand.median_ms - base.median_ms) / base.median_ms
            delta = f"{change * 100.0:+6.1f}%"
        ratio = f"{cand.scaling_ratio:>5.2f}x"
        peak = f"{cand.peak_alloc_bytes / 1024.0:>9.1f}"
    print(f"{name:<{width}} | {base_ms} | {cand_ms} | {delta:>8} | {ratio:>6} | {peak:>9}")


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


def _load_matplotlib() -> _PyplotModule:
    """Selects a noninteractive plotting backend or exits with a CLI diagnostic."""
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
    """Draws one group of bars per scenario with one bar per report."""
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


@dataclass(frozen=True, slots=True)
class BenchmarkCLI:
    """Run, comparison and plotting commands for one verification benchmark.

    The suite name appears in help and chart titles. The scenario order also
    determines the valid choices for the run command.
    """

    suite: str
    description: str | None
    scenarios: tuple[str, ...]
    scenario_width: int
    run: Callable[[argparse.Namespace], int]

    def _build_parser(self) -> argparse.ArgumentParser:
        """Builds a parser with the suite's scenario choices and usage examples."""
        parser = argparse.ArgumentParser(description=self.description)
        subparsers = parser.add_subparsers(dest="command", required=True)
        run_p = subparsers.add_parser("run", help=f"run {self.suite} benchmarks")
        run_p.add_argument("--label", help="run label (default: <branch>@<sha>)")
        run_p.add_argument("--out", help="optional path to save JSON report")
        run_p.add_argument("--scale", type=float, default=1.0, help="size scale multiplier")
        run_p.add_argument("--trials", type=int, default=7, help="measured trials per scenario")
        run_p.add_argument("--warmup", type=int, default=2, help="warmup trials per scenario")
        run_p.add_argument(
            "--scenarios", nargs="+", choices=self.scenarios, help="subset of scenarios"
        )
        run_p.add_argument(
            "--assert-thresholds", action="store_true", help="fail on slow/leaky runs"
        )
        cmp_p = subparsers.add_parser("compare", help="compare two saved JSON reports")
        cmp_p.add_argument("baseline", help="baseline JSON report")
        cmp_p.add_argument("candidate", help="candidate JSON report")
        plot_p = subparsers.add_parser("plot", help="render comparison bars (requires matplotlib)")
        plot_p.add_argument("inputs", nargs="+", help="saved JSON report files")
        plot_p.add_argument("--out", required=True, help="output image path")
        return parser

    def main(self, argv: Sequence[str] | None = None) -> int:
        """Dispatches a benchmark command and returns its exit code."""
        args = self._build_parser().parse_args(argv)
        match args.command:
            case "run":
                return self.run(args)
            case "compare":
                return self.compare_reports(args)
            case "plot":
                return self.plot_reports(args)
            case _:
                raise AssertionError(f"unknown benchmark command: {args.command}")

    def compare_reports(self, args: argparse.Namespace) -> int:
        """Prints latency changes and candidate scaling and allocation metrics."""
        base = _load_report(Path(args.baseline))
        cand = _load_report(Path(args.candidate))
        header = (
            f"{'Scenario':<{self.scenario_width}} | {'Base ms':>9} | {'Cand ms':>9} | "
            f"{'Delta':>8} | {'2N/N':>6} | {'Peak KiB':>9}"
        )
        print(f"=== Compare: {base.label} -> {cand.label} ===\n")
        print(header)
        print("-" * len(header))
        for name in self.scenarios:
            if name in base.rows or name in cand.rows:
                _print_compare_row(
                    name, self.scenario_width, base.rows.get(name), cand.rows.get(name)
                )
        return 0

    def plot_reports(self, args: argparse.Namespace) -> int:
        """Renders latency and 2N/N scaling comparison bars from saved JSON reports."""
        plt = _load_matplotlib()
        runs = [_load_report(Path(path)) for path in args.inputs]
        common = [name for name in self.scenarios if all(name in run.rows for run in runs)]
        if not common:
            raise ValueError("no common scenarios across input JSON reports")
        fig, (ax_ms, ax_ratio) = plt.subplots(1, 2, figsize=(13.5, 5.2), dpi=160)
        _plot_bar_panel(ax_ms, runs, common, "median_ms")
        ax_ms.set_title("2N Median Latency (ms, lower is better)")
        ax_ms.set_ylabel("ms")
        _plot_bar_panel(ax_ratio, runs, common, "scaling_ratio")
        ax_ratio.set_title("2N / N Scaling Ratio (lower is better)")
        ax_ratio.set_ylabel("ratio")
        fig.suptitle(f"verification.{self.suite} Benchmark Comparison", fontweight="bold")
        fig.tight_layout()
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        fig.savefig(out_path)
        print(f"Saved plot to {out_path}")
        return 0
