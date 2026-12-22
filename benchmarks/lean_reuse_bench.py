#!/usr/bin/env python3
"""Live Lean benchmarks for checker builds, Mathlib imports and draft edits.

All measurements use the OS sandbox. Run the whole suite with a pinned Mathlib
checkout, or pass ``--case startup`` or ``--case incremental`` without Mathlib.
The JSON report contains every observation, including the first use of each
resource. Startup processes share an initially empty native build cache.
Use the same host and sandbox limits when comparing revisions.

Typical usage example:
    python -m benchmarks.lean_reuse_bench run --mathlib-root ./mathlib4 \\
        --assert-thresholds --out reuse.json
"""

import argparse
import json
import os
import platform
import subprocess
import sys
from collections import Counter
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from statistics import median
from tempfile import TemporaryDirectory

_ROOT = Path(__file__).resolve().parents[1]
for directory in (_ROOT, _ROOT / "src"):
    if str(directory) not in sys.path:
        sys.path.insert(0, str(directory))

from benchmarks._lean_incremental import (  # noqa: E402
    DEPENDENCY,
    PROOF,
    IncrementalSample,
    run_incremental,
)
from benchmarks._lean_probes import (  # noqa: E402
    MODULE,
    ImportSample,
    Startup,
    run_imports,
    run_startup,
)
from benchmarks._reporting import git_metadata  # noqa: E402
from tools.lean_toolchain import find_lean_436  # noqa: E402


@dataclass(frozen=True, slots=True)
class StartupPair:
    """Two calls on the same checker, each pair in a new interpreter."""

    first: Startup
    repeat: Startup


@dataclass(frozen=True, slots=True)
class Report:
    """Raw observations from the selected cases in execution order."""

    git_sha: str
    git_dirty: bool
    created_at_utc: str
    platform: str
    python: str
    cpus: int | None
    lean: str
    mathlib_commit: str | None
    mathlib_module: str | None
    startup: list[StartupPair]
    imports: list[ImportSample]
    incremental: list[IncrementalSample]
    schema_version: int = 1


def _check_incremental(rows: list[IncrementalSample]) -> None:
    both = (DEPENDENCY, PROOF)
    expected: dict[str, dict[str, tuple[str, ...]]] = {
        "memory": {"initial": both, "unchanged": both, "edited": both},
        "disk": {"initial": both, "unchanged": (), "edited": (PROOF,)},
    }
    for row in rows:
        required = expected.get(row.store, {}).pop(row.stage, None)
        if required is None or row.compiled != required or row.replayed:
            raise ValueError(
                f"{row.store}/{row.stage}: expected {required} compiled and no replays, "
                f"observed {row.compiled} compiled and {row.replayed} replayed"
            )
    if any(expected.values()):
        raise ValueError("Incomplete incremental run")


def _check_startup(rows: list[StartupPair]) -> None:
    """Requires a cold native build and at least one fresh process using it."""
    if len(rows) < 2 or rows[0].first.native is not True:
        raise ValueError("Checker reuse requires a native build and at least two processes")
    for index, pair in enumerate(rows):
        expected = 1 if index == 0 else 0
        if pair.first.builds != expected or pair.repeat.builds:
            raise ValueError(f"Expected {expected} startup builds and zero on repeat: {pair}")


def _check_thresholds(report: Report) -> None:
    """Checks work counts without imposing hardware-dependent timing limits."""
    if report.startup:
        _check_startup(report.startup)
    for row in report.imports:
        if row.launches > 2:
            raise ValueError(f"More than one compile and one kernel command: {row}")
    if report.incremental:
        _check_incremental(report.incremental)


def _print_summary(report: Report) -> None:
    dirty = " (modified)" if report.git_dirty else ""
    print(f"Report v{report.schema_version} | {report.git_sha}{dirty} | {report.created_at_utc}")
    print(f"{report.platform}, {report.cpus} CPUs, Python {report.python} | {report.lean}")
    if report.startup:
        first = [pair.first for pair in report.startup]
        print(
            f"Checker builds: {sum(call.builds for call in first)} across {len(first)} processes. "
            f"Cold {first[0].ms:.1f} ms (native build: {first[0].native}). "
            f"Same-process median {median(pair.repeat.ms for pair in report.startup):.2f} ms."
        )
        if len(first) > 1:
            print(f"Later processes: median {median(call.ms for call in first[1:]):.1f} ms.")
    if report.imports:
        print(f"Mathlib {report.mathlib_commit}")
        for imported, name in ((False, "Control"), (True, report.mathlib_module)):
            rows = [r for r in report.imports if r.with_mathlib == imported]
            peaks = [r.peak_rss_bytes for r in rows if r.peak_rss_bytes is not None]
            rss = f"{max(peaks) / 2**20:.1f} MiB" if peaks else "unavailable"
            print(
                f"{name}: first {rows[0].wall_ms:.1f} ms, "
                f"next {len(rows) - 1} median {median(r.wall_ms for r in rows[1:]):.1f} ms, "
                f"runner median {median(r.runner_ms for r in rows):.1f} ms, "
                f"{sum(r.launches for r in rows)} sandbox commands, sampled peak RSS {rss}."
            )
    for row in report.incremental:
        print(
            f"{row.store:6} {row.stage:9} {row.wall_ms:8.1f} ms "
            f"(warm-up {row.warm_up_ms:.1f} ms) compiled {row.compiled}, replayed {row.replayed}"
        )


def _measure(binary: str, case: str, trials: int, proofs: int, root: Path | None) -> Report:
    revision = None
    if root is not None:
        revision = subprocess.check_output(["git", "-C", root, "rev-parse", "HEAD"], text=True)
    meta = git_metadata(short=12)
    started = datetime.now(UTC).isoformat(timespec="seconds")
    startup, imports, incremental = [], [], []
    if case in ("all", "startup"):
        print(f"Starting {trials} fresh checker processes...", flush=True)
        with TemporaryDirectory() as directory:
            startup = [StartupPair(*run_startup(binary, Path(directory))) for _ in range(trials)]
    if root is not None:
        print(f"Checking {proofs} proof pairs with and without {MODULE}...", flush=True)
        imports = run_imports(binary, root, proofs)
        expected = Counter((n, arm) for n in range(1, proofs + 1) for arm in (False, True))
        if Counter((r.proof, r.with_mathlib) for r in imports) != expected:
            raise ValueError("Each proof needs one control and one Mathlib observation")
    if case in ("all", "incremental"):
        print("Verifying initial, repeated and edited drafts in six CLI processes...", flush=True)
        incremental = run_incremental(binary)
    return Report(
        git_sha=meta.sha,
        git_dirty=meta.dirty,
        created_at_utc=started,
        platform=platform.platform(),
        python=platform.python_version(),
        cpus=os.cpu_count(),
        lean=subprocess.check_output([binary, "--version"], text=True).strip(),
        mathlib_commit=revision.strip() if revision else None,
        mathlib_module=MODULE if root else None,
        startup=startup,
        imports=imports,
        incremental=incremental,
    )


def main(argv: Sequence[str] | None = None) -> int:
    """Runs selected cases and saves the measurements before checking thresholds."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["run"])
    parser.add_argument(
        "--case", choices=("all", "startup", "imports", "incremental"), default="all"
    )
    parser.add_argument("--trials", type=int, default=3, help="fresh startup processes")
    parser.add_argument("--proofs", type=int, default=10, help="distinct proof pairs (minimum two)")
    parser.add_argument(
        "--mathlib-root", type=Path, default=os.getenv("DISCOVERY_NET_TEST_MATHLIB")
    )
    parser.add_argument("--out", type=Path, required=True, help="JSON output file")
    parser.add_argument(
        "--assert-thresholds",
        action="store_true",
        help="check work counts (startup requires a native build and at least two trials)",
    )
    args = parser.parse_args(argv)
    if args.trials < 1 or args.proofs < 2:
        parser.error("--trials must be positive and --proofs must be at least two")
    root = args.mathlib_root if args.case in ("imports", "all") else None
    if args.case in ("imports", "all") and (root is None or not root.is_dir()):
        parser.error("imports require --mathlib-root pointing to the pinned Mathlib checkout")
    binary = find_lean_436()
    if binary is None:
        parser.error("Lean 4.36.0 not found. Set DISCOVERY_NET_LEAN_436 to its executable.")
    report = _measure(binary, args.case, args.trials, args.proofs, root)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(asdict(report), indent=2) + "\n", encoding="utf-8")
    _print_summary(report)
    if args.assert_thresholds:
        _check_thresholds(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
