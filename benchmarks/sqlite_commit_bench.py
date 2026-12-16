#!/usr/bin/env python3
"""Deterministic A/B scaling benchmark and plotter for SQLite ledger commits (issue #82).

Usage:
    # 1. Run baseline on main (streams results live and saves incrementally to JSON)
    .venv/bin/python benchmarks/sqlite_commit_bench.py run --label main --out bench-main.json

    # 2. Switch to candidate branch / apply changes and run again on the same machine
    .venv/bin/python benchmarks/sqlite_commit_bench.py run --label append-only --out bench-fix.json

    # 3. Plot one or more saved arms together (requires matplotlib, e.g. system python3)
    python3 benchmarks/sqlite_commit_bench.py plot bench-main.json bench-fix.json --out bench.png
"""

from __future__ import annotations

import argparse
import json
import math
import os
import platform
import shutil
import signal
import sqlite3
import statistics
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Sequence
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from types import FrameType
from typing import Any, Literal

# Allow running directly without editable install inside a fresh worktree.
_REPO_ROOT = Path(__file__).resolve().parent.parent
_SRC_ROOT = _REPO_ROOT / "src"
if str(_SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(_SRC_ROOT))

DEFAULT_SIZES: tuple[str, ...] = ("256", "1k", "4k", "16k", "64k", "256k", "1m", "4m")
_SEED_BATCH_SIZE = 10_000
_TX_POOL_SIZE = 16
_ESTIMATED_BYTES_PER_ROW = 520
_CHAIN_ID = "discovery-net-bench"
_BASE_TIME = datetime(2026, 8, 25, 12, tzinfo=UTC)

type WorkloadKind = Literal["empty_commit", "single_tx_commit"]
type PointStatus = Literal["ok", "timeout", "skipped_disk"]


class _AppendTimeoutError(TimeoutError):
    """Raised by ITIMER_REAL when a single commit exceeds the per-append time budget."""


@dataclass(frozen=True, slots=True)
class BenchmarkPoint:
    """Measured latency and decode counts for one (ledger_size, workload) pair."""

    ledger_size: int
    size_label: str
    workload: WorkloadKind
    status: PointStatus
    trials_completed: int
    median_ms: float | None
    p25_ms: float | None
    p75_ms: float | None
    min_ms: float | None
    max_ms: float | None
    decoded_rows_median: int | None
    db_bytes: int
    seed_seconds: float


@dataclass(frozen=True, slots=True)
class BenchmarkRun:
    """Self-describing JSON record for one benchmark arm."""

    schema_version: int
    label: str
    api_mode: str
    timestamp_utc: str
    git_sha: str
    git_branch: str
    git_dirty: bool
    python_version: str
    sqlite_version: str
    platform_info: str
    cpu_count: int | None
    timeout_seconds: float
    warmup_trials: int
    measured_trials: int
    sizes_requested: list[int]
    results: list[BenchmarkPoint]


def parse_size(token: str) -> int:
    """Parse power-of-two size tokens like 256, 1k, 4k, 16k, 256k, 1m, 4m, 1b."""
    cleaned = token.strip().lower().replace("_", "")
    multipliers = {"k": 1024, "m": 1024**2, "g": 1024**3, "b": 1024**3}
    if cleaned and cleaned[-1] in multipliers:
        value = int(cleaned[:-1]) * multipliers[cleaned[-1]]
    else:
        value = int(cleaned)
    if value <= 0:
        raise ValueError(f"size must be positive: {token}")
    return value


def format_size(size: int) -> str:
    """Format an exact integer size into a compact label (256, 1k, 4k, 1M, 1B)."""
    if size >= 1024**3 and size % (1024**3) == 0:
        return f"{size // (1024**3)}B"
    if size >= 1024**2 and size % (1024**2) == 0:
        return f"{size // (1024**2)}M"
    if size >= 1024 and size % 1024 == 0:
        return f"{size // 1024}k"
    return str(size)


def _git_metadata() -> tuple[str, str, bool]:
    def _run(args: list[str]) -> str:
        try:
            out = subprocess.check_output(
                ["git", "-C", str(_REPO_ROOT), *args],
                stderr=subprocess.DEVNULL,
                text=True,
            )
            return out.strip()
        except (OSError, subprocess.SubprocessError):
            return "unknown"

    sha = _run(["rev-parse", "--short=10", "HEAD"])
    branch = _run(["rev-parse", "--abbrev-ref", "HEAD"])
    dirty = bool(_run(["status", "--porcelain"]))
    return sha, branch, dirty


def _db_disk_bytes(db_path: Path) -> int:
    total = 0
    for suffix in ("", "-wal", "-shm", "-journal"):
        candidate = Path(f"{db_path}{suffix}")
        if candidate.exists():
            total += candidate.stat().st_size
    return total


def _percentile(sorted_values: Sequence[float], fraction: float) -> float:
    if not sorted_values:
        raise ValueError("sorted_values must not be empty")
    if len(sorted_values) == 1:
        return sorted_values[0]
    pos = fraction * (len(sorted_values) - 1)
    lower = math.floor(pos)
    upper = math.ceil(pos)
    if lower == upper:
        return sorted_values[lower]
    weight = pos - lower
    return sorted_values[lower] * (1.0 - weight) + sorted_values[upper] * weight


def _write_run_json(out_path: Path, run: BenchmarkRun) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = out_path.with_suffix(f"{out_path.suffix}.tmp")
    tmp_path.write_text(json.dumps(asdict(run), indent=2) + "\n", encoding="utf-8")
    tmp_path.replace(out_path)


def _run_with_timeout(timeout_seconds: float, fn: Callable[[], None]) -> float:
    """Execute `fn()` with a real-time ITIMER_REAL guard and return elapsed ms."""
    if not hasattr(signal, "SIGALRM"):
        start = time.perf_counter()
        fn()
        return (time.perf_counter() - start) * 1000.0

    def _on_alarm(_signum: int, _frame: FrameType | None) -> None:
        raise _AppendTimeoutError(f"commit exceeded {timeout_seconds:.2f}s timeout")

    previous_handler = signal.signal(signal.SIGALRM, _on_alarm)
    start = time.perf_counter()
    try:
        signal.setitimer(signal.ITIMER_REAL, timeout_seconds)
        fn()
        return (time.perf_counter() - start) * 1000.0
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0.0)
        signal.signal(signal.SIGALRM, previous_handler)


def _build_tx_pool() -> tuple[list[Any], list[bytes]]:
    """Build a deterministic pool of real Ed25519-signed transactions."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from discovery_net.knowledge_graph import Contribution, ContributionKind
    from discovery_net.wire import encode_transaction, sign_artifact, sign_transaction

    private_key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    txs: list[Any] = []
    blobs: list[bytes] = []
    for idx in range(_TX_POOL_SIZE):
        contrib = Contribution(
            kind=ContributionKind.CLAIM,
            title=f"Benchmark claim #{idx:02d}",
            body=(
                f"Deterministic synthetic claim payload {idx:02d} used to measure "
                "SQLite artifact-ledger commit latency across ledger sizes."
            ),
            created_at=_BASE_TIME,
        )
        envelope = sign_artifact(
            chain_id=_CHAIN_ID,
            artifact=contrib,
            private_key=private_key,
        )
        signed_tx = sign_transaction(envelopes=(envelope,), private_key=private_key)
        txs.append(signed_tx)
        blobs.append(encode_transaction(signed_tx))
    return txs, blobs


def _seed_ledger_to(
    *,
    db_path: Path,
    current_height: int,
    current_rows: int,
    target_rows: int,
    tx_pool: Sequence[Any],
    blob_pool: Sequence[bytes],
    in_memory_entries: list[Any] | None,
) -> tuple[int, int, float]:
    """Grow the SQLite ledger monotonically until it holds `target_rows` transactions."""
    from discovery_net.node.local_artifact_ledger import ArtifactLedgerEntry
    from discovery_net.node.store import queries

    rows_needed = target_rows - current_rows
    if rows_needed <= 0:
        return current_height, current_rows, 0.0

    start = time.perf_counter()
    pool_len = len(blob_pool)
    start_height = current_height + 1
    end_height = current_height + rows_needed
    conn = sqlite3.connect(db_path, isolation_level=None)
    try:
        conn.execute("PRAGMA synchronous = OFF")
        conn.execute("PRAGMA temp_store = MEMORY")
        queries.create_schema(conn)
        conn.execute("BEGIN IMMEDIATE")
        insert_sql = (
            "INSERT INTO artifact_ledger_entries "
            "(height, transaction_index, transaction_bytes) VALUES (?, ?, ?)"
        )
        zero_idx_bytes = (0).to_bytes(8, "big")
        next_height = start_height
        while next_height <= end_height:
            batch_end = min(next_height + _SEED_BATCH_SIZE - 1, end_height)
            conn.executemany(
                insert_sql,
                (
                    (h, zero_idx_bytes, blob_pool[h % pool_len])
                    for h in range(next_height, batch_end + 1)
                ),
            )
            if in_memory_entries is not None:
                in_memory_entries.extend(
                    ArtifactLedgerEntry(
                        transaction=tx_pool[h % pool_len],
                        height=h,
                        transaction_index=0,
                    )
                    for h in range(next_height, batch_end + 1)
                )
            next_height = batch_end + 1
        queries.upsert_committed_height(conn, end_height)
        conn.execute("COMMIT")
    except BaseException:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise
    finally:
        conn.close()

    return end_height, target_rows, time.perf_counter() - start


def _print_row(point: BenchmarkPoint) -> None:
    if point.status == "ok":
        assert point.median_ms is not None
        assert point.p25_ms is not None
        assert point.p75_ms is not None
        assert point.decoded_rows_median is not None
        db_mb = point.db_bytes / (1024 * 1024)
        print(
            f"{point.size_label:>6} | {point.workload:<16} | {'OK':<7} | "
            f"{point.median_ms:>10.2f} ms | "
            f"[{point.p25_ms:>8.2f}, {point.p75_ms:>8.2f}] | "
            f"{point.decoded_rows_median:>10,d} decodes | {db_mb:>7.2f} MB",
            flush=True,
        )
    elif point.status == "timeout":
        elapsed = point.median_ms if point.median_ms is not None else 0.0
        decoded = point.decoded_rows_median if point.decoded_rows_median is not None else 0
        db_mb = point.db_bytes / (1024 * 1024)
        print(
            f"{point.size_label:>6} | {point.workload:<16} | {'TIMEOUT':<7} | "
            f">{elapsed:>9.2f} ms | {'(exceeded limit)':<20} | "
            f">{decoded:>9,d} decodes | {db_mb:>7.2f} MB",
            flush=True,
        )
    else:
        print(
            f"{point.size_label:>6} | {point.workload:<16} | {'SKIP':<7} | "
            f"{'disk cap':>13} | {'':<20} | {'':>18} |",
            flush=True,
        )


def run_benchmark(args: argparse.Namespace) -> int:
    """Execute the streaming SQLite commit scaling benchmark."""
    from discovery_net.node.local_artifact_ledger import ArtifactLedgerEntry
    from discovery_net.node.store import sqlite_store
    from discovery_net.node.store.artifact_ledger_store import ArtifactLedgerSnapshot
    from discovery_net.node.store.sqlite_store import SQLiteArtifactLedgerStore

    sizes = sorted({parse_size(token) for token in args.sizes})
    sha, branch, dirty = _git_metadata()
    label = args.label or f"{branch}@{sha}"

    tx_pool, blob_pool = _build_tx_pool()
    extra_tx = tx_pool[0]

    # Instrument decode_transaction inside sqlite_store to count exact historical decodes.
    sqlite_store_mod: Any = sqlite_store
    real_decode: Callable[[bytes], Any] = sqlite_store_mod.decode_transaction
    decode_counter = [0]

    def _counting_decode(data: bytes) -> Any:
        decode_counter[0] += 1
        return real_decode(data)

    sqlite_store_mod.decode_transaction = _counting_decode

    temp_ctx = tempfile.TemporaryDirectory(prefix="discovery-net-bench-")
    try:
        db_dir = Path(args.db_dir) if args.db_dir else Path(temp_ctx.name)
        db_dir.mkdir(parents=True, exist_ok=True)
        db_path = db_dir / "ledger.sqlite"
        if db_path.exists():
            db_path.unlink()

        store = SQLiteArtifactLedgerStore(path=db_path)
        has_append_block = callable(getattr(store, "append_block", None))
        api_mode = "append_block" if has_append_block else "save_snapshot"

        run = BenchmarkRun(
            schema_version=1,
            label=label,
            api_mode=api_mode,
            timestamp_utc=datetime.now(UTC).isoformat(timespec="seconds"),
            git_sha=sha,
            git_branch=branch,
            git_dirty=dirty,
            python_version=platform.python_version(),
            sqlite_version=sqlite3.sqlite_version,
            platform_info=f"{platform.system()} {platform.release()} ({platform.machine()})",
            cpu_count=os.cpu_count(),
            timeout_seconds=args.timeout_seconds,
            warmup_trials=args.warmup,
            measured_trials=args.trials,
            sizes_requested=sizes,
            results=[],
        )

        out_path = Path(args.out)
        _write_run_json(out_path, run)

        print(
            f"=== SQLite Commit Benchmark [{label}] ===\n"
            f"API mode: {api_mode} | Git: {branch}@{sha}{'*' if dirty else ''} | "
            f"SQLite {run.sqlite_version} | Python {run.python_version} | "
            f"Timeout: {args.timeout_seconds:.2f}s/commit | "
            f"Trials: {args.trials} (+{args.warmup} warmup)\n"
            f"Output JSON: {out_path}\n",
            flush=True,
        )
        print(
            f"{'Size':>6} | {'Workload':<16} | {'Status':<7} | "
            f"{'Median':>13} | {'IQR [p25, p75]':<20} | "
            f"{'Decoded/commit':>18} | {'DB Size':>10}",
            flush=True,
        )
        print("-" * 105, flush=True)

        current_height = 0
        current_rows = 0
        # Baseline save(snapshot) requires the full entries tuple; append_block does not.
        in_memory_entries: list[ArtifactLedgerEntry] | None = None if has_append_block else []
        timed_out_workloads: set[WorkloadKind] = set()
        workloads: tuple[WorkloadKind, ...] = ("empty_commit", "single_tx_commit")

        for target_size in sizes:
            if len(timed_out_workloads) == len(workloads):
                print(
                    f"All workloads exceeded {args.timeout_seconds:.2f}s timeout; "
                    f"stopping before {format_size(target_size)}.",
                    flush=True,
                )
                break

            # Disk-space safety guard before growing the SQLite file.
            estimated_bytes = target_size * _ESTIMATED_BYTES_PER_ROW
            free_bytes = shutil.disk_usage(db_dir).free
            max_disk_bytes = int(args.max_disk_gb * (1024**3))
            if estimated_bytes > max_disk_bytes or estimated_bytes > int(free_bytes * 0.5):
                for workload in workloads:
                    if workload in timed_out_workloads:
                        continue
                    pt = BenchmarkPoint(
                        ledger_size=target_size,
                        size_label=format_size(target_size),
                        workload=workload,
                        status="skipped_disk",
                        trials_completed=0,
                        median_ms=None,
                        p25_ms=None,
                        p75_ms=None,
                        min_ms=None,
                        max_ms=None,
                        decoded_rows_median=None,
                        db_bytes=_db_disk_bytes(db_path),
                        seed_seconds=0.0,
                    )
                    run.results.append(pt)
                    _print_row(pt)
                    _write_run_json(out_path, run)
                break

            current_height, current_rows, seed_seconds = _seed_ledger_to(
                db_path=db_path,
                current_height=current_height,
                current_rows=current_rows,
                target_rows=target_size,
                tx_pool=tx_pool,
                blob_pool=blob_pool,
                in_memory_entries=in_memory_entries,
            )

            for workload in workloads:
                if workload in timed_out_workloads:
                    continue

                timings_ms: list[float] = []
                decoded_counts: list[int] = []
                hit_timeout = False
                timeout_elapsed_ms = args.timeout_seconds * 1000.0
                timeout_decoded = 0

                total_iters = args.warmup + args.trials
                for iteration in range(total_iters):
                    next_height = current_height + 1
                    new_entry = (
                        ArtifactLedgerEntry(
                            transaction=extra_tx,
                            height=next_height,
                            transaction_index=0,
                        )
                        if workload == "single_tx_commit"
                        else None
                    )

                    commit_fn: Callable[[], None]
                    if has_append_block:
                        new_entries = (new_entry,) if new_entry is not None else ()

                        def _commit_append(
                            h: int = next_height,
                            entries: tuple[ArtifactLedgerEntry, ...] = new_entries,
                            expected_head: int = current_height,
                        ) -> None:
                            store.append_block(
                                height=h,
                                new_entries=entries,
                                expected_committed_height=expected_head,
                            )

                        commit_fn = _commit_append
                    else:
                        assert in_memory_entries is not None
                        if new_entry is not None:
                            entries_tuple = (*in_memory_entries, new_entry)
                        else:
                            entries_tuple = tuple(in_memory_entries)
                        snapshot = ArtifactLedgerSnapshot(
                            height=next_height,
                            entries=entries_tuple,
                        )

                        def _commit_snapshot(snap: ArtifactLedgerSnapshot = snapshot) -> None:
                            store.save(snap)

                        commit_fn = _commit_snapshot

                    decode_counter[0] = 0
                    trial_start = time.perf_counter()
                    try:
                        elapsed_ms = _run_with_timeout(args.timeout_seconds, commit_fn)
                    except _AppendTimeoutError:
                        hit_timeout = True
                        timeout_elapsed_ms = (time.perf_counter() - trial_start) * 1000.0
                        timeout_decoded = decode_counter[0]
                        break

                    # Commit succeeded: advance height, row count, and in-memory entry list.
                    current_height = next_height
                    if new_entry is not None:
                        current_rows += 1
                        if in_memory_entries is not None:
                            in_memory_entries.append(new_entry)

                    if iteration >= args.warmup:
                        timings_ms.append(elapsed_ms)
                        decoded_counts.append(decode_counter[0])

                db_bytes = _db_disk_bytes(db_path)
                if hit_timeout:
                    timed_out_workloads.add(workload)
                    point = BenchmarkPoint(
                        ledger_size=target_size,
                        size_label=format_size(target_size),
                        workload=workload,
                        status="timeout",
                        trials_completed=len(timings_ms),
                        median_ms=round(timeout_elapsed_ms, 3),
                        p25_ms=None,
                        p75_ms=None,
                        min_ms=None,
                        max_ms=None,
                        decoded_rows_median=timeout_decoded,
                        db_bytes=db_bytes,
                        seed_seconds=round(seed_seconds, 3),
                    )
                else:
                    sorted_ms = sorted(timings_ms)
                    point = BenchmarkPoint(
                        ledger_size=target_size,
                        size_label=format_size(target_size),
                        workload=workload,
                        status="ok",
                        trials_completed=len(timings_ms),
                        median_ms=round(statistics.median(sorted_ms), 3),
                        p25_ms=round(_percentile(sorted_ms, 0.25), 3),
                        p75_ms=round(_percentile(sorted_ms, 0.75), 3),
                        min_ms=round(sorted_ms[0], 3),
                        max_ms=round(sorted_ms[-1], 3),
                        decoded_rows_median=int(statistics.median(decoded_counts)),
                        db_bytes=db_bytes,
                        seed_seconds=round(seed_seconds, 3),
                    )

                run.results.append(point)
                _print_row(point)
                _write_run_json(out_path, run)

        print(f"\nSaved {len(run.results)} benchmark points to {out_path}", flush=True)
        return 0
    finally:
        sqlite_store_mod.decode_transaction = real_decode
        temp_ctx.cleanup()


def _fit_log_slope(xs: Sequence[int], ys: Sequence[float]) -> float | None:
    """Fit power-law exponent alpha in y ~ c * x^alpha over points with x >= 1024."""
    pairs = [
        (math.log10(x), math.log10(y)) for x, y in zip(xs, ys, strict=True) if x >= 1024 and y > 0
    ]
    if len(pairs) < 2:
        pairs = [(math.log10(x), math.log10(y)) for x, y in zip(xs, ys, strict=True) if y > 0]
    if len(pairs) < 2:
        return None
    mean_x = sum(p[0] for p in pairs) / len(pairs)
    mean_y = sum(p[1] for p in pairs) / len(pairs)
    denom = sum((p[0] - mean_x) ** 2 for p in pairs)
    if denom == 0:
        return None
    return sum((p[0] - mean_x) * (p[1] - mean_y) for p in pairs) / denom


def plot_runs(args: argparse.Namespace) -> int:
    """Render a 4-panel comparison figure from one or more saved benchmark JSON files."""
    try:
        import matplotlib  # type: ignore[import-not-found]

        matplotlib.use("Agg")
        import matplotlib.pyplot as plt  # type: ignore[import-not-found]
        from matplotlib.ticker import FuncFormatter  # type: ignore[import-not-found]
    except ImportError as error:
        print(
            "matplotlib is required for plotting. Run with an interpreter that has matplotlib "
            "(e.g. `python3 benchmarks/sqlite_commit_bench.py plot ...` or "
            "`uv run --with matplotlib ...`).",
            file=sys.stderr,
        )
        raise SystemExit(1) from error

    runs = [json.loads(Path(path).read_text(encoding="utf-8")) for path in args.inputs]
    if not runs:
        raise ValueError("at least one input JSON file is required")

    # Colorblind-safe Okabe-Ito palette
    palette = ["#D55E00", "#0072B2", "#009E73", "#CC79A7", "#E69F00"]
    markers = ["o", "s", "^", "D", "v"]

    all_sizes = sorted(
        {
            int(pt["ledger_size"])
            for run in runs
            for pt in run["results"]
            if pt["status"] in ("ok", "timeout")
        }
    )
    timeout_ms = max(float(run["timeout_seconds"]) * 1000.0 for run in runs)

    plt.rcParams.update(
        {
            "font.family": "sans-serif",
            "font.size": 10,
            "axes.titlesize": 11.5,
            "axes.titleweight": "bold",
            "axes.labelsize": 10,
            "axes.edgecolor": "#CCCCCC",
            "axes.linewidth": 0.9,
            "grid.color": "#E5E7EB",
            "grid.linewidth": 0.7,
        }
    )

    fig, axes = plt.subplots(2, 2, figsize=(13.2, 8.8), dpi=180)
    ax_empty, ax_single = axes[0]
    ax_decodes, ax_fourth = axes[1]

    def _style_log_x(ax: Any) -> None:
        ax.set_xscale("log", base=2)
        if all_sizes:
            ax.set_xticks(all_sizes)
            ax.xaxis.set_major_formatter(FuncFormatter(lambda val, _pos: format_size(round(val))))
            ax.set_xlim(min(all_sizes) * 0.72, max(all_sizes) * 1.45)
        ax.grid(True, which="major", linestyle="-", alpha=0.8)
        ax.grid(True, which="minor", linestyle=":", alpha=0.35)
        ax.spines["top"].set_visible(False)
        ax.spines["right"].set_visible(False)

    def _plot_latency_panel(ax: Any, workload: WorkloadKind, title: str) -> None:
        _style_log_x(ax)
        ax.set_yscale("log")
        ax.set_title(title, pad=10)
        ax.set_xlabel("Prior Committed Ledger Size (transactions)")
        ax.set_ylabel("Commit Latency (ms, log scale)")

        # Timeout ceiling
        ax.axhline(
            timeout_ms,
            color="#B91C1C",
            linestyle="--",
            linewidth=1.2,
            alpha=0.85,
            zorder=2,
        )
        right_x = (all_sizes[-1] * 1.35) if all_sizes else 65_536
        ax.text(
            right_x,
            timeout_ms * 1.15,
            f"Per-commit timeout ({timeout_ms / 1000:.1f} s)",
            color="#B91C1C",
            fontsize=8.5,
            fontweight="semibold",
            ha="right",
            va="bottom",
        )

        ref_plotted = False
        for idx, run in enumerate(runs):
            color = palette[idx % len(palette)]
            marker = markers[idx % len(markers)]
            pts = [p for p in run["results"] if p["workload"] == workload]
            ok_pts = [p for p in pts if p["status"] == "ok"]
            to_pts = [p for p in pts if p["status"] == "timeout"]

            xs = [int(p["ledger_size"]) for p in ok_pts]
            ys = [float(p["median_ms"]) for p in ok_pts]
            p25 = [float(p["p25_ms"]) for p in ok_pts]
            p75 = [float(p["p75_ms"]) for p in ok_pts]

            slope = _fit_log_slope(xs, ys)
            slope_tag = f"  (~O(N^{slope:.2f}))" if slope is not None else ""
            legend_label = f"{run['label']}{slope_tag}"

            if xs:
                ax.plot(
                    xs,
                    ys,
                    color=color,
                    marker=marker,
                    linewidth=2.1,
                    markersize=6,
                    label=legend_label,
                    zorder=4,
                )
                ax.fill_between(xs, p25, p75, color=color, alpha=0.15, zorder=3)

                # Reference O(N) dashed guide anchored at the baseline's middle point.
                if not ref_plotted and idx == 0 and len(xs) >= 2:
                    anchor_x = xs[len(xs) // 2]
                    anchor_y = ys[len(ys) // 2]
                    ref_xs = [all_sizes[0], all_sizes[-1]]
                    ref_ys = [anchor_y * (rx / anchor_x) for rx in ref_xs]
                    ax.plot(
                        ref_xs,
                        ref_ys,
                        color="#6B7280",
                        linestyle=":",
                        linewidth=1.1,
                        alpha=0.7,
                        label="Reference O(N) slope",
                        zorder=1,
                    )
                    ref_plotted = True

            if to_pts:
                tx = [int(p["ledger_size"]) for p in to_pts]
                ty = [max(float(p["median_ms"]), timeout_ms) for p in to_pts]
                if xs:
                    ax.plot(
                        [xs[-1], tx[0]],
                        [ys[-1], ty[0]],
                        color=color,
                        linestyle="--",
                        linewidth=1.4,
                        alpha=0.75,
                        zorder=3,
                    )
                ax.scatter(
                    tx,
                    ty,
                    color="#B91C1C",
                    marker="X",
                    s=85,
                    zorder=6,
                    label=f"{run['label']} timeout",
                )
                for x_val, y_val in zip(tx, ty, strict=True):
                    ax.annotate(
                        "TIMEOUT",
                        (x_val, y_val),
                        textcoords="offset points",
                        xytext=(0, -15),
                        ha="center",
                        fontsize=8,
                        fontweight="bold",
                        color="#B91C1C",
                    )

        ax.set_ylim(bottom=0.15, top=timeout_ms * 3.5)
        if len(runs) == 1:
            ax.legend(
                loc="lower right",
                frameon=True,
                facecolor="white",
                framealpha=0.94,
                fontsize=8.5,
            )
        else:
            ax.legend(
                loc="center right",
                bbox_to_anchor=(0.99, 0.44),
                frameon=True,
                facecolor="white",
                framealpha=0.94,
                fontsize=8.3,
            )

    # Panel 1 & 2: Log-Log latency for Empty Block and Single-Tx Block
    _plot_latency_panel(ax_empty, "empty_commit", "A. Empty-Block Commit Latency (Log-Log)")
    _plot_latency_panel(
        ax_single, "single_tx_commit", "B. Single-Tx Block Commit Latency (Log-Log)"
    )

    # Panel 3: Hardware-independent historical rows decoded per empty commit (Symlog-Y)
    _style_log_x(ax_decodes)
    ax_decodes.set_yscale("symlog", linthresh=1.0)
    ax_decodes.set_title(
        "C. Historical Rows Decoded per Empty Commit (Hardware-Independent)", pad=10
    )
    ax_decodes.set_xlabel("Prior Committed Ledger Size (transactions)")
    ax_decodes.set_ylabel("decode_transaction() Calls / Commit")
    max_decodes = 10
    for idx, run in enumerate(runs):
        color = palette[idx % len(palette)]
        marker = markers[idx % len(markers)]
        pts = [
            p
            for p in run["results"]
            if p["workload"] == "empty_commit" and p["status"] in ("ok", "timeout")
        ]
        ok_pts = [p for p in pts if p["status"] == "ok"]
        to_pts = [p for p in pts if p["status"] == "timeout"]
        xs = [int(p["ledger_size"]) for p in ok_pts]
        ys = [int(p["decoded_rows_median"]) for p in ok_pts]
        if xs:
            max_decodes = max(max_decodes, max(ys))
            ax_decodes.plot(
                xs,
                ys,
                color=color,
                marker=marker,
                linewidth=2.1,
                markersize=6,
                label=f"{run['label']} [{run['api_mode']}]",
                zorder=4,
            )
        if to_pts:
            tx = [int(p["ledger_size"]) for p in to_pts]
            ty = [int(p["decoded_rows_median"]) for p in to_pts]
            max_decodes = max(max_decodes, max(ty))
            if xs:
                ax_decodes.plot(
                    [xs[-1], tx[0]],
                    [ys[-1], ty[0]],
                    color=color,
                    linestyle="--",
                    linewidth=1.4,
                    alpha=0.75,
                    zorder=3,
                )
            ax_decodes.scatter(tx, ty, color="#B91C1C", marker="X", s=80, zorder=5)
            for x_val, y_val in zip(tx, ty, strict=True):
                ax_decodes.annotate(
                    f">{y_val:,} (timeout)",
                    (x_val, y_val),
                    textcoords="offset points",
                    xytext=(0, 9),
                    ha="center",
                    va="bottom",
                    fontsize=8,
                    fontweight="semibold",
                    color="#B91C1C",
                )
    ax_decodes.set_ylim(bottom=-0.35, top=max_decodes * 4.5)
    if len(runs) == 1:
        ax_decodes.legend(
            loc="lower right",
            frameon=True,
            facecolor="white",
            framealpha=0.94,
            fontsize=8.5,
        )
    else:
        ax_decodes.legend(
            loc="center right",
            bbox_to_anchor=(0.99, 0.44),
            frameon=True,
            facecolor="white",
            framealpha=0.94,
            fontsize=8.3,
        )

    # Panel 4: Speedup (when 2+ arms) OR Linear-Y Latency view (when 1 arm)
    _style_log_x(ax_fourth)
    right_edge_x = float(all_sizes[-1]) * 1.35 if all_sizes else 65_536.0
    if len(runs) >= 2:
        baseline = runs[0]
        ax_fourth.set_yscale("log")
        ax_fourth.set_title(f"D. Commit Speedup vs. {baseline['label']} (Log-Log)", pad=10)
        ax_fourth.set_xlabel("Prior Committed Ledger Size (transactions)")
        ax_fourth.set_ylabel("Speedup Factor (baseline / candidate)")
        ax_fourth.axhline(1.0, color="#6B7280", linestyle="--", linewidth=1.0)
        ax_fourth.text(
            right_edge_x,
            1.15,
            "1x parity",
            color="#6B7280",
            fontsize=8,
            ha="right",
            va="bottom",
        )

        max_speedup = 10.0
        lb_annotations: list[tuple[int, float, str]] = []
        for wl_idx, (workload, wl_label, ls) in enumerate(
            (
                ("empty_commit", "Empty block", "-"),
                ("single_tx_commit", "Single-tx block", "--"),
            )
        ):
            base_map = {
                int(p["ledger_size"]): p
                for p in baseline["results"]
                if p["workload"] == workload and p["status"] in ("ok", "timeout")
            }
            for run_idx, cand in enumerate(runs[1:], start=1):
                color = palette[run_idx % len(palette)]
                cand_pts = [
                    p for p in cand["results"] if p["workload"] == workload and p["status"] == "ok"
                ]
                xs_sp: list[int] = []
                ys_sp: list[float] = []
                lb_xs: list[int] = []
                lb_ys: list[float] = []
                for cp in cand_pts:
                    sz = int(cp["ledger_size"])
                    bp = base_map.get(sz)
                    if bp is None or cp["median_ms"] is None or float(cp["median_ms"]) <= 0:
                        continue
                    ratio = float(bp["median_ms"]) / float(cp["median_ms"])
                    max_speedup = max(max_speedup, ratio)
                    if bp["status"] == "ok":
                        xs_sp.append(sz)
                        ys_sp.append(ratio)
                    else:
                        lb_xs.append(sz)
                        lb_ys.append(ratio)
                if xs_sp:
                    ax_fourth.plot(
                        xs_sp,
                        ys_sp,
                        color=color,
                        linestyle=ls,
                        marker=markers[(run_idx + wl_idx) % len(markers)],
                        linewidth=2.0,
                        markersize=5.5,
                        label=f"{cand['label']} ({wl_label})",
                    )
                if lb_xs:
                    if xs_sp:
                        ax_fourth.plot(
                            [xs_sp[-1], lb_xs[0]],
                            [ys_sp[-1], lb_ys[0]],
                            color=color,
                            linestyle=":",
                            linewidth=1.3,
                            alpha=0.75,
                            zorder=3,
                        )
                    ax_fourth.scatter(
                        lb_xs,
                        lb_ys,
                        color=color,
                        marker="^",
                        s=75,
                        zorder=5,
                    )
                    for lb_x, lb_y in zip(lb_xs, lb_ys, strict=True):
                        lb_annotations.append((lb_x, lb_y, color))
        grouped_lb: dict[int, list[tuple[float, str]]] = {}
        for lb_x, lb_y, color in lb_annotations:
            grouped_lb.setdefault(lb_x, []).append((lb_y, color))
        for lb_x, items in grouped_lb.items():
            ordered = sorted(items, key=lambda item: item[0], reverse=True)
            for rank, (lb_y, color) in enumerate(ordered):
                y_offset = 10 if rank == 0 else -14 - 12 * (rank - 1)
                va_align = "bottom" if rank == 0 else "top"
                ax_fourth.annotate(
                    f">{lb_y:,.0f}x",
                    (lb_x, lb_y),
                    textcoords="offset points",
                    xytext=(0, y_offset),
                    ha="center",
                    va=va_align,
                    fontsize=8,
                    fontweight="bold",
                    color=color,
                )
        ax_fourth.set_ylim(bottom=0.6, top=max_speedup * 4.5)
        ax_fourth.legend(
            loc="lower right",
            bbox_to_anchor=(0.99, 0.08),
            frameon=True,
            facecolor="white",
            framealpha=0.94,
            fontsize=8.3,
        )
    else:
        run = runs[0]
        ax_fourth.set_title("D. Linear-Scale Latency View (Wall-Clock Growth)", pad=10)
        ax_fourth.set_xlabel("Prior Committed Ledger Size (transactions, log scale)")
        ax_fourth.set_ylabel("Commit Latency (ms, linear scale)")
        ax_fourth.axhline(timeout_ms, color="#B91C1C", linestyle="--", linewidth=1.2, alpha=0.85)
        ax_fourth.text(
            right_edge_x,
            timeout_ms * 1.03,
            f"Per-commit timeout ({timeout_ms / 1000:.1f} s)",
            color="#B91C1C",
            fontsize=8.5,
            fontweight="semibold",
            ha="right",
            va="bottom",
        )
        annotated_timeout = False
        for wl_idx, (workload, wl_label, ls) in enumerate(
            (
                ("empty_commit", "Empty block (0 tx)", "-"),
                ("single_tx_commit", "Single-tx block (1 tx)", "--"),
            )
        ):
            color = palette[wl_idx % len(palette)]
            ok_pts = [
                p for p in run["results"] if p["workload"] == workload and p["status"] == "ok"
            ]
            to_pts = [
                p for p in run["results"] if p["workload"] == workload and p["status"] == "timeout"
            ]
            lin_xs = [int(p["ledger_size"]) for p in ok_pts]
            lin_ys = [float(p["median_ms"]) for p in ok_pts]
            if lin_xs:
                ax_fourth.plot(
                    lin_xs,
                    lin_ys,
                    color=color,
                    linestyle=ls,
                    marker=markers[wl_idx],
                    linewidth=2.0,
                    markersize=5.5,
                    label=wl_label,
                )
            if to_pts:
                lin_tx = [int(p["ledger_size"]) for p in to_pts]
                lin_ty = [max(float(p["median_ms"]), timeout_ms) for p in to_pts]
                if lin_xs:
                    ax_fourth.plot(
                        [lin_xs[-1], lin_tx[0]],
                        [lin_ys[-1], lin_ty[0]],
                        color=color,
                        linestyle="--",
                        linewidth=1.4,
                        alpha=0.75,
                        zorder=3,
                    )
                ax_fourth.scatter(lin_tx, lin_ty, color="#B91C1C", marker="X", s=80, zorder=6)
                if not annotated_timeout:
                    ax_fourth.annotate(
                        "TIMEOUT",
                        (lin_tx[0], lin_ty[0]),
                        textcoords="offset points",
                        xytext=(-10, -12),
                        ha="right",
                        fontsize=8,
                        fontweight="bold",
                        color="#B91C1C",
                    )
                    annotated_timeout = True
        ax_fourth.set_ylim(bottom=0, top=timeout_ms * 1.24)
        ax_fourth.legend(
            loc="upper left",
            frameon=True,
            facecolor="white",
            framealpha=0.94,
            fontsize=8.5,
        )

    meta = runs[0]
    arm_summary = " vs. ".join(f"{r['label']} ({r['git_sha']})" for r in runs)
    fig.suptitle(
        f"Discovery Net SQLite Commit Scaling — {arm_summary}",
        fontsize=13.5,
        fontweight="bold",
        y=0.985,
    )
    fig.text(
        0.5,
        0.945,
        f"{meta['platform_info']} · Python {meta['python_version']} · "
        f"SQLite {meta['sqlite_version']} · {meta['measured_trials']} trials/point (IQR shaded)",
        ha="center",
        fontsize=9,
        color="#4B5563",
    )

    fig.tight_layout(rect=(0.0, 0.0, 1.0, 0.93))
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_path, dpi=180)
    plt.close(fig)
    print(f"Saved plot to {out_path}", flush=True)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Deterministic A/B scaling benchmark for Discovery Net SQLite commits."
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    run_p = subparsers.add_parser("run", help="Run the benchmark on the current checkout.")
    run_p.add_argument("--label", default="", help="Arm label (e.g. 'main' or 'append-only').")
    run_p.add_argument("--out", required=True, help="Output JSON path (updated incrementally).")
    run_p.add_argument(
        "--sizes",
        nargs="+",
        default=list(DEFAULT_SIZES),
        help="Ledger sizes (e.g. 256 1k 4k 16k 64k 256k 1m 4m ... 1b).",
    )
    run_p.add_argument(
        "--timeout-seconds",
        type=float,
        default=2.5,
        help="Hard per-commit timeout in seconds (default: 2.5).",
    )
    run_p.add_argument(
        "--trials",
        type=int,
        default=5,
        help="Measured commits per (size, workload) point (default: 5).",
    )
    run_p.add_argument(
        "--warmup",
        type=int,
        default=1,
        help="Warmup commits per point before timing (default: 1).",
    )
    run_p.add_argument(
        "--max-disk-gb",
        type=float,
        default=4.0,
        help="Safety cap on estimated SQLite DB size in GiB (default: 4.0).",
    )
    run_p.add_argument(
        "--db-dir",
        default=None,
        help="Optional directory for temporary benchmark SQLite database.",
    )

    plot_p = subparsers.add_parser("plot", help="Plot one or more saved benchmark JSON arms.")
    plot_p.add_argument("inputs", nargs="+", help="One or more JSON files produced by `run`.")
    plot_p.add_argument("--out", required=True, help="Output PNG/SVG path.")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "run":
        return run_benchmark(args)
    return plot_runs(args)


if __name__ == "__main__":
    raise SystemExit(main())
