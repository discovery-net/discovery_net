#!/usr/bin/env python3
"""Phase-level overhead benchmark for two trivial Mathlib statement fixtures.

Measures Discovery Net's own Lean 4.36.0 verification wrapper overhead against
a bare ``lean --stdin`` baseline on two minimal Mathlib statement fixtures:

1. ``riemann_hypothesis_narrow``: a single-module import
   (``import Mathlib.NumberTheory.LSeries.RiemannZeta``) with the explicit
   Riemann Hypothesis proposition and ``by sorry``. Also supports an optional
   mismatched-proof check (``fake_rh_proof``) targeting that sealed statement
   to exercise ``handleVerifyProof`` without statement sealing.
2. ``collatz_import_mathlib``: a monolithic ``import Mathlib`` statement
   defining ``collatzStep`` and ``collatz_conjecture ... := by sorry``.

Why this benchmark exists:
    When the Lean statement itself is trivial, Lean elaboration stays small so
    Discovery Net's fixed verification overhead stands out clearly rather than
    being buried under tactic noise. An earlier live check of
    ``RiemannHypothesis`` took ~53s through ``LeanArtifactChecker`` versus
    ~5.4s in bare ``lean --stdin``. This benchmark decomposes that gap into
    ``warm_up_ms`` (toolchain discovery, checker binary build, Mathlib Git pin
    validation, sandbox probe), ``preflight_ms`` (transitive Mathlib ``.olean``
    BFS), ``compile_ms`` (``lean --threads=1`` compile and staging),
    ``kernel_ms`` (kernel replay and statement sealing), and ``finalize_ms``
    (bundle encode/decode/SHA-256), alongside zero-compile ``replay`` and
    sandboxed execution headroom relative to the default 60s attempt cap and
    2 GiB RSS ceiling. It gives a repeatable before/after baseline for
    optimizing ``discovery_net.verification.lean``.

What this benchmark should NOT be used for:
    - Do NOT wire it into CI: it requires an operator-provisioned full local
      Mathlib ``v4.36.0`` checkout and cache (CI caches only
      ``Mathlib.Tactic.NormNum.Prime``).
    - Do NOT treat it as a bulk ``formal-conjectures`` corpus benchmark or
      extrapolate its timings linearly to thousands of problems.
    - Do NOT use it to evaluate heavy tactic-proof elaboration, deep multi-node
      dependency DAG closures, ``CheckSession`` cache reuse, or refutation
      checking; those require non-trivial proof/DAG fixtures (see
      ``benchmarks/lean_bench.py`` for pure-Python and ``Init``-only DAG paths).
    - Do NOT compare raw wall-clock numbers across machines, OS page-cache
      states, concurrent CPU/memory load, or different Mathlib revisions;
      always record host metadata and compare ``overhead_ms`` deltas measured
      under matching conditions.

Usage:
    # Run both fixtures (unsandboxed + sandboxed) and save JSON results
    .venv/bin/python benchmarks/mathlib_statement_bench.py run \\
        --mathlib-root /path/to/mathlib4 \\
        --include-sandboxed \\
        --out benchmarks/results/mathlib-statement-bench.json

    # Compare a baseline and candidate JSON report side by side
    .venv/bin/python benchmarks/mathlib_statement_bench.py compare \\
        base.json cand.json

Notes:
    This module performs no modifications to ``src/discovery_net/``. It wraps
    internal helpers in ``discovery_net.verification.lean._checker`` inside a
    ``try/finally`` context strictly within the benchmark process to record
    phase durations without changing verifier behavior.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import resource
import statistics
import subprocess
import sys
import time
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final, Literal, assert_never, cast

_REPO_ROOT = Path(__file__).resolve().parent.parent
_SRC_ROOT = _REPO_ROOT / "src"
if str(_SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(_SRC_ROOT))

from discovery_net.verification.budget import Budget, Limits  # noqa: E402
from discovery_net.verification.checking.backends import (  # noqa: E402
    Binding,
    CheckedBundle,
    CheckRequest,
    CompileResult,
    ReplayResult,
)
from discovery_net.verification.lean import (  # noqa: E402
    LeanArtifactChecker,
    LeanCheckerConfig,
)
from discovery_net.verification.lean import _checker as _checker_mod  # noqa: E402
from discovery_net.verification.lean._config import DEFAULT_MEMORY_MAX_BYTES  # noqa: E402
from discovery_net.verification.models import (  # noqa: E402
    Checked,
    Claim,
    Incomplete,
    Proof,
    Ref,
    Rejected,
    Source,
)

_NS_PER_MS: Final[float] = 1_000_000.0
_TOOLCHAIN: Final[str] = "leanprover/lean4:v4.36.0"
_DEFAULT_ATTEMPT_CAP_S: Final[float] = 60.0
_DEFAULT_TIMEOUT_S: Final[float] = 180.0
_LIMIT_WORK: Final[int] = 10_000_000
_LIMIT_BYTES: Final[int] = 512 * 1024 * 1024
_PHASE_KEYS: Final[tuple[str, ...]] = ("preflight_ms", "compile_ms", "kernel_ms", "finalize_ms")

type FixtureName = Literal["riemann_hypothesis_narrow", "collatz_import_mathlib"]


@dataclass(frozen=True, slots=True)
class StatementFixture:
    """Self-contained Lean 4.36.0 statement fixture for overhead profiling."""

    name: FixtureName
    import_kind: Literal["narrow", "monolithic"]
    entrypoint: str
    declaration: str
    content: bytes


FIXTURES: Final[tuple[StatementFixture, ...]] = (
    StatementFixture(
        name="riemann_hypothesis_narrow",
        import_kind="narrow",
        entrypoint="Bench/RiemannHypothesis.lean",
        declaration="Bench.RiemannHypothesis.riemann_hypothesis",
        content=(
            "import Mathlib.NumberTheory.LSeries.RiemannZeta\n\n"
            "namespace Bench.RiemannHypothesis\n\n"
            "theorem riemann_hypothesis :\n"
            "    ∀ (s : ℂ),\n"  # noqa: RUF001
            "      riemannZeta s = 0 →\n"
            "      ¬(∃ n : ℕ, s = -2 * (n + 1)) →\n"  # noqa: RUF001
            "      s ≠ 1 →\n"
            "      s.re = 1 / 2 := by\n"
            "  sorry\n\n"
            "end Bench.RiemannHypothesis\n"
        ).encode(),
    ),
    StatementFixture(
        name="collatz_import_mathlib",
        import_kind="monolithic",
        entrypoint="Bench/CollatzConjecture.lean",
        declaration="Bench.CollatzConjecture.collatz_conjecture",
        content=(
            "import Mathlib\n\n"
            "namespace Bench.CollatzConjecture\n\n"
            "def collatzStep (n : ℕ) : ℕ :=\n"  # noqa: RUF001
            "  if Even n then n / 2 else 3 * n + 1\n\n"
            "theorem collatz_conjecture (n : ℕ) (hn : n > 0) : "  # noqa: RUF001
            "∃ m, collatzStep^[m] n = 1 := by\n"
            "  sorry\n\n"
            "end Bench.CollatzConjecture\n"
        ).encode(),
    ),
)

_FAKE_RH_PROOF_SOURCE: Final[bytes] = b"theorem fake_rh : True := trivial\n"


@dataclass(frozen=True, slots=True)
class RunConfig:
    """Validated runtime settings shared across benchmark runs."""

    lean_bin: str
    mathlib_root: Path
    trials: int
    timeout_seconds: float
    include_sandboxed: bool
    include_fake_proof: bool
    label: str


@dataclass(frozen=True, slots=True)
class PhaseBreakdown:
    """Wall-clock breakdown (ms) of one ``compile_and_check`` or ``replay`` call."""

    outcome: str
    total_ms: float
    preflight_ms: float
    compile_ms: float
    kernel_ms: float
    finalize_ms: float
    unattributed_ms: float


@dataclass(frozen=True, slots=True)
class FixtureModeResult:
    """Aggregated timings for one fixture under one confinement mode."""

    fixture: str
    import_kind: str
    mode: Literal["unsandboxed", "sandboxed"]
    raw_lean_ms: float | None
    warm_up_ms: float
    compile_calls: list[PhaseBreakdown]
    replay_calls: list[PhaseBreakdown]
    compile_median_ms: float
    replay_median_ms: float
    overhead_ms: float | None
    overhead_ratio: float | None
    exceeds_default_60s_cap: bool
    fake_proof_call: PhaseBreakdown | None


@dataclass(frozen=True, slots=True)
class BenchReport:
    """Serializable benchmark report with host metadata and fixture results."""

    schema_version: int
    label: str
    created_at_utc: str
    git_sha: str
    git_branch: str
    git_dirty: bool
    host: dict[str, Any]
    lean_version: str
    mathlib_commit: str
    timeout_seconds: float
    default_attempt_cap_seconds: float
    default_sandbox_memory_bytes: int
    trials: int
    results: list[FixtureModeResult]


def _make_budget(seconds: float) -> Budget:
    return Budget(Limits(work=_LIMIT_WORK, transient_bytes=_LIMIT_BYTES, seconds=seconds))


def _find_pinned_lean_436(explicit: str | None) -> str:
    if explicit is not None:
        return explicit
    candidates = [
        Path.home() / ".elan" / "toolchains" / "leanprover--lean4---v4.36.0" / "bin" / "lean",
    ]
    if on_path := shutil_which("lean"):
        candidates.append(Path(on_path))
    for cand in candidates:
        if not cand.is_file():
            continue
        proc = subprocess.run([str(cand), "--version"], capture_output=True, text=True, check=False)
        if proc.returncode == 0 and "4.36.0" in proc.stdout:
            return str(cand)
    raise RuntimeError("Pinned Lean 4.36.0 executable not found; pass --lean-binary.")


def shutil_which(name: str) -> str | None:
    for entry in os.environ.get("PATH", "").split(os.pathsep):
        cand = Path(entry) / name
        if cand.is_file() and os.access(cand, os.X_OK):
            return str(cand)
    return None


def _cmd_output(args: Sequence[str], *, cwd: Path | None = None) -> str:
    try:
        out = subprocess.check_output(args, cwd=cwd, stderr=subprocess.DEVNULL, text=True)
        return out.strip()
    except (OSError, subprocess.SubprocessError):
        return "unknown"


def _concurrent_lean_count() -> int:
    try:
        out = subprocess.check_output(["ps", "-ax", "-o", "comm="], text=True)
    except (OSError, subprocess.SubprocessError):
        return -1
    return sum(1 for line in out.splitlines() if Path(line.strip()).name == "lean")


def _physical_memory_bytes() -> int | None:
    if sys.platform == "darwin":
        raw = _cmd_output(["sysctl", "-n", "hw.memsize"])
        return int(raw) if raw.isdigit() else None
    try:
        pages = os.sysconf("SC_PHYS_PAGES")
        size = os.sysconf("SC_PAGE_SIZE")
        return pages * size
    except (OSError, ValueError):
        return None


def _host_metadata() -> dict[str, Any]:
    load1, load5, load15 = os.getloadavg()
    rusage = resource.getrusage(resource.RUSAGE_CHILDREN)
    rss_bytes = rusage.ru_maxrss if sys.platform == "darwin" else rusage.ru_maxrss * 1024
    return {
        "platform": platform.platform(),
        "machine": platform.machine(),
        "cpu_count": os.cpu_count(),
        "memory_bytes": _physical_memory_bytes(),
        "python_version": platform.python_version(),
        "load_avg": [round(load1, 2), round(load5, 2), round(load15, 2)],
        "concurrent_lean_procs_at_start": _concurrent_lean_count(),
        "initial_child_max_rss_bytes": rss_bytes,
    }


def _compute_lean_path(mathlib_root: Path) -> str:
    proc = subprocess.run(
        ["lake", "env", "printenv", "LEAN_PATH"],
        cwd=mathlib_root,
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _measure_raw_lean_ms(
    fixture: StatementFixture, lean_bin: str, lean_path: str, timeout_s: float
) -> float | None:
    env = os.environ.copy()
    env["LEAN_PATH"] = lean_path
    t0 = time.perf_counter_ns()
    try:
        proc = subprocess.run(
            [lean_bin, "-D", "autoImplicit=false", "-D", "relaxedAutoImplicit=false", "--stdin"],
            input=fixture.content,
            env=env,
            capture_output=True,
            timeout=timeout_s,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return None
    elapsed_ms = (time.perf_counter_ns() - t0) / _NS_PER_MS
    return round(elapsed_ms, 3) if proc.returncode == 0 else None


def _wrap_phase[T](totals: dict[str, float], key: str, fn: Callable[..., T]) -> Callable[..., T]:
    def _timed(*args: Any, **kwargs: Any) -> T:
        t0 = time.perf_counter_ns()
        try:
            return fn(*args, **kwargs)
        finally:
            totals[key] += (time.perf_counter_ns() - t0) / _NS_PER_MS

    return _timed


@contextmanager
def _capture_phases() -> Iterator[dict[str, float]]:
    totals = {key: 0.0 for key in _PHASE_KEYS}
    targets = (
        ("_check_mathlib_preflight", "preflight_ms"),
        ("compile_sources", "compile_ms"),
        ("run_kernel_checker", "kernel_ms"),
        ("finalize_compile", "finalize_ms"),
        ("finalize_replay", "finalize_ms"),
    )
    ns = _checker_mod.__dict__
    saved = {attr: ns[attr] for attr, _ in targets}
    for attr, key in targets:
        ns[attr] = _wrap_phase(totals, key, saved[attr])
    try:
        yield totals
    finally:
        for attr, orig in saved.items():
            ns[attr] = orig


def _format_outcome(result: CompileResult | ReplayResult) -> str:
    match result:
        case CheckedBundle():
            return "CheckedBundle"
        case Checked():
            return "Checked"
        case Rejected(cause=cause):
            return f"Rejected({cause})"
        case Incomplete(cause=cause):
            return f"Incomplete({cause})"
        case unreachable:
            assert_never(unreachable)


def _build_breakdown(
    result: CompileResult | ReplayResult, total_ms: float, totals: dict[str, float]
) -> PhaseBreakdown:
    accounted = sum(totals.values())
    return PhaseBreakdown(
        outcome=_format_outcome(result),
        total_ms=round(total_ms, 3),
        preflight_ms=round(totals["preflight_ms"], 3),
        compile_ms=round(totals["compile_ms"], 3),
        kernel_ms=round(totals["kernel_ms"], 3),
        finalize_ms=round(totals["finalize_ms"], 3),
        unattributed_ms=round(max(0.0, total_ms - accounted), 3),
    )


def _statement_request(fixture: StatementFixture) -> CheckRequest:
    src = Source(path=fixture.entrypoint, content=fixture.content)
    claim = Claim(
        ref=Ref(f"bench:{fixture.name}"),
        toolchain=_TOOLCHAIN,
        entrypoint=fixture.entrypoint,
        declaration=fixture.declaration,
        sources=(src,),
    )
    return CheckRequest(claim, (src,), ())


def _fake_proof_request(stmt_req: CheckRequest, stmt_bundle: CheckedBundle) -> CheckRequest:
    p_src = Source(path="Bench/FakeRH.lean", content=_FAKE_RH_PROOF_SOURCE)
    proof = Proof(
        ref=Ref("bench:fake_rh_proof"),
        toolchain=_TOOLCHAIN,
        entrypoint="Bench/FakeRH.lean",
        declaration="fake_rh",
        sources=(p_src,),
        target=stmt_req.artifact.ref,
    )
    binding = Binding(stmt_req.artifact.ref, "target", stmt_bundle.checked, stmt_bundle.bundle)
    return CheckRequest(proof, (p_src,), (binding,))


def _run_fixture_mode(
    fixture: StatementFixture,
    cfg: RunConfig,
    mode: Literal["unsandboxed", "sandboxed"],
    raw_lean_ms: float | None,
) -> FixtureModeResult:
    checker_cfg = LeanCheckerConfig(
        lean_binary=cfg.lean_bin,
        mathlib_root=cfg.mathlib_root,
        allow_unsandboxed=(mode == "unsandboxed"),
        timeout_seconds=cfg.timeout_seconds,
    )
    stmt_req = _statement_request(fixture)
    compile_calls: list[PhaseBreakdown] = []
    replay_calls: list[PhaseBreakdown] = []
    fake_call: PhaseBreakdown | None = None
    last_bundle: CheckedBundle | None = None
    with LeanArtifactChecker(checker_cfg) as checker:
        t_warm = time.perf_counter_ns()
        warm_err = checker.warm_up(budget=_make_budget(cfg.timeout_seconds))
        warm_up_ms = round((time.perf_counter_ns() - t_warm) / _NS_PER_MS, 3)
        if warm_err is not None:
            compile_calls.append(
                PhaseBreakdown(
                    _format_outcome(warm_err), warm_up_ms, 0.0, 0.0, 0.0, 0.0, warm_up_ms
                )
            )
            return FixtureModeResult(
                fixture=fixture.name,
                import_kind=fixture.import_kind,
                mode=mode,
                raw_lean_ms=raw_lean_ms,
                warm_up_ms=warm_up_ms,
                compile_calls=compile_calls,
                replay_calls=replay_calls,
                compile_median_ms=0.0,
                replay_median_ms=0.0,
                overhead_ms=None,
                overhead_ratio=None,
                exceeds_default_60s_cap=False,
                fake_proof_call=None,
            )
        for _ in range(cfg.trials):
            with _capture_phases() as totals:
                t0 = time.perf_counter_ns()
                comp_res = checker.compile_and_check(
                    stmt_req, budget=_make_budget(cfg.timeout_seconds)
                )
                comp_ms = (time.perf_counter_ns() - t0) / _NS_PER_MS
            compile_calls.append(_build_breakdown(comp_res, comp_ms, totals))
            if not isinstance(comp_res, CheckedBundle):
                continue
            last_bundle = comp_res
            with _capture_phases() as rep_totals:
                t1 = time.perf_counter_ns()
                rep_res = checker.replay(
                    stmt_req, comp_res.bundle, budget=_make_budget(cfg.timeout_seconds)
                )
                rep_ms = (time.perf_counter_ns() - t1) / _NS_PER_MS
            replay_calls.append(_build_breakdown(rep_res, rep_ms, rep_totals))
        if (
            cfg.include_fake_proof
            and fixture.name == "riemann_hypothesis_narrow"
            and last_bundle is not None
        ):
            proof_req = _fake_proof_request(stmt_req, last_bundle)
            with _capture_phases() as p_totals:
                t2 = time.perf_counter_ns()
                p_res = checker.compile_and_check(
                    proof_req, budget=_make_budget(cfg.timeout_seconds)
                )
                p_ms = (time.perf_counter_ns() - t2) / _NS_PER_MS
            fake_call = _build_breakdown(p_res, p_ms, p_totals)
    c_med = round(statistics.median(c.total_ms for c in compile_calls), 3) if compile_calls else 0.0
    r_med = round(statistics.median(r.total_ms for r in replay_calls), 3) if replay_calls else 0.0
    overhead_ms = (
        round(c_med - raw_lean_ms, 3) if raw_lean_ms is not None and compile_calls else None
    )
    ratio = (
        round(c_med / raw_lean_ms, 2)
        if raw_lean_ms is not None and raw_lean_ms > 0.0 and compile_calls
        else None
    )
    return FixtureModeResult(
        fixture=fixture.name,
        import_kind=fixture.import_kind,
        mode=mode,
        raw_lean_ms=raw_lean_ms,
        warm_up_ms=warm_up_ms,
        compile_calls=compile_calls,
        replay_calls=replay_calls,
        compile_median_ms=c_med,
        replay_median_ms=r_med,
        overhead_ms=overhead_ms,
        overhead_ratio=ratio,
        exceeds_default_60s_cap=c_med > (_DEFAULT_ATTEMPT_CAP_S * 1000.0),
        fake_proof_call=fake_call,
    )


def _print_summary(report: BenchReport) -> None:
    print(f"=== Mathlib Statement Bench: {report.label} ===")
    print(
        f"Lean: {report.lean_version} | Mathlib: {report.mathlib_commit[:12]} | "
        f"Load: {report.host['load_avg']} | Concurrent lean: "
        f"{report.host['concurrent_lean_procs_at_start']}"
    )
    header = (
        f"{'Fixture':<26} | {'Mode':<11} | {'Raw ms':>8} | {'Warm ms':>8} | "
        f"{'Comp ms':>8} | {'Repl ms':>8} | {'Ovh x':>6} | {'Status'}"
    )
    print(header)
    print("-" * len(header))
    for item in report.results:
        raw_col = f"{item.raw_lean_ms:>8.1f}" if item.raw_lean_ms is not None else "    fail"
        ratio_col = f"{item.overhead_ratio:>5.2f}x" if item.overhead_ratio is not None else "   n/a"
        status = item.compile_calls[-1].outcome if item.compile_calls else "none"
        print(
            f"{item.fixture:<26} | {item.mode:<11} | {raw_col} | {item.warm_up_ms:>8.1f} | "
            f"{item.compile_median_ms:>8.1f} | {item.replay_median_ms:>8.1f} | "
            f"{ratio_col} | {status}"
        )
        if item.compile_calls:
            c0 = item.compile_calls[-1]
            print(
                f"  compile phases: preflight={c0.preflight_ms:.1f}ms "
                f"compile={c0.compile_ms:.1f}ms kernel+seal={c0.kernel_ms:.1f}ms "
                f"finalize={c0.finalize_ms:.1f}ms other={c0.unattributed_ms:.1f}ms"
            )
        if item.replay_calls:
            r0 = item.replay_calls[-1]
            print(
                f"  replay phases:  preflight={r0.preflight_ms:.1f}ms "
                f"kernel+seal={r0.kernel_ms:.1f}ms finalize={r0.finalize_ms:.1f}ms "
                f"other={r0.unattributed_ms:.1f}ms"
            )
        if item.fake_proof_call is not None:
            fp = item.fake_proof_call
            print(
                f"  fake_rh proof:  total={fp.total_ms:.1f}ms preflight={fp.preflight_ms:.1f}ms "
                f"compile={fp.compile_ms:.1f}ms kernel={fp.kernel_ms:.1f}ms -> {fp.outcome}"
            )


def run_benchmark(args: argparse.Namespace) -> int:
    """Runs the Mathlib statement fixtures and optionally saves JSON output."""
    lean_bin = _find_pinned_lean_436(args.lean_binary)
    mathlib_root = Path(args.mathlib_root).expanduser().resolve()
    sha = _cmd_output(["git", "-C", str(_REPO_ROOT), "rev-parse", "--short=10", "HEAD"])
    branch = _cmd_output(["git", "-C", str(_REPO_ROOT), "rev-parse", "--abbrev-ref", "HEAD"])
    dirty = bool(_cmd_output(["git", "-C", str(_REPO_ROOT), "status", "--porcelain"]))
    cfg = RunConfig(
        lean_bin=lean_bin,
        mathlib_root=mathlib_root,
        trials=args.trials,
        timeout_seconds=args.timeout_seconds,
        include_sandboxed=args.include_sandboxed,
        include_fake_proof=not args.skip_fake_proof,
        label=args.label or f"{branch}@{sha}",
    )
    host = _host_metadata()
    lean_path = _compute_lean_path(mathlib_root)
    modes: tuple[Literal["unsandboxed", "sandboxed"], ...] = (
        ("unsandboxed", "sandboxed") if cfg.include_sandboxed else ("unsandboxed",)
    )
    results: list[FixtureModeResult] = []
    for fixture in FIXTURES:
        raw_ms = _measure_raw_lean_ms(fixture, cfg.lean_bin, lean_path, cfg.timeout_seconds)
        for mode in modes:
            results.append(_run_fixture_mode(fixture, cfg, mode, raw_ms))
    report = BenchReport(
        schema_version=1,
        label=cfg.label,
        created_at_utc=datetime.now(UTC).isoformat(),
        git_sha=sha,
        git_branch=branch,
        git_dirty=dirty,
        host=host,
        lean_version=_cmd_output([cfg.lean_bin, "--version"]),
        mathlib_commit=_cmd_output(["git", "-C", str(mathlib_root), "rev-parse", "HEAD"]),
        timeout_seconds=cfg.timeout_seconds,
        default_attempt_cap_seconds=_DEFAULT_ATTEMPT_CAP_S,
        default_sandbox_memory_bytes=DEFAULT_MEMORY_MAX_BYTES,
        trials=cfg.trials,
        results=results,
    )
    _print_summary(report)
    if args.out is not None:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(asdict(report), indent=2) + "\n", encoding="utf-8")
        print(f"\nSaved report to {out_path}")
    return 0


def compare_reports(args: argparse.Namespace) -> int:
    """Compares two saved Mathlib statement benchmark JSON reports."""
    base = cast(dict[str, Any], json.loads(Path(args.baseline).read_text(encoding="utf-8")))
    cand = cast(dict[str, Any], json.loads(Path(args.candidate).read_text(encoding="utf-8")))
    base_map = {(r["fixture"], r["mode"]): r for r in base["results"]}
    cand_map = {(r["fixture"], r["mode"]): r for r in cand["results"]}
    print(f"=== Compare: {base['label']} -> {cand['label']} ===")
    print(
        f"{'Fixture':<26} | {'Mode':<11} | {'Base ms':>9} | {'Cand ms':>9} | "
        f"{'Warm %':>8} | {'Comp %':>8}"
    )
    print("-" * 86)
    for key in sorted(set(base_map) | set(cand_map)):
        b, c = base_map.get(key), cand_map.get(key)
        if b is None or c is None:
            print(f"{key[0]:<26} | {key[1]:<11} | {'missing':>9} | {'missing':>9}")
            continue
        warm_d = (
            f"{(c['warm_up_ms'] - b['warm_up_ms']) / b['warm_up_ms'] * 100:+.1f}%"
            if b["warm_up_ms"] > 0
            else "n/a"
        )
        base_comp, cand_comp = b["compile_median_ms"], c["compile_median_ms"]
        comp_d = f"{(cand_comp - base_comp) / base_comp * 100:+.1f}%" if base_comp > 0 else "n/a"
        print(
            f"{key[0]:<26} | {key[1]:<11} | {b['compile_median_ms']:>9.1f} | "
            f"{c['compile_median_ms']:>9.1f} | {warm_d:>8} | {comp_d:>8}"
        )
    return 0


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    run_p = subparsers.add_parser("run", help="run the two Mathlib statement fixtures")
    run_p.add_argument("--mathlib-root", required=True, help="pinned Mathlib v4.36.0 checkout")
    run_p.add_argument("--lean-binary", help="path to Lean 4.36.0 binary (auto-detected via elan)")
    run_p.add_argument("--trials", type=int, default=1, help="measured trials per fixture/mode")
    run_p.add_argument(
        "--timeout-seconds",
        type=float,
        default=_DEFAULT_TIMEOUT_S,
        help="per-subprocess timeout ceiling (default: 180s)",
    )
    run_p.add_argument(
        "--include-sandboxed",
        action="store_true",
        help="also measure OS-sandboxed execution (Seatbelt / bwrap)",
    )
    run_p.add_argument(
        "--skip-fake-proof",
        action="store_true",
        help="skip the mismatched fake_rh proof check against RiemannHypothesis",
    )
    run_p.add_argument("--label", help="run label (default: <branch>@<sha>)")
    run_p.add_argument("--out", help="path to write JSON results")
    cmp_p = subparsers.add_parser("compare", help="compare two saved JSON reports")
    cmp_p.add_argument("baseline", help="baseline JSON report")
    cmp_p.add_argument("candidate", help="candidate JSON report")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Parses CLI arguments and runs the requested subcommand."""
    args = _build_parser().parse_args(argv)
    if args.command == "run":
        return run_benchmark(args)
    return compare_reports(args)


if __name__ == "__main__":
    raise SystemExit(main())
