#!/usr/bin/env python3
"""Benchmark suite for verification.lean bundle codec, staging, and replay paths.

Usage:
    # 1. Run all CI-safe pure-Python + mock-runner scenarios with threshold assertions
    .venv/bin/python benchmarks/lean_bench.py run --assert-thresholds

    # 2. Save baseline and candidate JSON reports, then compare side by side
    .venv/bin/python benchmarks/lean_bench.py run --label base --out base.json
    .venv/bin/python benchmarks/lean_bench.py run --label cand --out cand.json
    .venv/bin/python benchmarks/lean_bench.py compare base.json cand.json

    # 3. Render a comparison chart (requires optional matplotlib)
    python3 benchmarks/lean_bench.py plot base.json cand.json --out bench.png

    # 4. Run optional live Lean 4.36.0 compile_and_check vs zero-compile replay benchmark
    .venv/bin/python benchmarks/lean_bench.py run --live-lean

    # 5. Run optional cold ephemeral vs. persistent checker-cache warm_up benchmark
    .venv/bin/python benchmarks/lean_bench.py run --live-warmup-cache --trials 3
"""

import argparse
import gc
import hashlib
import importlib
import json
import math
import os
import platform
import shutil
import statistics
import struct
import subprocess
import sys
import tempfile
import time
import tracemalloc
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Final, Literal, Protocol, cast

_REPO_ROOT = Path(__file__).resolve().parent.parent
_SRC_ROOT = _REPO_ROOT / "src"
if str(_SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(_SRC_ROOT))

from discovery_net.verification.budget import Budget, Limits  # noqa: E402
from discovery_net.verification.checking.backends import (  # noqa: E402
    Binding,
    CheckedBundle,
    CheckRequest,
)
from discovery_net.verification.lean import (  # noqa: E402
    LeanArtifactChecker,
    LeanCheckerConfig,
)
from discovery_net.verification.lean._bundle import (  # noqa: E402
    BundleFileInput,
    BundleMetadata,
    decode_bundle,
    encode_bundle,
)
from discovery_net.verification.lean._paths import (  # noqa: E402
    BUNDLE_MAGIC,
    OLEAN_MAGIC,
    BundleError,
)
from discovery_net.verification.lean._runner import (  # noqa: E402
    _ProcessExited,
    _ProcessOutcome,
    _ProcessOutputExceeded,
    _ProcessSandboxUnavailable,
    _ProcessSpec,
    _ProcessTimedOut,
)
from discovery_net.verification.lean._toolchain import (  # noqa: E402
    _DiscoveredLean,
    _ToolchainInfo,
)
from discovery_net.verification.lean._workspace import (  # noqa: E402
    _Workspace,
    set_tree_readonly,
    write_new_file,
)
from discovery_net.verification.models import (  # noqa: E402
    Claim,
    Definition,
    Incomplete,
    Proof,
    Ref,
    Source,
)

type ScenarioName = Literal[
    "bundle_decode_large_payload",
    "bundle_oversized_header_reject",
    "bundle_path_traversal_reject",
    "bundle_corrupt_checksum_reject",
    "workspace_stage_and_cleanup",
    "mock_runner_output_bomb_abort",
    "replay_no_compile_guard",
]

SCENARIO_NAMES: Final[tuple[ScenarioName, ...]] = (
    "bundle_decode_large_payload",
    "bundle_oversized_header_reject",
    "bundle_path_traversal_reject",
    "bundle_corrupt_checksum_reject",
    "workspace_stage_and_cleanup",
    "mock_runner_output_bomb_abort",
    "replay_no_compile_guard",
)
_NS_PER_MS: Final[float] = 1_000_000.0
_KIB: Final[int] = 1024
_MIB: Final[int] = 1_048_576
_MAX_RETAINED_BYTES: Final[int] = 16_384
_FAKE_FP_HEX: Final[str] = (b"\xab" * 32).hex()
_FAKE_OLEAN: Final[bytes] = OLEAN_MAGIC + b"\x00" * 27
_FAKE_SEALED: Final[bytes] = OLEAN_MAGIC + b"\x01" * 27
_TOOLCHAIN: Final[str] = "v4.36.0"


@dataclass(frozen=True, slots=True)
class ScenarioSpec:
    """Default sizes and CI-safe regression thresholds for one Lean benchmark scenario."""

    size_small: int
    size_large: int
    max_median_ms: float
    max_scaling_ratio: float
    max_peak_bytes: int


_SPECS: Final[dict[ScenarioName, ScenarioSpec]] = {
    "bundle_decode_large_payload": ScenarioSpec(512, 1024, 40.0, 3.2, 128 * _KIB),
    "bundle_oversized_header_reject": ScenarioSpec(512, 1024, 30.0, 3.2, 64 * _KIB),
    "bundle_path_traversal_reject": ScenarioSpec(512, 1024, 80.0, 3.2, 128 * _KIB),
    "bundle_corrupt_checksum_reject": ScenarioSpec(512, 1024, 40.0, 3.2, 128 * _KIB),
    "workspace_stage_and_cleanup": ScenarioSpec(32, 64, 150.0, 3.2, 256 * _KIB),
    "mock_runner_output_bomb_abort": ScenarioSpec(8, 16, 250.0, 3.2, 256 * _KIB),
    "replay_no_compile_guard": ScenarioSpec(8, 16, 350.0, 3.2, 256 * _KIB),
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
    live_lean: bool
    live_warmup_cache: bool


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
class LiveLeanSummary:
    """Comparison of live Lean 4.36.0 compile_and_check versus zero-compile replay."""

    lean_binary: str
    trials: int
    compile_median_ms: float
    replay_median_ms: float
    speedup: float
    sandbox_policy_tag: str
    sandbox_probe_ms: float
    sandboxed_compile_median_ms: float
    sandboxed_replay_median_ms: float
    sandboxed_speedup: float


@dataclass(frozen=True, slots=True)
class WarmUpCacheModeResult:
    """Cold ephemeral vs. persistent SHA-256-verified checker cache ``warm_up`` timings."""

    mode: Literal["unsandboxed", "sandboxed"]
    sandbox_policy_tag: str
    trials: int
    cold_ephemeral_median_ms: float
    cold_cache_populate_ms: float
    warm_cache_hit_median_ms: float
    speedup_vs_ephemeral: float
    cache_entry_bytes: int
    checker_executable_bytes: int
    post_warmup_verify_ok: bool


@dataclass(frozen=True, slots=True)
class WarmUpCacheSummary:
    """Isolated cold-vs-cached ``warm_up`` benchmark summary (zero Mathlib imports)."""

    lean_binary: str
    load_avg_1m: float | None
    modes: tuple[WarmUpCacheModeResult, ...]


@dataclass(frozen=True, slots=True)
class BenchmarkReport:
    """Self-describing JSON report for a complete Lean benchmark run."""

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
    live_lean: LiveLeanSummary | None = None
    warmup_cache: WarmUpCacheSummary | None = None


class _PlotAxes(Protocol):
    bar: Callable[..., object]
    set_xticklabels: Callable[..., object]
    grid: Callable[..., object]
    legend: Callable[..., object]

    def set_xticks(self, _ticks: Sequence[int]) -> object: ...
    def set_title(self, _label: str) -> object: ...
    def set_ylabel(self, _ylabel: str) -> object: ...


class _PlotFigure(Protocol):
    suptitle: Callable[..., object]

    def tight_layout(self) -> object: ...
    def savefig(self, _fname: Path) -> object: ...


class _MatplotlibModule(Protocol):
    def use(self, _backend: str) -> None: ...


class _PyplotModule(Protocol):
    subplots: Callable[..., tuple[_PlotFigure, tuple[_PlotAxes, _PlotAxes]]]


def _budget(work: int = 10_000_000) -> Budget:
    return Budget(Limits(work=work, transient_bytes=64 * _MIB, seconds=600.0))


def _encode_payload_bundle(payload_kib: int) -> bytes:
    blob = OLEAN_MAGIC + bytes(payload_kib * _KIB - len(OLEAN_MAGIC))
    meta = BundleMetadata(
        policy_fingerprint_hex=_FAKE_FP_HEX,
        role="definition",
        declaration=None,
        has_target=False,
        toolchain=_TOOLCHAIN,
        entrypoint_module="Main",
        self_order=("Main",),
        dep_instances=(),
        assumption_instances=(),
    )
    return encode_bundle(
        meta,
        (BundleFileInput("self_olean", "Main", blob),),
        max_bundle_bytes=16 * _MIB,
        max_olean_bytes=16 * _MIB,
        budget=_budget(),
    )


def _build_bundle_decode_large_payload(n_kib: int) -> _PreparedTrial:
    raw = _encode_payload_bundle(n_kib)
    run_budget = _budget()
    decoded_size = 0

    def _run() -> int:
        nonlocal decoded_size
        start = time.perf_counter_ns()
        dec = decode_bundle(
            raw, max_bundle_bytes=16 * _MIB, max_olean_bytes=16 * _MIB, budget=run_budget
        )
        decoded_size = dec.manifest.files[0].size
        return time.perf_counter_ns() - start

    def _verify() -> None:
        if decoded_size != n_kib * _KIB:
            raise AssertionError("bundle_decode_large_payload invariant failed")

    return _PreparedTrial(_run, _verify)


def _is_corrupt_bundle(raw: bytes, run_budget: Budget) -> bool:
    try:
        decode_bundle(raw, max_bundle_bytes=_MIB, max_olean_bytes=_MIB, budget=run_budget)
    except BundleError as err:
        return err.cause == "corrupt_bundle"
    return False


def _build_bundle_oversized_header_reject(n_iters: int) -> _PreparedTrial:
    hostile = BUNDLE_MAGIC + struct.pack("!I", 10 * _MIB) + b"x" * 64
    run_budget = _budget()
    rejected = 0

    def _run() -> int:
        nonlocal rejected
        start = time.perf_counter_ns()
        for _ in range(n_iters):
            if _is_corrupt_bundle(hostile, run_budget):
                rejected += 1
        return time.perf_counter_ns() - start

    def _verify() -> None:
        if rejected != n_iters:
            raise AssertionError("bundle_oversized_header_reject invariant failed")

    return _PreparedTrial(_run, _verify)


def _path_traversal_payload() -> bytes:
    manifest = {
        "policy_fingerprint_hex": _FAKE_FP_HEX,
        "role": "definition",
        "declaration": None,
        "has_target": False,
        "toolchain": _TOOLCHAIN,
        "entrypoint_module": "Main",
        "self_order": ["Main"],
        "dep_instances": [],
        "assumption_instances": [],
        "files": [
            {
                "kind": "self_olean",
                "module": "Main",
                "path": "../Evil.olean",
                "size": len(_FAKE_OLEAN),
                "sha256": hashlib.sha256(_FAKE_OLEAN).hexdigest(),
            }
        ],
    }
    m_bytes = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("ascii")
    return BUNDLE_MAGIC + struct.pack("!I", len(m_bytes)) + m_bytes + _FAKE_OLEAN


def _build_bundle_path_traversal_reject(n_iters: int) -> _PreparedTrial:
    hostile = _path_traversal_payload()
    run_budget = _budget()
    rejected = 0

    def _run() -> int:
        nonlocal rejected
        start = time.perf_counter_ns()
        for _ in range(n_iters):
            try:
                decode_bundle(
                    hostile, max_bundle_bytes=_MIB, max_olean_bytes=_MIB, budget=run_budget
                )
            except BundleError:
                rejected += 1
        return time.perf_counter_ns() - start

    def _verify() -> None:
        if rejected != n_iters:
            raise AssertionError("bundle_path_traversal_reject invariant failed")

    return _PreparedTrial(_run, _verify)


def _build_bundle_corrupt_checksum_reject(n_kib: int) -> _PreparedTrial:
    valid = _encode_payload_bundle(n_kib)
    corrupt = valid[:-1] + bytes([valid[-1] ^ 0xFF])
    run_budget = _budget()
    rejected = False

    def _run() -> int:
        nonlocal rejected
        start = time.perf_counter_ns()
        try:
            decode_bundle(
                corrupt, max_bundle_bytes=16 * _MIB, max_olean_bytes=16 * _MIB, budget=run_budget
            )
        except BundleError as err:
            rejected = err.cause == "corrupt_bundle"
        return time.perf_counter_ns() - start

    def _verify() -> None:
        if not rejected:
            raise AssertionError("bundle_corrupt_checksum_reject invariant failed")

    return _PreparedTrial(_run, _verify)


def _build_workspace_stage_and_cleanup(n_files: int) -> _PreparedTrial:
    base_dir = Path(tempfile.mkdtemp(prefix="dn_lean_bench_ws_"))
    names = tuple(f"Mod{idx}.olean" for idx in range(n_files))
    payload = _FAKE_OLEAN
    leaked_root: list[Path] = []

    def _run() -> int:
        start = time.perf_counter_ns()
        with _Workspace(base_dir) as ws:
            leaked_root.append(ws.root)
            for name in names:
                write_new_file(ws.ro_deps / name, payload)
            set_tree_readonly(ws.ro_deps)
        return time.perf_counter_ns() - start

    def _verify() -> None:
        leftover = any(p.exists() for p in leaked_root)
        shutil.rmtree(base_dir, ignore_errors=True)
        if leftover:
            raise AssertionError("workspace_stage_and_cleanup left workspace behind")

    return _PreparedTrial(_run, _verify)


class _BombMockRunner:
    __slots__ = ()

    @property
    def policy_tag(self) -> bytes:
        return b"bench-bomb-v1"

    def probe(self, *, budget: Budget) -> _ProcessSandboxUnavailable | _ProcessTimedOut | None:
        budget.check()
        return None

    def run(self, _spec: _ProcessSpec, *, budget: Budget) -> _ProcessOutcome:
        budget.charge(1)
        return _ProcessOutputExceeded(4096, 100_000)


class _ReplayMockRunner:
    __slots__ = ("compile_calls", "replay_calls", "ro_src_seen")

    def __init__(self) -> None:
        self.compile_calls = 0
        self.replay_calls = 0
        self.ro_src_seen = False

    @property
    def policy_tag(self) -> bytes:
        return b"bench-replay-v1"

    def probe(self, *, budget: Budget) -> _ProcessSandboxUnavailable | _ProcessTimedOut | None:
        budget.check()
        return None

    def run(self, spec: _ProcessSpec, *, budget: Budget) -> _ProcessOutcome:
        budget.charge(1)
        if "-o" in spec.args:
            self.compile_calls += 1
            Path(spec.args[spec.args.index("-o") + 1]).write_bytes(_FAKE_OLEAN)
            return _ProcessExited(0, b"", b"", 0)
        self.replay_calls += 1
        req_path = Path(spec.args[-1])
        req = json.loads(req_path.read_text(encoding="utf-8"))
        ws_root = req_path.parent.parent
        if any((ws_root / "ro_src").iterdir()):
            self.ro_src_seen = True
        if "sealed_out_path" in req:
            Path(req["sealed_out_path"]).write_bytes(_FAKE_SEALED)
        Path(req["type_repr_out_path"]).write_bytes(b"u=0;r=0\nconst(True,[])")
        Path(req["response_path"]).write_text('{"ok":true,"axioms":[]}\n', encoding="utf-8")
        return _ProcessExited(0, b"", b"", 0)


def _bench_toolchain(base_dir: Path) -> _ToolchainInfo:
    cdir = base_dir / "checker"
    cdir.mkdir(exist_ok=True)
    exe = cdir / "checker"
    exe.write_bytes(b"")
    lean = _DiscoveredLean("4.36.0", base_dir, base_dir, "/mock/lean")
    return _ToolchainInfo(lean, cdir, cdir / "Run.lean", exe)


def _build_mock_runner_output_bomb_abort(n_calls: int) -> _PreparedTrial:
    base_dir = Path(tempfile.mkdtemp(prefix="dn_lean_bench_bomb_"))
    checker = LeanArtifactChecker(
        LeanCheckerConfig(max_output_bytes=4096),
        _runner=_BombMockRunner(),
        _workspace_base=base_dir,
        _toolchain_info=_bench_toolchain(base_dir),
    )
    src = Source("Main.lean", b"theorem t : True := trivial\n")
    art = Definition(ref=Ref("d"), toolchain=_TOOLCHAIN, entrypoint="Main.lean", sources=(src,))
    req = CheckRequest(art, (src,), ())
    run_budget = _budget()
    aborted = 0

    def _run() -> int:
        nonlocal aborted
        start = time.perf_counter_ns()
        for _ in range(n_calls):
            if checker.compile_and_check(req, budget=run_budget) == Incomplete("output_limit"):
                aborted += 1
        return time.perf_counter_ns() - start

    def _verify() -> None:
        checker.close()
        shutil.rmtree(base_dir, ignore_errors=True)
        if aborted != n_calls:
            raise AssertionError("mock_runner_output_bomb_abort invariant failed")

    return _PreparedTrial(_run, _verify)


def _setup_replay_fixture(
    base_dir: Path,
) -> tuple[LeanArtifactChecker, _ReplayMockRunner, CheckRequest, CheckedBundle]:
    runner = _ReplayMockRunner()
    checker = LeanArtifactChecker(
        LeanCheckerConfig(),
        _runner=runner,
        _workspace_base=base_dir,
        _toolchain_info=_bench_toolchain(base_dir),
    )
    src = Source("Main.lean", b"theorem goal : True := by sorry\n")
    art = Claim(
        ref=Ref("c"),
        toolchain=_TOOLCHAIN,
        entrypoint="Main.lean",
        sources=(src,),
        declaration="goal",
    )
    req = CheckRequest(art, (src,), ())
    built = checker.compile_and_check(req, budget=_budget())
    if not isinstance(built, CheckedBundle):
        raise AssertionError("setup compile_and_check failed")
    runner.compile_calls = 0
    runner.replay_calls = 0
    runner.ro_src_seen = False
    return checker, runner, req, built


def _build_replay_no_compile_guard(n_calls: int) -> _PreparedTrial:
    base_dir = Path(tempfile.mkdtemp(prefix="dn_lean_bench_replay_"))
    checker, runner, req, built = _setup_replay_fixture(base_dir)
    run_budget = _budget()
    matched = 0

    def _run() -> int:
        nonlocal matched
        start = time.perf_counter_ns()
        for _ in range(n_calls):
            if checker.replay(req, built.bundle, budget=run_budget) == built.checked:
                matched += 1
        return time.perf_counter_ns() - start

    def _verify() -> None:
        checker.close()
        shutil.rmtree(base_dir, ignore_errors=True)
        ok = (
            matched == n_calls
            and runner.compile_calls == 0
            and runner.replay_calls == n_calls
            and not runner.ro_src_seen
        )
        if not ok:
            raise AssertionError("replay_no_compile_guard invariant failed")

    return _PreparedTrial(_run, _verify)


_BUILDERS: Final[dict[ScenarioName, _Builder]] = {
    "bundle_decode_large_payload": _build_bundle_decode_large_payload,
    "bundle_oversized_header_reject": _build_bundle_oversized_header_reject,
    "bundle_path_traversal_reject": _build_bundle_path_traversal_reject,
    "bundle_corrupt_checksum_reject": _build_bundle_corrupt_checksum_reject,
    "workspace_stage_and_cleanup": _build_workspace_stage_and_cleanup,
    "mock_runner_output_bomb_abort": _build_mock_runner_output_bomb_abort,
    "replay_no_compile_guard": _build_replay_no_compile_guard,
}


def _find_pinned_lean_436() -> str | None:
    """Elan-safe pinned Lean 4.36.0 detector (never invokes ~/.elan/bin/lean)."""
    candidates: list[Path] = []
    env_bin = os.environ.get("DISCOVERY_NET_LEAN_436")
    if env_bin:
        candidates.append(Path(env_bin))
    candidates.append(
        Path.home() / ".elan" / "toolchains" / "leanprover--lean4---v4.36.0" / "bin" / "lean"
    )
    which_bin = shutil.which("lean")
    if which_bin and ".elan/bin" not in which_bin and Path(which_bin).resolve().name != "elan":
        candidates.append(Path(which_bin))
    for cand in candidates:
        if not cand.is_file():
            continue
        res = subprocess.run([str(cand), "--version"], capture_output=True, text=True, check=False)
        if res.returncode == 0 and "4.36.0" in res.stdout:
            return str(cand)
    return None


def _prepare_live_proof_request(checker: LeanArtifactChecker) -> CheckRequest:
    d_src = Source(
        "BenchDefs.lean",
        b"def fib : Nat -> Nat | 0 => 0 | 1 => 1 | n + 2 => fib n + fib (n + 1)\n",
    )
    c_src = Source("BenchClaim.lean", b"import BenchDefs\ntheorem fib6 : fib 6 = 8 := by sorry\n")
    p_src = Source("BenchProof.lean", b"import BenchDefs\ntheorem fib6Pf : fib 6 = 8 := rfl\n")
    d_art = Definition(
        ref=Ref("d"), toolchain=_TOOLCHAIN, entrypoint="BenchDefs.lean", sources=(d_src,)
    )
    d_res = checker.compile_and_check(CheckRequest(d_art, (d_src,), ()), budget=_budget())
    assert isinstance(d_res, CheckedBundle)
    c_art = Claim(
        ref=Ref("c"),
        toolchain=_TOOLCHAIN,
        entrypoint="BenchClaim.lean",
        sources=(c_src,),
        declaration="fib6",
        dependencies=(Ref("d"),),
    )
    d_bind = Binding(Ref("d"), "dependency", d_res.checked, d_res.bundle)
    c_res = checker.compile_and_check(CheckRequest(c_art, (c_src,), (d_bind,)), budget=_budget())
    assert isinstance(c_res, CheckedBundle)
    p_art = Proof(
        ref=Ref("p"),
        toolchain=_TOOLCHAIN,
        entrypoint="BenchProof.lean",
        sources=(p_src,),
        declaration="fib6Pf",
        dependencies=(Ref("d"),),
        target=Ref("c"),
    )
    return CheckRequest(
        p_art, (p_src,), (d_bind, Binding(Ref("c"), "target", c_res.checked, c_res.bundle))
    )


def _measure_live_pair(
    checker: LeanArtifactChecker, p_req: CheckRequest, trials: int
) -> tuple[float, float, float]:
    comp_ms: list[float] = []
    rep_ms: list[float] = []
    for _ in range(trials):
        t0 = time.perf_counter_ns()
        p_res = checker.compile_and_check(p_req, budget=_budget())
        comp_ms.append((time.perf_counter_ns() - t0) / _NS_PER_MS)
        assert isinstance(p_res, CheckedBundle)
        t1 = time.perf_counter_ns()
        r_res = checker.replay(p_req, p_res.bundle, budget=_budget())
        rep_ms.append((time.perf_counter_ns() - t1) / _NS_PER_MS)
        assert r_res == p_res.checked
    c_med, r_med = statistics.median(comp_ms), statistics.median(rep_ms)
    return round(c_med, 3), round(r_med, 3), round(c_med / r_med if r_med > 0.0 else 0.0, 2)


def _file_size_or_zero(path: Path) -> int:
    try:
        return path.lstat().st_size
    except OSError:
        return 0


def _dir_size_bytes(path: Path) -> int:
    return sum(
        _file_size_or_zero(Path(root) / name)
        for root, _dirs, files in os.walk(path, followlinks=False)
        for name in files
    )


def _measure_single_warmup(cfg: LeanCheckerConfig) -> tuple[float, int, int]:
    with LeanArtifactChecker(cfg) as chk:
        t0 = time.perf_counter_ns()
        err = chk.warm_up(budget=_budget())
        elapsed_ms = (time.perf_counter_ns() - t0) / _NS_PER_MS
        if err is not None:
            raise RuntimeError(f"warm_up failed: {err}")
        info = chk._toolchain._info
        assert info is not None
        exe_bytes = info.checker_executable.stat().st_size if info.checker_executable else 0
        dir_bytes = _dir_size_bytes(info.checker_dir)
    return elapsed_ms, dir_bytes, exe_bytes


def _verify_cached_checker_once(cfg: LeanCheckerConfig) -> tuple[str, bool]:
    with LeanArtifactChecker(cfg) as verify_chk:
        tag = verify_chk._runner.policy_tag.decode("ascii", errors="replace")
        p_req = _prepare_live_proof_request(verify_chk)
        p_res = verify_chk.compile_and_check(p_req, budget=_budget())
        ok = isinstance(p_res, CheckedBundle) and (
            verify_chk.replay(p_req, p_res.bundle, budget=_budget()) == p_res.checked
        )
    return tag, ok


def _measure_warmup_cache_mode(
    lean_bin: str, *, allow_unsandboxed: bool, trials: int
) -> WarmUpCacheModeResult:
    ephemeral_cfg = LeanCheckerConfig(
        lean_binary=lean_bin, allow_unsandboxed=allow_unsandboxed, timeout_seconds=60.0
    )
    ephemeral_samples = [_measure_single_warmup(ephemeral_cfg)[0] for _ in range(trials)]
    with tempfile.TemporaryDirectory(prefix="dn_bench_chk_cache_") as raw_cache:
        cached_cfg = LeanCheckerConfig(
            lean_binary=lean_bin,
            allow_unsandboxed=allow_unsandboxed,
            timeout_seconds=60.0,
            checker_cache_dir=Path(raw_cache),
        )
        populate_ms, entry_bytes, exe_bytes = _measure_single_warmup(cached_cfg)
        hit_samples = [_measure_single_warmup(cached_cfg)[0] for _ in range(trials)]
        tag, ok = _verify_cached_checker_once(cached_cfg)
    eph_med, hit_med = statistics.median(ephemeral_samples), statistics.median(hit_samples)
    speedup = eph_med / hit_med if hit_med > 0.0 else 0.0
    mode_name: Literal["unsandboxed", "sandboxed"] = (
        "unsandboxed" if allow_unsandboxed else "sandboxed"
    )
    return WarmUpCacheModeResult(
        mode_name,
        tag,
        trials,
        round(eph_med, 3),
        round(populate_ms, 3),
        round(hit_med, 3),
        round(speedup, 2),
        entry_bytes,
        exe_bytes,
        ok,
    )


def _run_warmup_cache_benchmark(trials: int) -> WarmUpCacheSummary:
    lean_bin = _find_pinned_lean_436()
    if lean_bin is None:
        raise RuntimeError("Pinned Lean 4.36.0 toolchain not found for --live-warmup-cache")
    try:
        load_1m: float | None = round(os.getloadavg()[0], 2)
    except OSError:
        load_1m = None
    modes = (
        _measure_warmup_cache_mode(lean_bin, allow_unsandboxed=True, trials=trials),
        _measure_warmup_cache_mode(lean_bin, allow_unsandboxed=False, trials=trials),
    )
    return WarmUpCacheSummary(lean_binary=lean_bin, load_avg_1m=load_1m, modes=modes)


def _run_live_lean_benchmark(trials: int) -> LiveLeanSummary:
    lean_bin = _find_pinned_lean_436()
    if lean_bin is None:
        raise RuntimeError("Pinned Lean 4.36.0 toolchain not found for --live-lean")
    unsandboxed_cfg = LeanCheckerConfig(
        lean_binary=lean_bin, allow_unsandboxed=True, timeout_seconds=30.0
    )
    with LeanArtifactChecker(unsandboxed_cfg) as checker:
        p_req = _prepare_live_proof_request(checker)
        c_med, r_med, speedup = _measure_live_pair(checker, p_req, trials)
    sandboxed_cfg = LeanCheckerConfig(lean_binary=lean_bin, timeout_seconds=30.0)
    with LeanArtifactChecker(sandboxed_cfg) as sb_checker:
        t_probe = time.perf_counter_ns()
        probe_err = sb_checker._runner.probe(budget=_budget())
        if probe_err is not None:
            hint = (
                " (set DISCOVERY_NET_CGROUP_ROOT to a delegated cgroup v2 directory on Linux)"
                if sys.platform.startswith("linux")
                else ""
            )
            raise RuntimeError(f"Sandboxed --live-lean probe failed: {probe_err}{hint}")
        probe_ms = round((time.perf_counter_ns() - t_probe) / _NS_PER_MS, 3)
        sb_req = _prepare_live_proof_request(sb_checker)
        sc_med, sr_med, s_speedup = _measure_live_pair(sb_checker, sb_req, trials)
        tag = sb_checker._runner.policy_tag.decode("ascii", errors="replace")
    return LiveLeanSummary(
        lean_binary=lean_bin,
        trials=trials,
        compile_median_ms=c_med,
        replay_median_ms=r_med,
        speedup=speedup,
        sandbox_policy_tag=tag,
        sandbox_probe_ms=probe_ms,
        sandboxed_compile_median_ms=sc_med,
        sandboxed_replay_median_ms=sr_med,
        sandboxed_speedup=s_speedup,
    )


def _git_metadata() -> tuple[str, str, bool]:
    def _run(git_args: list[str]) -> str | None:
        try:
            out = subprocess.check_output(
                ["git", "-C", str(_REPO_ROOT), *git_args], stderr=subprocess.DEVNULL, text=True
            )
            return out.strip()
        except (OSError, subprocess.SubprocessError):
            return None

    sha = _run(["rev-parse", "--short=10", "HEAD"]) or "unknown"
    branch = _run(["rev-parse", "--abbrev-ref", "HEAD"]) or "unknown"
    return sha, branch, bool(_run(["status", "--porcelain"]))


def _percentile(sorted_values: Sequence[float], fraction: float) -> float:
    if len(sorted_values) == 1:
        return sorted_values[0]
    pos = fraction * (len(sorted_values) - 1)
    lower, upper = math.floor(pos), math.ceil(pos)
    if lower == upper:
        return sorted_values[lower]
    weight = pos - lower
    return sorted_values[lower] * (1.0 - weight) + sorted_values[upper] * weight


def _measure_samples(builder: _Builder, size: int, settings: RunSettings) -> list[float]:
    samples: list[float] = []
    gc_was_enabled = gc.isenabled()
    gc.collect()
    gc.disable()
    try:
        for _ in range(settings.warmup):
            trial = builder(size)
            trial.run()
            trial.verify()
        for _ in range(settings.trials):
            trial = builder(size)
            elapsed_ns = trial.run()
            trial.verify()
            samples.append(elapsed_ns / _NS_PER_MS)
    finally:
        if gc_was_enabled:
            gc.enable()
    return samples


def _measure_allocations(builder: _Builder, size: int) -> tuple[int, int]:
    warm = builder(size)
    warm.run()
    warm.verify()
    del warm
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
        del trial
        gc.collect()
        current, _ = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    return max(0, peak - baseline), max(0, current - baseline)


def _run_scenario(scenario: ScenarioName, settings: RunSettings) -> ScenarioResult:
    spec = _SPECS[scenario]
    size_small = max(8, round(spec.size_small * settings.scale))
    size_large = max(16, round(spec.size_large * settings.scale))
    builder = _BUILDERS[scenario]
    small_samples = _measure_samples(builder, size_small, settings)
    large_samples = _measure_samples(builder, size_large, settings)
    peak_bytes, retained_bytes = _measure_allocations(builder, size_large)
    ordered = sorted(large_samples)
    small_med = statistics.median(small_samples)
    large_med = statistics.median(ordered)
    ratio = large_med / small_med if small_med > 0.0 else 0.0
    return ScenarioResult(
        scenario=scenario,
        size_small=size_small,
        size_large=size_large,
        trials=len(ordered),
        small_median_ms=round(small_med, 3),
        median_ms=round(large_med, 3),
        p25_ms=round(_percentile(ordered, 0.25), 3),
        p75_ms=round(_percentile(ordered, 0.75), 3),
        min_ms=round(ordered[0], 3),
        max_ms=round(ordered[-1], 3),
        scaling_ratio=round(ratio, 2),
        peak_alloc_bytes=peak_bytes,
        retained_alloc_bytes=retained_bytes,
    )


def _result_to_dict(item: ScenarioResult) -> dict[str, object]:
    return {
        "scenario": item.scenario,
        "size_small": item.size_small,
        "size_large": item.size_large,
        "trials": item.trials,
        "small_median_ms": item.small_median_ms,
        "median_ms": item.median_ms,
        "p25_ms": item.p25_ms,
        "p75_ms": item.p75_ms,
        "min_ms": item.min_ms,
        "max_ms": item.max_ms,
        "scaling_ratio": item.scaling_ratio,
        "peak_alloc_bytes": item.peak_alloc_bytes,
        "retained_alloc_bytes": item.retained_alloc_bytes,
    }


def _warmup_cache_to_dict(summary: WarmUpCacheSummary) -> dict[str, object]:
    return {
        "lean_binary": summary.lean_binary,
        "load_avg_1m": summary.load_avg_1m,
        "modes": [
            {
                "mode": m.mode,
                "sandbox_policy_tag": m.sandbox_policy_tag,
                "trials": m.trials,
                "cold_ephemeral_median_ms": m.cold_ephemeral_median_ms,
                "cold_cache_populate_ms": m.cold_cache_populate_ms,
                "warm_cache_hit_median_ms": m.warm_cache_hit_median_ms,
                "speedup_vs_ephemeral": m.speedup_vs_ephemeral,
                "cache_entry_bytes": m.cache_entry_bytes,
                "checker_executable_bytes": m.checker_executable_bytes,
                "post_warmup_verify_ok": m.post_warmup_verify_ok,
            }
            for m in summary.modes
        ],
    }


def _report_to_dict(report: BenchmarkReport) -> dict[str, object]:
    payload: dict[str, object] = {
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
        "results": [_result_to_dict(r) for r in report.results],
    }
    if report.live_lean is not None:
        payload["live_lean"] = {
            "lean_binary": report.live_lean.lean_binary,
            "trials": report.live_lean.trials,
            "compile_median_ms": report.live_lean.compile_median_ms,
            "replay_median_ms": report.live_lean.replay_median_ms,
            "speedup": report.live_lean.speedup,
            "sandbox_policy_tag": report.live_lean.sandbox_policy_tag,
            "sandbox_probe_ms": report.live_lean.sandbox_probe_ms,
            "sandboxed_compile_median_ms": report.live_lean.sandboxed_compile_median_ms,
            "sandboxed_replay_median_ms": report.live_lean.sandboxed_replay_median_ms,
            "sandboxed_speedup": report.live_lean.sandboxed_speedup,
        }
    if report.warmup_cache is not None:
        payload["warmup_cache"] = _warmup_cache_to_dict(report.warmup_cache)
    return payload


def _write_report(out_path: Path, report: BenchmarkReport) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = out_path.with_suffix(f"{out_path.suffix}.tmp")
    tmp_path.write_text(json.dumps(_report_to_dict(report), indent=2) + "\n", encoding="utf-8")
    tmp_path.replace(out_path)


def _print_header(report: BenchmarkReport) -> None:
    dirty_tag = "*" if report.git_dirty else ""
    print(
        f"=== verification.lean Benchmark [{report.label}] ===\n"
        f"Git: {report.git_branch}@{report.git_sha}{dirty_tag} | "
        f"Python {report.python_version} | {report.platform_info} | CPUs: {report.cpu_count}\n"
        f"Scale: {report.scale:.2f} | Trials: {report.measured_trials} "
        f"(+{report.warmup_trials} warmup) | Time: {report.timestamp_utc}\n",
        flush=True,
    )
    print(
        f"{'Scenario':<32} | {'N -> 2N':<11} | {'Small ms':>8} | {'2N Med ms':>9} | "
        f"{'2N/N':>5} | {'Peak KiB':>9} | {'Ret B':>7}",
        flush=True,
    )
    print("-" * 99, flush=True)


def _print_row(result: ScenarioResult) -> None:
    sizes = f"{result.size_small}->{result.size_large}"
    print(
        f"{result.scenario:<32} | {sizes:<11} | {result.small_median_ms:>8.3f} | "
        f"{result.median_ms:>9.3f} | {result.scaling_ratio:>4.2f}x | "
        f"{result.peak_alloc_bytes / 1024.0:>9.1f} | {result.retained_alloc_bytes:>7,d}",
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
        raise ValueError("scale and trials must be positive; warmup non-negative")
    selected: tuple[ScenarioName, ...] = tuple(args.scenarios) if args.scenarios else SCENARIO_NAMES
    return RunSettings(
        label=args.label or f"{branch}@{sha}",
        out=Path(args.out) if args.out else None,
        scale=float(args.scale),
        trials=args.trials,
        warmup=args.warmup,
        scenarios=selected,
        assert_thresholds=args.assert_thresholds,
        live_lean=args.live_lean,
        live_warmup_cache=args.live_warmup_cache,
    )


def _make_report(
    settings: RunSettings,
    meta: tuple[str, str, bool],
    results: list[ScenarioResult],
    live_lean: LiveLeanSummary | None = None,
    warmup_cache: WarmUpCacheSummary | None = None,
) -> BenchmarkReport:
    sha, branch, dirty = meta
    return BenchmarkReport(
        schema_version=1,
        label=settings.label,
        timestamp_utc=datetime.now(UTC).isoformat(timespec="seconds"),
        git_sha=sha,
        git_branch=branch,
        git_dirty=dirty,
        python_version=platform.python_version(),
        platform_info=f"{platform.system()} {platform.release()} ({platform.machine()})",
        cpu_count=os.cpu_count(),
        scale=settings.scale,
        warmup_trials=settings.warmup,
        measured_trials=settings.trials,
        results=results,
        live_lean=live_lean,
        warmup_cache=warmup_cache,
    )


def _print_warmup_cache(summary: WarmUpCacheSummary) -> None:
    print(
        f"\nLive Lean 4.36.0 Checker-Cache Warm-Up (load_avg_1m={summary.load_avg_1m}):",
        flush=True,
    )
    for item in summary.modes:
        print(
            f"  {item.mode} ({item.sandbox_policy_tag}, {item.trials} trials): "
            f"cold_ephemeral={item.cold_ephemeral_median_ms:.1f} ms | "
            f"cold_populate={item.cold_cache_populate_ms:.1f} ms | "
            f"warm_hit={item.warm_cache_hit_median_ms:.1f} ms | "
            f"speedup={item.speedup_vs_ephemeral:.2f}x | "
            f"exe={item.checker_executable_bytes // 1024} KiB | "
            f"entry={item.cache_entry_bytes // 1024} KiB | "
            f"verify_ok={item.post_warmup_verify_ok}",
            flush=True,
        )


def run_benchmark(args: argparse.Namespace) -> int:
    """Executes selected Lean scenarios, prints results, and optionally saves JSON."""
    meta = _git_metadata()
    settings = _build_settings(args, meta[0], meta[1])
    results: list[ScenarioResult] = []
    _print_header(_make_report(settings, meta, results))
    for scenario in settings.scenarios:
        result = _run_scenario(scenario, settings)
        results.append(result)
        _print_row(result)
    live_summary: LiveLeanSummary | None = None
    if settings.live_lean:
        live_summary = _run_live_lean_benchmark(min(settings.trials, 5))
        print(
            f"\nLive Lean 4.36.0 ({live_summary.trials} trials):\n"
            f"  unsandboxed: compile_and_check={live_summary.compile_median_ms:.1f} ms | "
            f"replay={live_summary.replay_median_ms:.1f} ms | "
            f"speedup={live_summary.speedup:.2f}x\n"
            f"  {live_summary.sandbox_policy_tag}: probe={live_summary.sandbox_probe_ms:.1f} ms | "
            f"compile_and_check={live_summary.sandboxed_compile_median_ms:.1f} ms | "
            f"replay={live_summary.sandboxed_replay_median_ms:.1f} ms | "
            f"speedup={live_summary.sandboxed_speedup:.2f}x",
            flush=True,
        )
    warmup_summary: WarmUpCacheSummary | None = None
    if settings.live_warmup_cache:
        warmup_summary = _run_warmup_cache_benchmark(min(settings.trials, 5))
        _print_warmup_cache(warmup_summary)
    if settings.out is not None:
        report = _make_report(settings, meta, results, live_summary, warmup_summary)
        _write_report(settings.out, report)
        print(f"\nSaved {len(results)} scenario(s) to {settings.out}", flush=True)
    return _enforce_thresholds(results, settings.scale) if settings.assert_thresholds else 0


def _load_json(path: Path) -> dict[str, object]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):  # lint-reason: JSON file boundary
        raise ValueError(f"invalid benchmark JSON in {path}")
    return cast(dict[str, object], raw)


def _json_str(mapping: dict[str, object], key: str) -> str:
    value = mapping[key]
    if not isinstance(value, str):  # lint-reason: JSON file boundary
        raise ValueError(f"expected string for {key!r}")
    return value


def _json_float(mapping: dict[str, object], key: str) -> float:
    value = mapping[key]
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise ValueError(f"expected finite number for {key!r}")
    out = float(value)
    if not math.isfinite(out):
        raise ValueError(f"expected finite number for {key!r}")
    return out


def _json_int(mapping: dict[str, object], key: str) -> int:
    value = mapping[key]
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"expected int for {key!r}")
    return value


def _decode_row(item: object) -> tuple[str, dict[str, object]]:  # lint-reason: JSON file boundary
    if not isinstance(item, dict):
        raise ValueError("expected object in 'results'")
    entry = cast(dict[str, object], item)
    _json_float(entry, "median_ms")
    _json_float(entry, "scaling_ratio")
    _json_int(entry, "peak_alloc_bytes")
    return _json_str(entry, "scenario"), entry


def _results_map(report: dict[str, object]) -> dict[str, dict[str, object]]:
    raw_items = report["results"]
    if not isinstance(raw_items, list):  # lint-reason: JSON file boundary
        raise ValueError("expected list for 'results'")
    mapped: dict[str, dict[str, object]] = {}
    for item in raw_items:
        name, entry = _decode_row(item)
        mapped[name] = entry
    return mapped


def _format_delta(base_ms: float, cand_ms: float) -> str:
    return "n/a" if base_ms <= 0.0 else f"{((cand_ms - base_ms) / base_ms) * 100.0:+6.1f}%"


def _print_compare_row(
    name: str, b_item: dict[str, object] | None, c_item: dict[str, object] | None
) -> None:
    if b_item is None or c_item is None:
        b_col = f"{_json_float(b_item, 'median_ms'):>9.3f}" if b_item is not None else "  missing"
        c_col = f"{_json_float(c_item, 'median_ms'):>9.3f}" if c_item is not None else "  missing"
        print(f"{name:<32} | {b_col} | {c_col} | {'n/a':>8} | {'n/a':>6} | {'n/a':>9}")
        return
    b_ms = _json_float(b_item, "median_ms")
    c_ms = _json_float(c_item, "median_ms")
    ratio = _json_float(c_item, "scaling_ratio")
    peak_kib = _json_int(c_item, "peak_alloc_bytes") / 1024.0
    print(
        f"{name:<32} | {b_ms:>9.3f} | {c_ms:>9.3f} | "
        f"{_format_delta(b_ms, c_ms):>8} | {ratio:>5.2f}x | {peak_kib:>9.1f}"
    )


def compare_reports(args: argparse.Namespace) -> int:
    """Compares two saved Lean benchmark JSON reports side by side."""
    base = _load_json(Path(args.baseline))
    cand = _load_json(Path(args.candidate))
    base_map, cand_map = _results_map(base), _results_map(cand)
    ordered = [name for name in SCENARIO_NAMES if name in base_map or name in cand_map]
    print(f"=== Compare: {_json_str(base, 'label')} -> {_json_str(cand, 'label')} ===\n")
    print(
        f"{'Scenario':<32} | {'Base ms':>9} | {'Cand ms':>9} | "
        f"{'Delta':>8} | {'2N/N':>6} | {'Peak KiB':>9}"
    )
    print("-" * 88)
    for name in ordered:
        _print_compare_row(name, base_map.get(name), cand_map.get(name))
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
    runs: Sequence[tuple[str, dict[str, dict[str, object]]]],
    scenarios: Sequence[str],
    metric_key: str,
) -> None:
    palette = ("#0072B2", "#D55E00", "#009E73", "#CC79A7", "#E69F00")
    width = 0.8 / max(1, len(runs))
    for idx, (label, by_name) in enumerate(runs):
        xs = [pos + (idx - (len(runs) - 1) / 2.0) * width for pos in range(len(scenarios))]
        ys = [_json_float(by_name[name], metric_key) for name in scenarios]
        ax.bar(xs, ys, width=width, color=palette[idx % len(palette)], label=label)
    ax.set_xticks(list(range(len(scenarios))))
    ax.set_xticklabels(scenarios, rotation=30, ha="right")
    ax.grid(True, axis="y", linestyle=":", alpha=0.6)
    ax.legend(frameon=True, fontsize=8.5)


def plot_reports(args: argparse.Namespace) -> int:
    """Renders latency and 2N/N scaling comparison bars from saved JSON reports."""
    plt = _load_matplotlib()
    loaded = [_load_json(Path(path)) for path in args.inputs]
    runs = [(_json_str(run, "label"), _results_map(run)) for run in loaded]
    common = [name for name in SCENARIO_NAMES if all(name in by_name for _, by_name in runs)]
    if not common:
        raise ValueError("no common scenarios across input JSON reports")
    fig, (ax_ms, ax_ratio) = plt.subplots(1, 2, figsize=(13.5, 5.2), dpi=160)
    _plot_bar_panel(ax_ms, runs, common, "median_ms")
    ax_ms.set_title("2N Median Latency (ms, lower is better)")
    ax_ms.set_ylabel("ms")
    _plot_bar_panel(ax_ratio, runs, common, "scaling_ratio")
    ax_ratio.set_title("2N / N Scaling Ratio (lower is better)")
    ax_ratio.set_ylabel("ratio")
    fig.suptitle("verification.lean Benchmark Comparison", fontweight="bold")
    fig.tight_layout()
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_path)
    print(f"Saved plot to {out_path}")
    return 0


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    run_p = subparsers.add_parser("run", help="run Lean backend benchmarks")
    run_p.add_argument("--label", help="run label (default: <branch>@<sha>)")
    run_p.add_argument("--out", help="optional path to save JSON report")
    run_p.add_argument("--scale", type=float, default=1.0, help="size scale multiplier")
    run_p.add_argument("--trials", type=int, default=7, help="measured trials per scenario")
    run_p.add_argument("--warmup", type=int, default=2, help="warmup trials per scenario")
    run_p.add_argument("--scenarios", nargs="+", choices=SCENARIO_NAMES, help="subset of scenarios")
    run_p.add_argument("--assert-thresholds", action="store_true", help="fail on slow/leaky runs")
    run_p.add_argument(
        "--live-lean", action="store_true", help="run live Lean 4.36.0 replay speedup"
    )
    run_p.add_argument(
        "--live-warmup-cache",
        action="store_true",
        help="run live Lean 4.36.0 cold-ephemeral vs. cached warm_up speedup",
    )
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
