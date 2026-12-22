"""Live measurements of Lean checker startup and repeated Mathlib imports.

Use ``run_startup`` for a fresh interpreter or ``run_imports`` for paired
proofs on one checker. All calls use the normal sandbox. The observation
hooks here are local to a serial benchmark process and forward real calls.
"""

import json
import os
import subprocess
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from time import perf_counter_ns
from unittest.mock import patch

from discovery_net.verification import Budget, Limits
from discovery_net.verification.checking.backends import CheckedBundle, CheckRequest
from discovery_net.verification.lean import (
    DEFAULT_MATHLIB_VERSION,
    LeanArtifactChecker,
    LeanCheckerConfig,
    _exec,
)
from discovery_net.verification.lean._os_limits import _RssProbeError
from discovery_net.verification.lean._runner import (
    _ProbeFailure,
    _ProcessOutcome,
    _ProcessRunner,
    _ProcessSpec,
)
from discovery_net.verification.lean._sandbox import select_default_runner
from discovery_net.verification.lean._toolchain import (
    _DiscoveredLean,
    _NativeChecker,
    _PreparedChecker,
    _ToolchainManager,
)
from discovery_net.verification.models import Proof, Ref, Source

_ROOT = Path(__file__).resolve().parents[1]
_NS_PER_MS = 1_000_000
MODULE = "Mathlib.Data.Nat.Prime.Basic"


@dataclass(frozen=True, slots=True)
class Startup:
    """One warm-up including discovery, sandbox probing and any checker build."""

    ms: float
    builds: int
    build_ms: float
    native: bool | None


def _warm(checker: LeanArtifactChecker) -> float:
    start = perf_counter_ns()
    error = checker.warm_up(budget=Budget(Limits.default()))
    if error is not None:
        raise RuntimeError(f"Lean checker startup failed: {error.cause}")
    return (perf_counter_ns() - start) / _NS_PER_MS


def _observe_startup(checker: LeanArtifactChecker) -> Startup:
    # Count actual compilation, not cache lookups or individual compiler steps.
    compile_checker = _ToolchainManager._compile_checker_in_dir
    builds = 0
    build_ms = 0.0
    native = None

    def timed(
        manager: _ToolchainManager, directory: Path, lean: _DiscoveredLean, budget: Budget
    ) -> _PreparedChecker:
        nonlocal builds, build_ms, native
        start = perf_counter_ns()
        result = compile_checker(manager, directory, lean, budget)
        build_ms += (perf_counter_ns() - start) / _NS_PER_MS
        builds += 1
        native = isinstance(result, _NativeChecker)
        return result

    with patch.object(_ToolchainManager, "_compile_checker_in_dir", timed):
        ms = _warm(checker)
    if builds and not 0 < build_ms <= ms:
        raise RuntimeError("Inconsistent checker build timing")
    return Startup(ms, builds, build_ms, native)


def run_startup(lean_binary: str, cache_dir: Path) -> tuple[Startup, Startup]:
    """Times two warm-ups in a fresh interpreter sharing the build cache."""
    result = subprocess.run(
        [sys.executable, "-m", "benchmarks._lean_probes", lean_binary, str(cache_dir)],
        cwd=_ROOT,
        env=os.environ | {"PYTHONPATH": str(_ROOT / "src")},
        stdout=subprocess.PIPE,
        text=True,
        check=True,
    )
    first, repeat = json.loads(result.stdout)
    return Startup(**first), Startup(**repeat)


@dataclass(frozen=True, slots=True)
class ImportSample:
    """One successful proof check, excluding initial checker setup.

    Runner time includes process creation, compilation and kernel checking.
    Peak RSS is the largest process-group sample across these subprocesses.
    It is absent when the platform does not expose sandbox RSS samples.
    """

    proof: int
    with_mathlib: bool
    wall_ms: float
    runner_ms: float
    launches: int
    peak_rss_bytes: int | None


@dataclass(slots=True)
class _MeteredRunner:
    """Transparent observer of bounded Lean commands in one proof check."""

    inner: _ProcessRunner
    durations: list[float] = field(default_factory=list)

    @property
    def policy_tag(self) -> bytes:
        return self.inner.policy_tag

    def probe(self, *, budget: Budget) -> _ProbeFailure | None:
        return self.inner.probe(budget=budget)

    def run(self, spec: _ProcessSpec, *, budget: Budget) -> _ProcessOutcome:
        start = perf_counter_ns()
        outcome = self.inner.run(spec, budget=budget)
        self.durations.append((perf_counter_ns() - start) / _NS_PER_MS)
        return outcome


def _proof(number: int, with_mathlib: bool) -> CheckRequest:
    name = f"reuseProof{number}"
    header = f"import {MODULE}\n" if with_mathlib else ""
    theorem = f"theorem {name} : ({number} : Nat) + 1 = {number + 1} := rfl\n"
    source = Source.from_text("Reuse.lean", header + theorem)
    proof = Proof(
        ref=Ref(name),
        toolchain=f"leanprover/lean4:v{DEFAULT_MATHLIB_VERSION}",
        entrypoint=source.path,
        sources=(source,),
        declaration=name,
    )
    return CheckRequest(proof, proof.sources, ())


def _measure_proof(
    checker: LeanArtifactChecker, runner: _MeteredRunner, number: int, with_mathlib: bool
) -> ImportSample:
    request = _proof(number, with_mathlib)
    # Observe the binding used by the sandbox, including any installed wrapper.
    read_rss = _exec.macos_pgid_rss_bytes  # type: ignore[attr-defined]
    peak: int | None = None

    def observe(pgid: int) -> int | _RssProbeError:
        nonlocal peak
        value = read_rss(pgid)
        match value:
            case int():
                peak = max(peak or 0, value)
        return value

    runner.durations.clear()
    # Reuse the sandbox's existing samples so measurement adds no polling processes.
    with patch.object(_exec, "macos_pgid_rss_bytes", observe):
        start = perf_counter_ns()
        outcome = checker.compile_and_check(request, budget=Budget(Limits.default()))
        ms = (perf_counter_ns() - start) / _NS_PER_MS
    match outcome:
        case CheckedBundle():
            runner_ms = sum(runner.durations)
            if not 0 < runner_ms <= ms:
                raise RuntimeError(f"Missing or inconsistent sandbox timing for proof {number}")
            if sys.platform == "darwin" and not peak:
                raise RuntimeError(f"Missing sandbox RSS samples for proof {number}")
            return ImportSample(number, with_mathlib, ms, runner_ms, len(runner.durations), peak)
        case _:
            raise RuntimeError(f"Proof {number}, Mathlib={with_mathlib}: {outcome}")


def run_imports(lean_binary: str, root: Path, proofs: int) -> list[ImportSample]:
    """Checks distinct proofs twice each, alternating the order within each pair.

    Both variants share one warmed checker configured with a pinned Mathlib
    checkout. Only the import line changes. Any unsuccessful check stops the run.
    """
    config = LeanCheckerConfig(lean_binary=lean_binary, mathlib_root=root)
    runner = _MeteredRunner(select_default_runner(config))
    samples: list[ImportSample] = []
    with LeanArtifactChecker(config, _runner=runner) as checker:
        _warm(checker)
        for number in range(1, proofs + 1):
            order = (False, True) if number % 2 else (True, False)
            samples.extend(_measure_proof(checker, runner, number, arm) for arm in order)
    return samples


if __name__ == "__main__":
    config = LeanCheckerConfig(lean_binary=sys.argv[1], checker_cache_dir=Path(sys.argv[2]))
    with LeanArtifactChecker(config) as instance:
        print(json.dumps([asdict(_observe_startup(instance)) for _ in range(2)]))
