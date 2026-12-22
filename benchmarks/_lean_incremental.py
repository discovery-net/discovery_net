"""Fresh-process measurements of sandboxed Lean draft verification.

Call ``run_incremental(lean_binary)`` to compare the CLI default with a shared
disk cache for the same draft and signed dependency. Each child runs one real
CLI invocation and reports checker calls. The benchmark driver sets thresholds.
"""

import json
import os
import subprocess
import sys
from collections.abc import Iterator
from contextlib import redirect_stdout
from dataclasses import dataclass
from datetime import UTC, datetime
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from discovery_net.entrypoints.cli import main
from discovery_net.knowledge_graph import (
    ArtifactRef,
    Contribution,
    ContributionKind,
    LeanRole,
    LeanSpec,
    SourceFile,
)
from discovery_net.node import (
    ArtifactLedgerEntry,
    ArtifactLedgerSnapshot,
    SQLiteArtifactLedgerStore,
)
from discovery_net.verification import Budget
from discovery_net.verification.checking.backends import (
    Bundle,
    CheckRequest,
    CompileResult,
    ReplayResult,
)
from discovery_net.verification.lean import DEFAULT_MATHLIB_VERSION, LeanArtifactChecker
from discovery_net.verification.models import Incomplete
from discovery_net.wire import artifact_ref, sign_artifact, sign_transaction

_ROOT = Path(__file__).resolve().parents[1]
DEPENDENCY = "Incremental/Defs.lean"
PROOF = "Incremental/Proof.lean"


@dataclass(frozen=True, slots=True)
class IncrementalSample:
    """One CLI process, including startup and shutdown in wall time.

    Compiled and replayed entrypoints retain call order and duplicates.
    Warm-up time covers the checker startup within the measured process.
    """

    store: str
    stage: str
    wall_ms: float
    compiled: tuple[str, ...]
    replayed: tuple[str, ...]
    warm_up_ms: float


def _write_dependency(ledger: Path) -> ArtifactRef:
    key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    definition = Contribution(
        kind=ContributionKind.DEFINITION,
        title="Incremental verification dependency",
        body="",
        created_at=datetime(2026, 12, 13, tzinfo=UTC),
        files=(SourceFile(path=DEPENDENCY, content="def benchValue : Nat := 42\n"),),
        lean=LeanSpec(
            toolchain=f"leanprover/lean4:v{DEFAULT_MATHLIB_VERSION}",
            role=LeanRole.CONTEXT,
            entrypoint=DEPENDENCY,
        ),
    )
    envelope = sign_artifact(chain_id="discovery-net-devnet", artifact=definition, private_key=key)
    entry = ArtifactLedgerEntry(
        transaction=sign_transaction(envelopes=(envelope,), private_key=key),
        height=1,
        transaction_index=0,
    )
    SQLiteArtifactLedgerStore(path=ledger).save(ArtifactLedgerSnapshot(height=1, entries=(entry,)))
    return artifact_ref(envelope)


def _verify_draft() -> None:
    output = StringIO()
    with redirect_stdout(output):
        code = main()
    if code:
        raise RuntimeError(f"verify-draft exited with {code}: {output.getvalue()}")
    result = json.loads(output.getvalue())
    if result["status"] != "verified" or result["dispute_detected"] is not False:
        raise RuntimeError(f"Unexpected verify-draft verdict: {result}")


def _worker() -> None:
    compiled: list[str] = []
    replayed: list[str] = []
    warm_ups: list[float] = []
    compile_source = LeanArtifactChecker.compile_and_check
    replay_bundle = LeanArtifactChecker.replay
    start_checker = LeanArtifactChecker.warm_up

    def compile_and_check(
        checker: LeanArtifactChecker, request: CheckRequest, *, budget: Budget
    ) -> CompileResult:
        compiled.append(request.artifact.entrypoint)
        return compile_source(checker, request, budget=budget)

    def replay(
        checker: LeanArtifactChecker, request: CheckRequest, bundle: Bundle, *, budget: Budget
    ) -> ReplayResult:
        replayed.append(request.artifact.entrypoint)
        return replay_bundle(checker, request, bundle, budget=budget)

    def warm_up(checker: LeanArtifactChecker, *, budget: Budget) -> Incomplete | None:
        start = perf_counter()
        result = start_checker(checker, budget=budget)
        warm_ups.append((perf_counter() - start) * 1000)
        return result

    with (
        patch.object(LeanArtifactChecker, "compile_and_check", compile_and_check),
        patch.object(LeanArtifactChecker, "replay", replay),
        patch.object(LeanArtifactChecker, "warm_up", warm_up),
    ):
        _verify_draft()
    if len(warm_ups) != 1:
        raise RuntimeError(f"Expected one CLI warm-up, observed {len(warm_ups)}")
    print(json.dumps({"compiled": compiled, "replayed": replayed, "warm_up_ms": warm_ups[0]}))


def _measure(root: Path, store: str, stage: str, args: tuple[str, ...]) -> IncrementalSample:
    command = (sys.executable, "-m", "benchmarks._lean_incremental", *args)
    env = os.environ | {"PYTHONPATH": str(_ROOT / "src")}
    # Both proof stores start with independent, empty native checker caches.
    env["XDG_CACHE_HOME"] = str(root / store)
    start = perf_counter()
    child = subprocess.run(command, cwd=_ROOT, env=env, capture_output=True, text=True, check=False)
    wall_ms = (perf_counter() - start) * 1000
    if child.returncode:
        raise RuntimeError(f"verify-draft failed ({store}, {stage}): {child.stderr}")
    calls = json.loads(child.stdout)
    return IncrementalSample(
        store=store,
        stage=stage,
        wall_ms=wall_ms,
        compiled=tuple(calls["compiled"]),
        replayed=tuple(calls["replayed"]),
        warm_up_ms=calls["warm_up_ms"],
    )


def _draft_stages(source: Path) -> Iterator[str]:
    statement = "import Incremental.Defs\ntheorem benchResult : benchValue = 42 := "
    source.write_text(statement + "rfl\n", encoding="utf-8")
    yield "initial"
    yield "unchanged"
    source.write_text(statement + "by decide\n", encoding="utf-8")
    yield "edited"


def run_incremental(lean_binary: str) -> list[IncrementalSample]:
    """Measures memory then disk for initial, unchanged and edited proofs.

    Uses a temporary ledger and cache for all six processes. Raises RuntimeError
    if a process fails or the CLI reports anything but undisputed verification.
    """
    samples: list[IncrementalSample] = []
    with TemporaryDirectory() as directory:
        root = Path(directory)
        ledger = root / "ledger.sqlite"
        dependency = _write_dependency(ledger)
        source = root / "proof.lean"
        args = (
            "verify-draft",
            f"--lean-binary={lean_binary}",
            f"--ledger-path={ledger}",
            f"--lean-dependency={dependency}",
            f"--file={PROOF}={source}",
            "--lean-declaration=benchResult",
            "--require-verified",
        )
        for stage in _draft_stages(source):
            samples.append(_measure(root, "memory", stage, args))
            samples.append(_measure(root, "disk", stage, (*args, f"--cache-dir={root / 'cache'}")))
    return samples


if __name__ == "__main__":
    _worker()
