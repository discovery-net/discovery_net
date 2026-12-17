"""Cold and warm sessions must agree, including module companions and retries."""

import shutil
import sqlite3
from pathlib import Path

import pytest

from discovery_net.knowledge_graph import ArtifactRef, Contribution
from discovery_net.verification import LeanVerifier
from discovery_net.verification import VerificationStatus as Status
from discovery_net.verification.process_limits import deadline_for
from tests.test_lean_runtime import samples

pytestmark = pytest.mark.skipif(not shutil.which("lean"), reason="requires Lean")


def test_exhausted_attempt_is_never_evidence(tmp_path: Path) -> None:
    assert deadline_for(10.01, 60, lambda: 10) == 10.01
    assert deadline_for(310, 60, lambda: 10) == 70
    items: dict[ArtifactRef, Contribution] = {}
    refs = samples(items)
    with LeanVerifier(cache_dir=tmp_path, checker_max_heartbeats=1) as tiny:
        for ref in refs:
            assert tiny.verify(ref, items).status == Status.UNVERIFIABLE
    with LeanVerifier(cache_dir=tmp_path, total_timeout_seconds=0.01) as short:
        short.local_lean_version()
        assert short.verify(refs[0], items).status == Status.UNVERIFIABLE
    for path in (tmp_path, tmp_path / "fresh"):
        with LeanVerifier(cache_dir=path) as full:
            for ref in refs:
                assert full.verify(ref, items).status == Status.VERIFIED


def test_module_reconstruction(tmp_path: Path) -> None:
    from discovery_net.knowledge_graph import ContributionKind, LeanRole, SourceFile
    from tests.test_lean4_verifier import _register

    store: dict[ArtifactRef, Contribution] = {}
    toolchain = "leanprover/lean4:v4.36.0"
    mod_ctx = _register(
        store,
        kind=ContributionKind.DEFINITION,
        title="Module context",
        toolchain=toolchain,
        role=LeanRole.CONTEXT,
        files=(
            SourceFile(
                path="Review13/Defs.lean",
                content="module\n\n@[expose] public def dbl (n : Nat) : Nat := n + n\n",
            ),
        ),
        entrypoint="Review13/Defs.lean",
    )

    mod_stmt = _register(
        store,
        kind=ContributionKind.CLAIM,
        title="Module statement",
        toolchain=toolchain,
        role=LeanRole.STATEMENT,
        files=(
            SourceFile(
                path="Review13/Claim.lean",
                content=(
                    "module\n\n"
                    "public import Review13.Defs\n\n"
                    "public theorem dblTwo : dbl 2 = 4 := by sorry\n"
                ),
            ),
        ),
        entrypoint="Review13/Claim.lean",
        declaration="dblTwo",
        dependencies=(mod_ctx,),
    )

    mod_proof = _register(
        store,
        kind=ContributionKind.PROOF,
        title="Module proof of statement",
        toolchain=toolchain,
        role=LeanRole.PROOF,
        files=(
            SourceFile(
                path="Review13/Proof.lean",
                content=(
                    "module\n\n"
                    "public import Review13.Defs\n\n"
                    "public theorem dblTwoProof : dbl 2 = 4 := rfl\n"
                ),
            ),
        ),
        entrypoint="Review13/Proof.lean",
        declaration="dblTwoProof",
        target=mod_stmt,
        dependencies=(mod_ctx,),
    )
    with LeanVerifier(cache_dir=tmp_path) as cold:
        assert cold.verify_local(mod_ctx, store).status == Status.WELL_FORMED
        assert cold.verify(mod_proof, store).status == Status.VERIFIED
        assert cold.compilations == 3
    with LeanVerifier(cache_dir=tmp_path) as warm:
        assert warm.verify(mod_stmt, store).status == Status.VERIFIED
        assert warm.verify(mod_ctx, store).status == Status.WELL_FORMED
        assert warm.verify(mod_proof, store).status == Status.VERIFIED
        assert warm.compilations == 0
    with sqlite3.connect(tmp_path / "lean-v3.sqlite") as db:
        assert (
            db.execute(
                "delete from blobs where digest="
                "(select digest from files where path like '%.private' limit 1)"
            ).rowcount
            == 1
        )
    with LeanVerifier(cache_dir=tmp_path) as repaired:
        assert repaired.verify(mod_stmt, store).status == Status.VERIFIED
        assert repaired.compilations >= 1


def test_single_flight_and_eviction(tmp_path: Path) -> None:
    from concurrent.futures import ThreadPoolExecutor

    from discovery_net.verification.cache.certificates import CachePolicy

    items: dict[ArtifactRef, Contribution] = {}
    ref = samples(items)[0]

    def check() -> int:
        with LeanVerifier(cache_dir=tmp_path) as verifier:
            assert verifier.verify_local(ref, items).status == Status.VERIFIED
            return verifier.compilations

    with ThreadPoolExecutor(2) as pool:
        jobs = [pool.submit(check) for _ in range(2)]
        assert sum(job.result() for job in jobs) == 1
    with LeanVerifier(cache_policy=CachePolicy(tmp_path / "tiny", byte_limit=1)) as small:
        for _ in range(2):
            assert small.verify(ref, items).status == Status.VERIFIED
        assert small.compilations == 2
