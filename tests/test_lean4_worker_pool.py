# Tests for background multiprocessing verification worker pool and read-only cached views.

from __future__ import annotations

import json
import shutil
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import cast
from unittest.mock import patch

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from discovery_net.entrypoints.cli import main
from discovery_net.indexing import KnowledgeGraphIndex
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
from discovery_net.verification import (
    CachedVerificationStatus,
    CachedVerificationView,
    FailureKind,
    FairPriorityScheduler,
    LeanVerifier,
    LocalArtifactCertificate,
    LocalStatus,
    PersistentVerificationCache,
    VerificationPriority,
    VerificationWorkerConfig,
    VerificationWorkerPool,
)
from discovery_net.wire import artifact_ref, sign_artifact, sign_transaction

CHAIN_ID = "discovery-net-worker-test"
PRIVATE_KEY = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
CREATED_AT = datetime(2026, 12, 16, 12, 0, tzinfo=UTC)

requires_lean = pytest.mark.skipif(
    shutil.which("lean") is None,
    reason="lean executable is not installed",
)


def _signed_entry(
    contribution: Contribution,
    *,
    height: int,
    transaction_index: int,
) -> tuple[ArtifactRef, ArtifactLedgerEntry]:
    envelope = sign_artifact(chain_id=CHAIN_ID, artifact=contribution, private_key=PRIVATE_KEY)
    ref = artifact_ref(envelope)
    entry = ArtifactLedgerEntry(
        transaction=sign_transaction(envelopes=(envelope,), private_key=PRIVATE_KEY),
        height=height,
        transaction_index=transaction_index,
    )
    return ref, entry


def test_scheduler_enforces_priority_lanes_and_fair_interleaving() -> None:
    scheduler = FairPriorityScheduler()
    spam_a = [ArtifactRef(f"bafkreispama{i:047d}") for i in range(5)]
    honest_b = ArtifactRef("bafkreihonestb" + "0" * 45)
    building_block = ArtifactRef("bafkreiblock" + "0" * 47)
    explicit_ref = ArtifactRef("bafkreiexplicit" + "0" * 44)

    for ref in spam_a:
        scheduler.enqueue(
            ref,
            priority=VerificationPriority.FAST_PROBE,
            signer_key="spammer",
            block_height=1,
        )
    scheduler.enqueue(
        honest_b,
        priority=VerificationPriority.FAST_PROBE,
        signer_key="honest",
        block_height=2,
    )
    scheduler.enqueue(
        building_block,
        priority=VerificationPriority.BUILDING_BLOCK,
        signer_key="honest",
        block_height=1,
    )
    scheduler.enqueue(
        explicit_ref,
        priority=VerificationPriority.EXPLICIT,
    )

    # P0 explicit jumps ahead of P1 building block, which jumps ahead of P2 fast probe.
    t0 = scheduler.pop_next()
    t1 = scheduler.pop_next()
    assert t0 is not None and t0.artifact_ref == explicit_ref
    assert t1 is not None and t1.artifact_ref == building_block

    # Inside P2 FAST_PROBE, round-robin interleaves (height 1, spammer) and (height 2, honest)
    # so `honest_b` runs by the second fast-probe pop instead of waiting behind all 5 spam items!
    t2 = scheduler.pop_next()
    t3 = scheduler.pop_next()
    assert t2 is not None and t3 is not None
    assert honest_b in {t2.artifact_ref, t3.artifact_ref}


def test_worker_pool_demotes_fast_probe_timeout_to_slow_lane_without_blocking_fast_proofs(
    tmp_path: Path,
) -> None:
    cache_dir = tmp_path / "cache"
    slow_ref = ArtifactRef("bafkreislow" + "0" * 48)
    fast_ref = ArtifactRef("bafkreifast" + "0" * 48)
    execution_order: list[tuple[ArtifactRef, bool]] = []

    def stub_runner(
        config: VerificationWorkerConfig,
        ref: ArtifactRef,
        is_fast_probe: bool,
        _override: Mapping[ArtifactRef, Contribution] | None,
    ) -> LocalArtifactCertificate:
        execution_order.append((ref, is_fast_probe))
        cache = PersistentVerificationCache(config.cache_dir)
        if ref == slow_ref and is_fast_probe:
            return LocalArtifactCertificate(
                artifact_ref=ref,
                local_status=LocalStatus.UNVERIFIABLE,
                role=LeanRole.PROOF,
                failure_kind=FailureKind.TIMEOUT,
                reason="fast probe timed out",
            )
        cert = LocalArtifactCertificate(
            artifact_ref=ref,
            local_status=LocalStatus.LOCALLY_VALID,
            contribution_kind=ContributionKind.PROOF,
            role=LeanRole.PROOF,
            declaration="p",
        )
        cache.put_certificate(env_key=f"env-{ref}", certificate=cert)
        return cert

    config = VerificationWorkerConfig(cache_dir=cache_dir)
    with VerificationWorkerPool(config, max_workers=1, runner=stub_runner) as pool:
        pool.enqueue_artifact(
            slow_ref,
            priority=VerificationPriority.FAST_PROBE,
            signer_key="s1",
            block_height=1,
        )
        pool.enqueue_artifact(
            fast_ref,
            priority=VerificationPriority.FAST_PROBE,
            signer_key="s2",
            block_height=2,
        )
        assert pool.wait_idle(timeout=10.0) is True
        view = pool.read_view()
        assert view.status_for(fast_ref).status is CachedVerificationStatus.VERIFIED
        assert view.status_for(slow_ref).status is CachedVerificationStatus.VERIFIED

    # Fast proof must complete in FAST_PROBE before slow_ref runs its SLOW_LANE retry!
    assert execution_order == [
        (slow_ref, True),
        (fast_ref, True),
        (slow_ref, False),
    ]


def test_cached_verification_view_and_cli_cached_only_never_spawn_lean(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    cache_dir = tmp_path / "cache"
    cache = PersistentVerificationCache(cache_dir)
    stmt_ref = ArtifactRef("bafkreiheoeszncz3oecj7pciali6ictr5ijvtxwpvowpoczulcadpvh7bq")
    proof_ref = ArtifactRef("bafkreickvwi5x3dzjh5ap7qa5onmiusawgdigfdufxph4v5ubzgku2aymm")

    with patch(
        "discovery_net.entrypoints.cli.LeanVerifier",
        side_effect=AssertionError("cached-only read must never construct LeanVerifier"),
    ):
        # Before certification -> PENDING
        code_pending = main(
            (
                "verify",
                "--cached-only",
                "--cache-dir",
                str(cache_dir),
                stmt_ref,
            )
        )
        pending_payload = cast(dict[str, object], json.loads(capsys.readouterr().out))
        assert code_pending == 1
        assert pending_payload["status"] == "pending"

        # Populate SQLite certificate store directly (as background worker would)
        cache.put_certificate(
            env_key="env-stmt",
            certificate=LocalArtifactCertificate(
                artifact_ref=stmt_ref,
                local_status=LocalStatus.LOCALLY_VALID,
                contribution_kind=ContributionKind.CLAIM,
                role=LeanRole.STATEMENT,
                declaration="s",
            ),
        )
        cache.put_certificate(
            env_key="env-proof",
            certificate=LocalArtifactCertificate(
                artifact_ref=proof_ref,
                local_status=LocalStatus.LOCALLY_VALID,
                contribution_kind=ContributionKind.PROOF,
                role=LeanRole.PROOF,
                declaration="p",
                target=stmt_ref,
            ),
        )

        # Read-only view & CLI resolve VERIFIED via O(V + E) LFP with zero Lean invocations!
        view = CachedVerificationView(cache_dir)
        batch = view.statuses_for((stmt_ref, proof_ref))
        assert batch[stmt_ref].status is CachedVerificationStatus.VERIFIED
        assert batch[proof_ref].status is CachedVerificationStatus.VERIFIED

        code_verified = main(
            (
                "verify",
                "--cached-only",
                "--cache-dir",
                str(cache_dir),
                "--require-verified",
                stmt_ref,
            )
        )
        verified_payload = cast(dict[str, object], json.loads(capsys.readouterr().out))
        assert code_verified == 0
        assert verified_payload["status"] == "verified"


@requires_lean
def test_live_spawn_worker_pool_certifies_sqlite_ledger_for_readonly_reads(
    tmp_path: Path,
) -> None:
    cache_dir = tmp_path / "worker_cache"
    ledger_path = tmp_path / "ledger.sqlite"

    with LeanVerifier(timeout_seconds=30.0) as probe:
        tc = f"leanprover/lean4:v{probe.local_lean_version()}"

    ctx_contrib = Contribution(
        kind=ContributionKind.DEFINITION,
        title="Worker context",
        body="",
        created_at=CREATED_AT,
        files=(SourceFile(path="WorkerTest/Defs.lean", content="def two : Nat := 2\n"),),
        lean=LeanSpec(toolchain=tc, role=LeanRole.CONTEXT, entrypoint="WorkerTest/Defs.lean"),
    )
    ctx_ref, ctx_entry = _signed_entry(ctx_contrib, height=1, transaction_index=0)

    stmt_contrib = Contribution(
        kind=ContributionKind.CLAIM,
        title="Worker claim",
        body="",
        created_at=CREATED_AT,
        files=(
            SourceFile(
                path="WorkerTest/Claim.lean",
                content="import WorkerTest.Defs\ntheorem twoEq : two = 2 := by sorry\n",
            ),
        ),
        lean=LeanSpec(
            toolchain=tc,
            role=LeanRole.STATEMENT,
            entrypoint="WorkerTest/Claim.lean",
            declaration="twoEq",
            dependencies=(ctx_ref,),
        ),
    )
    stmt_ref, stmt_entry = _signed_entry(stmt_contrib, height=1, transaction_index=1)

    proof_contrib = Contribution(
        kind=ContributionKind.PROOF,
        title="Worker proof",
        body="",
        created_at=CREATED_AT,
        files=(
            SourceFile(
                path="WorkerTest/Proof.lean",
                content="import WorkerTest.Defs\ntheorem twoProof : two = 2 := rfl\n",
            ),
        ),
        lean=LeanSpec(
            toolchain=tc,
            role=LeanRole.PROOF,
            entrypoint="WorkerTest/Proof.lean",
            declaration="twoProof",
            target=stmt_ref,
            dependencies=(ctx_ref,),
        ),
    )
    proof_ref, proof_entry = _signed_entry(proof_contrib, height=2, transaction_index=0)

    snapshot = ArtifactLedgerSnapshot(height=2, entries=(ctx_entry, stmt_entry, proof_entry))
    SQLiteArtifactLedgerStore(path=ledger_path).save(snapshot)
    index = KnowledgeGraphIndex()
    index.refresh(snapshot)

    config = VerificationWorkerConfig(
        cache_dir=cache_dir,
        ledger_path=ledger_path,
        timeout_seconds=30.0,
        fast_probe_timeout_seconds=15.0,
    )
    with VerificationWorkerPool(config, max_workers=2) as pool:
        enqueued = pool.enqueue_index(index)
        assert enqueued == 3
        assert pool.wait_idle(timeout=90.0) is True
        view = pool.read_view()
        statuses = view.statuses_for((ctx_ref, stmt_ref, proof_ref))
        assert statuses[ctx_ref].status is CachedVerificationStatus.WELL_FORMED
        assert statuses[stmt_ref].status is CachedVerificationStatus.VERIFIED
        assert statuses[proof_ref].status is CachedVerificationStatus.VERIFIED
