# Tests for single-artifact certification, O(V + E) LFP discharge, and persistent caching.

from __future__ import annotations

import hashlib
import os
import shutil
import time
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import patch

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from discovery_net.knowledge_graph import (
    ArtifactRef,
    Contribution,
    ContributionKind,
    LeanRole,
    LeanSpec,
    SourceFile,
)
from discovery_net.verification import (
    FailureKind,
    LeanVerifier,
    LocalArtifactCertificate,
    LocalStatus,
    PersistentVerificationCache,
    VerificationStatus,
    evaluate_certificates,
)
from discovery_net.verification.lean4 import _UnverifiableError, _VerifiedNode
from discovery_net.wire import artifact_ref, sign_artifact

CHAIN_ID = "discovery-net-cache-lfp-test"
PRIVATE_KEY = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
CREATED_AT = datetime(2026, 12, 16, 12, 0, tzinfo=UTC)

requires_lean = pytest.mark.skipif(
    shutil.which("lean") is None,
    reason="lean executable is not installed",
)


def _register(
    store: dict[ArtifactRef, Contribution],
    *,
    kind: ContributionKind,
    title: str,
    toolchain: str,
    role: LeanRole,
    files: tuple[SourceFile, ...],
    entrypoint: str,
    declaration: str | None = None,
    target: ArtifactRef | None = None,
    dependencies: tuple[ArtifactRef, ...] = (),
    assumptions: tuple[ArtifactRef, ...] = (),
) -> ArtifactRef:
    sorted_files = tuple(sorted(files, key=lambda source_file: source_file.path))
    contribution = Contribution(
        kind=kind,
        title=title,
        body="",
        created_at=CREATED_AT,
        files=sorted_files,
        lean=LeanSpec(
            toolchain=toolchain,
            role=role,
            entrypoint=entrypoint,
            declaration=declaration,
            target=target,
            dependencies=tuple(sorted(dependencies)),
            assumptions=tuple(sorted(assumptions)),
        ),
    )
    envelope = sign_artifact(chain_id=CHAIN_ID, artifact=contribution, private_key=PRIVATE_KEY)
    ref = artifact_ref(envelope)
    store[ref] = contribution
    return ref


def test_lfp_handles_30_node_mutual_cycle_in_milliseconds() -> None:
    """30 mutually-assuming statements must NOT trigger O(2^30) DFS blowup."""
    certs: dict[ArtifactRef, LocalArtifactCertificate] = {}
    stmts = [ArtifactRef(f"bafkreistmt{i:048d}") for i in range(30)]
    for i, s_ref in enumerate(stmts):
        certs[s_ref] = LocalArtifactCertificate(
            artifact_ref=s_ref,
            local_status=LocalStatus.LOCALLY_VALID,
            contribution_kind=ContributionKind.CLAIM,
            role=LeanRole.STATEMENT,
            declaration=f"s_{i}",
        )
        # Mutual cycle: proof_i proves stmts[i] assuming stmts[(i + 1) % 30] and stmts[(i + 2) % 30]
        p_ref = ArtifactRef(f"bafkreiproof{i:047d}")
        certs[p_ref] = LocalArtifactCertificate(
            artifact_ref=p_ref,
            local_status=LocalStatus.LOCALLY_VALID,
            contribution_kind=ContributionKind.PROOF,
            role=LeanRole.PROOF,
            declaration=f"p_{i}",
            target=s_ref,
            transitive_assumptions=(stmts[(i + 1) % 30], stmts[(i + 2) % 30]),
        )

    started = time.monotonic()
    result = evaluate_certificates(stmts[0], certs)
    elapsed = time.monotonic() - started

    assert elapsed < 0.2
    assert result.status is VerificationStatus.WELL_FORMED


def test_lfp_refutation_precedence_and_non_poisoning_inconclusive_candidates() -> None:
    stmt_a = ArtifactRef("bafkreistmta" + "0" * 47)
    stmt_b = ArtifactRef("bafkreistmtb" + "0" * 47)
    proof_a = ArtifactRef("bafkreiproofa" + "0" * 46)
    spam_refute = ArtifactRef("bafkreispamrf" + "0" * 46)
    proof_b_from_a = ArtifactRef("bafkreiproofb" + "0" * 46)

    certs: dict[ArtifactRef, LocalArtifactCertificate] = {
        stmt_a: LocalArtifactCertificate(
            artifact_ref=stmt_a,
            local_status=LocalStatus.LOCALLY_VALID,
            contribution_kind=ContributionKind.CLAIM,
            role=LeanRole.STATEMENT,
            declaration="a",
        ),
        stmt_b: LocalArtifactCertificate(
            artifact_ref=stmt_b,
            local_status=LocalStatus.LOCALLY_VALID,
            contribution_kind=ContributionKind.CLAIM,
            role=LeanRole.STATEMENT,
            declaration="b",
        ),
        proof_a: LocalArtifactCertificate(
            artifact_ref=proof_a,
            local_status=LocalStatus.LOCALLY_VALID,
            contribution_kind=ContributionKind.PROOF,
            role=LeanRole.PROOF,
            declaration="pa",
            target=stmt_a,
        ),
        spam_refute: LocalArtifactCertificate(
            artifact_ref=spam_refute,
            local_status=LocalStatus.UNVERIFIABLE,
            contribution_kind=ContributionKind.COUNTEREXAMPLE,
            role=LeanRole.REFUTATION,
            declaration="badR",
            target=stmt_a,
            failure_kind=FailureKind.TIMEOUT,
            reason="timed out",
        ),
        proof_b_from_a: LocalArtifactCertificate(
            artifact_ref=proof_b_from_a,
            local_status=LocalStatus.LOCALLY_VALID,
            contribution_kind=ContributionKind.PROOF,
            role=LeanRole.PROOF,
            declaration="pb",
            target=stmt_b,
            transitive_assumptions=(stmt_a,),
        ),
    }

    res_a = evaluate_certificates(stmt_a, certs)
    res_b = evaluate_certificates(stmt_b, certs)
    assert res_a.status is VerificationStatus.VERIFIED
    assert res_a.inconclusive_candidates == (spam_refute,)
    assert res_b.status is VerificationStatus.VERIFIED


def test_tiered_candidate_scheduling_and_proof_hints_bypass_slow_spam() -> None:
    store: dict[ArtifactRef, Contribution] = {}
    tc = "leanprover/lean4:v4.36.0"
    stmt = _register(
        store,
        kind=ContributionKind.CLAIM,
        title="Target statement",
        toolchain=tc,
        role=LeanRole.STATEMENT,
        files=(SourceFile(path="Tier/S.lean", content="theorem s : True := by sorry\n"),),
        entrypoint="Tier/S.lean",
        declaration="s",
    )
    spam_refs = [
        _register(
            store,
            kind=ContributionKind.PROOF,
            title=f"Slow spam proof {i}",
            toolchain=tc,
            role=LeanRole.PROOF,
            files=(SourceFile(path=f"Tier/Spam{i}.lean", content="theorem p : True := trivial\n"),),
            entrypoint=f"Tier/Spam{i}.lean",
            declaration="p",
            target=stmt,
        )
        for i in range(5)
    ]
    fast_proof = _register(
        store,
        kind=ContributionKind.PROOF,
        title="Fast honest proof",
        toolchain=tc,
        role=LeanRole.PROOF,
        files=(SourceFile(path="Tier/Fast.lean", content="theorem fast : True := trivial\n"),),
        entrypoint="Tier/Fast.lean",
        declaration="fast",
        target=stmt,
    )
    downstream = _register(
        store,
        kind=ContributionKind.PROOF,
        title="Downstream proof assuming stmt",
        toolchain=tc,
        role=LeanRole.PROOF,
        files=(SourceFile(path="Tier/Down.lean", content="theorem down : True := trivial\n"),),
        entrypoint="Tier/Down.lean",
        declaration="down",
        assumptions=(stmt,),
    )

    call_log: list[ArtifactRef] = []

    def fake_compile(
        _self: LeanVerifier,
        *,
        reference: ArtifactRef,
        session: object,
        stack: frozenset[ArtifactRef],
        require_oleans: bool = False,
    ) -> _VerifiedNode:
        del session, stack, require_oleans
        call_log.append(reference)
        if reference in spam_refs:
            raise _UnverifiableError(
                "Lean process timed out after 5s",
                failure_kind=FailureKind.TIMEOUT,
            )
        contrib = store[reference]
        assert contrib.lean is not None
        return _VerifiedNode(
            role=contrib.lean.role,
            declaration=contrib.lean.declaration,
            self_oleans=(),
            dep_oleans=(),
            sealed_entrypoint_olean=None,
            axioms=(),
            transitive_assumptions=contrib.lean.assumptions,
            assumption_decl_names=frozenset(),
        )

    with (
        LeanVerifier(timeout_seconds=60.0, fast_probe_timeout_seconds=5.0) as mock_verifier,
        patch.object(LeanVerifier, "_compile_and_verify_node", fake_compile),
    ):
        res = mock_verifier.verify(downstream, store, proof_hints={stmt: fast_proof})

    assert res.status is VerificationStatus.VERIFIED
    assert res.discharged_assumptions == (stmt,)
    # Hinted proof was tried immediately after downstream, before any spam proof!
    assert call_log.index(fast_proof) < call_log.index(spam_refs[0])
    # And because fast_proof discharged stmt in Tier 0/1, spam proofs were NOT escalated to Tier 2.
    assert call_log.count(spam_refs[0]) == 1


def test_closure_node_limit_prevents_deep_chain_without_recursion_error() -> None:
    store: dict[ArtifactRef, Contribution] = {}
    tc = "leanprover/lean4:v4.36.0"
    prev: ArtifactRef | None = None
    for idx in range(25):
        deps = (prev,) if prev is not None else ()
        prev = _register(
            store,
            kind=ContributionKind.DEFINITION,
            title=f"Chain link {idx}",
            toolchain=tc,
            role=LeanRole.CONTEXT,
            files=(SourceFile(path=f"Chain/C{idx}.lean", content=f"def c{idx} : Nat := {idx}\n"),),
            entrypoint=f"Chain/C{idx}.lean",
            dependencies=deps,
        )
    assert prev is not None
    with (
        LeanVerifier(max_closure_nodes=10) as verifier,
        patch.object(
            LeanVerifier,
            "_ensure_toolchain",
            return_value=type(
                "FakeTC",
                (),
                {"version": "4.36.0", "mathlib": None},
            )(),
        ),
    ):
        cert = verifier.verify_local(prev, store)
    assert cert.local_status is LocalStatus.UNVERIFIABLE
    assert cert.failure_kind is FailureKind.CLOSURE_LIMIT


def test_slru_blob_eviction_protects_pinned_blobs_from_probationary_flood(tmp_path: Path) -> None:
    cache = PersistentVerificationCache(tmp_path / "cache", max_blob_store_bytes=1024)
    pinned_src = tmp_path / "pinned.olean"
    pinned_data = b"olean" + b"P" * 300
    pinned_src.write_bytes(pinned_data)
    pinned_sha = hashlib.sha256(pinned_data).hexdigest()
    cache.put_blob(pinned_src, sha256=pinned_sha, size_bytes=len(pinned_data), pinned=True)

    # Flood with 8 unpinned probationary blobs totaling ~2.4 KiB (> 1 KiB quota)
    for i in range(8):
        spam_src = tmp_path / f"spam_{i}.olean"
        spam_data = b"olean" + bytes([65 + i]) * 300
        spam_src.write_bytes(spam_data)
        spam_sha = hashlib.sha256(spam_data).hexdigest()
        cache.put_blob(spam_src, sha256=spam_sha, size_bytes=len(spam_data), pinned=False)

    # Pinned CONTEXT/STATEMENT blob must survive the probationary flood!
    assert cache.get_verified_blob(pinned_sha) is not None
    _count, total_bytes = cache.blob_store_stats()
    assert total_bytes <= 1024


@requires_lean
def test_persistent_cache_reuses_certs_oleans_checker_and_recovers_corruption(
    tmp_path: Path,
) -> None:
    cache_dir = tmp_path / "verify_cache"
    store: dict[ArtifactRef, Contribution] = {}

    with LeanVerifier(timeout_seconds=30.0, cache_dir=cache_dir) as cold_verifier:
        tc = f"leanprover/lean4:v{cold_verifier.local_lean_version()}"
        ctx = _register(
            store,
            kind=ContributionKind.DEFINITION,
            title="Context defs",
            toolchain=tc,
            role=LeanRole.CONTEXT,
            files=(SourceFile(path="CacheTest/Defs.lean", content="def inc (n : Nat) := n + 1\n"),),
            entrypoint="CacheTest/Defs.lean",
        )
        stmt = _register(
            store,
            kind=ContributionKind.CLAIM,
            title="Inc claim",
            toolchain=tc,
            role=LeanRole.STATEMENT,
            files=(
                SourceFile(
                    path="CacheTest/Claim.lean",
                    content="import CacheTest.Defs\ntheorem incZero : inc 0 = 1 := by sorry\n",
                ),
            ),
            entrypoint="CacheTest/Claim.lean",
            declaration="incZero",
            dependencies=(ctx,),
        )
        proof = _register(
            store,
            kind=ContributionKind.PROOF,
            title="Inc proof",
            toolchain=tc,
            role=LeanRole.PROOF,
            files=(
                SourceFile(
                    path="CacheTest/Proof.lean",
                    content="import CacheTest.Defs\ntheorem incZeroProof : inc 0 = 1 := rfl\n",
                ),
            ),
            entrypoint="CacheTest/Proof.lean",
            declaration="incZeroProof",
            target=stmt,
            dependencies=(ctx,),
        )
        res1 = cold_verifier.verify(proof, store)
        assert res1.status is VerificationStatus.VERIFIED
        assert cold_verifier.cache is not None
        blobs_before, _ = cold_verifier.cache.blob_store_stats()
        # Context + statement (self + sealed) blobs retained; leaf proof blob discarded.
        assert blobs_before >= 3
        certs = cold_verifier.cache.latest_certificates_by_artifact()
        assert certs[proof].local_status is LocalStatus.LOCALLY_VALID

    # Second fresh verifier instance must reuse BOTH compiled checker & cached certificates
    # with ZERO calls to `_compile_artifact_files`!
    with (
        LeanVerifier(timeout_seconds=30.0, cache_dir=cache_dir) as warm_verifier,
        patch.object(
            LeanVerifier,
            "_compile_artifact_files",
            side_effect=AssertionError("should have been served from persistent cache"),
        ),
    ):
        res2 = warm_verifier.verify(proof, store)
        assert res2.status is VerificationStatus.VERIFIED
        stmt_res2 = warm_verifier.verify(stmt, store)
        assert stmt_res2.status is VerificationStatus.VERIFIED

    # Corrupt every cached blob on disk: SHA-256 verify-on-read must catch & cleanly recompile!
    for blob_file in (cache_dir / "blobs").rglob("*"):
        if blob_file.is_file():
            os.chmod(blob_file, 0o644)
            blob_file.write_bytes(b"corrupted")
    with LeanVerifier(timeout_seconds=30.0, cache_dir=cache_dir) as recovery_verifier:
        downstream = _register(
            store,
            kind=ContributionKind.PROOF,
            title="Downstream after corruption",
            toolchain=tc,
            role=LeanRole.PROOF,
            files=(
                SourceFile(
                    path="CacheTest/Down.lean",
                    content="import CacheTest.Claim\ntheorem d : inc 0 = 1 := incZero\n",
                ),
            ),
            entrypoint="CacheTest/Down.lean",
            declaration="d",
            dependencies=(ctx,),
            assumptions=(stmt,),
        )
        recovered = recovery_verifier.verify(downstream, store)
        assert recovered.status is VerificationStatus.VERIFIED


@requires_lean
def test_budget_scoped_negative_cache_retries_when_limit_increases(tmp_path: Path) -> None:
    cache_dir = tmp_path / "neg_cache"
    store: dict[ArtifactRef, Contribution] = {}
    with LeanVerifier(
        timeout_seconds=20.0,
        max_output_bytes=32 * 1024,
        cache_dir=cache_dir,
    ) as tight_verifier:
        tc = f"leanprover/lean4:v{tight_verifier.local_lean_version()}"
        ref = _register(
            store,
            kind=ContributionKind.PROOF,
            title="Noisy proof",
            toolchain=tc,
            role=LeanRole.PROOF,
            files=(
                SourceFile(
                    path="Neg/Noisy.lean",
                    content=(
                        "def noisy : IO Unit := do\n"
                        "  let chunk := String.ofList (List.replicate 2048 'X')\n"
                        "  for _ in [0:40] do\n"
                        "    IO.println chunk\n"
                        "#eval noisy\n"
                        "theorem ok : True := trivial\n"
                    ),
                ),
            ),
            entrypoint="Neg/Noisy.lean",
            declaration="ok",
        )
        first = tight_verifier.verify_local(ref, store)
        assert first.local_status is LocalStatus.UNVERIFIABLE
        assert first.failure_kind is FailureKind.OUTPUT_LIMIT

    # Same tight policy must hit the negative cache without spawning Lean again.
    with (
        LeanVerifier(
            timeout_seconds=20.0,
            max_output_bytes=32 * 1024,
            cache_dir=cache_dir,
        ) as tight_again,
        patch.object(
            LeanVerifier,
            "_compile_artifact_files",
            side_effect=AssertionError("expected negative cache hit"),
        ),
    ):
        second = tight_again.verify_local(ref, store)
        assert second.local_status is LocalStatus.UNVERIFIABLE
        assert second.failure_kind is FailureKind.OUTPUT_LIMIT

    # Raising max_output_bytes changes resource_policy_hash, so verifier retries & succeeds!
    with LeanVerifier(
        timeout_seconds=20.0,
        max_output_bytes=4 * 1024 * 1024,
        cache_dir=cache_dir,
    ) as generous_verifier:
        third = generous_verifier.verify_local(ref, store)
        assert third.local_status is LocalStatus.LOCALLY_VALID
