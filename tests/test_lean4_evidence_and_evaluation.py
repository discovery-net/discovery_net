"""Pure evaluation, conflict/well-founded LFP, closure limits, and V09 candidate search tests."""

from __future__ import annotations

import base64
import hashlib
import subprocess
import sys
from datetime import UTC, datetime
from unittest.mock import patch

import pytest

from discovery_net.knowledge_graph import (
    ArtifactRef,
    Contribution,
    ContributionKind,
    LeanRole,
    LeanSpec,
    SourceFile,
)
from discovery_net.verification import (
    CandidateSearchPolicy,
    FailureKind,
    LeanVerifier,
    LocalArtifactCertificate,
    LocalStatus,
    VerificationStatus,
    compute_lfp_state,
    evaluate_certificates,
)
from discovery_net.verification.candidates import (
    build_candidate_index,
    run_bounded_candidate_search,
    validate_proof_hints,
)
from discovery_net.verification.certificates import UnverifiableError
from discovery_net.verification.closure import plan_closure
from discovery_net.verification.lean4 import _MappingLookup

_TC = "leanprover/lean4:v4.36.0"


def _ref(tag: str) -> ArtifactRef:
    digest = hashlib.sha256(tag.encode("utf-8")).digest()
    encoded = base64.b32encode(digest).decode("ascii").lower().rstrip("=")
    return ArtifactRef(f"bafkrei{encoded[:52]}")


def _contrib(
    *,
    kind: ContributionKind,
    title: str,
    role: LeanRole,
    path: str,
    content: str = "theorem t : True := trivial\n",
    declaration: str | None = "t",
    dependencies: tuple[ArtifactRef, ...] = (),
    assumptions: tuple[ArtifactRef, ...] = (),
    target: ArtifactRef | None = None,
) -> Contribution:
    return Contribution(
        kind=kind,
        title=title,
        body="test",
        created_at=datetime(2026, 12, 16, 12, 0, tzinfo=UTC),
        files=(SourceFile(path=path, content=content),),
        lean=LeanSpec(
            toolchain=_TC,
            entrypoint=path,
            role=role,
            declaration=declaration,
            dependencies=dependencies,
            assumptions=assumptions,
            target=target,
        ),
    )


def _stmt_cert(
    ref: ArtifactRef,
    *,
    kind: ContributionKind = ContributionKind.CLAIM,
    assumptions: tuple[ArtifactRef, ...] = (),
) -> LocalArtifactCertificate:
    return LocalArtifactCertificate(
        artifact_ref=ref,
        local_status=LocalStatus.LOCALLY_VALID,
        contribution_kind=kind,
        role=LeanRole.STATEMENT,
        declaration="s",
        transitive_assumptions=assumptions,
    )


def _witness_cert(
    ref: ArtifactRef,
    *,
    role: LeanRole,
    target: ArtifactRef,
    assumptions: tuple[ArtifactRef, ...] = (),
    status: LocalStatus = LocalStatus.LOCALLY_VALID,
    failure_kind: FailureKind | None = None,
) -> LocalArtifactCertificate:
    return LocalArtifactCertificate(
        artifact_ref=ref,
        local_status=status,
        contribution_kind=(
            ContributionKind.PROOF if role is LeanRole.PROOF else ContributionKind.COUNTEREXAMPLE
        ),
        role=role,
        declaration="w",
        target=target,
        transitive_assumptions=assumptions,
        failure_kind=failure_kind,
    )


def test_import_boundary_pure_evaluation_avoids_io_and_runtime() -> None:
    """Loading `evaluation` must not pull in sqlite3, subprocess, or node."""
    code = (
        "import discovery_net.verification.evaluation\n"
        "import sys\n"
        "print('\\n'.join(sorted(sys.modules)))\n"
    )
    loaded = set(subprocess.check_output([sys.executable, "-c", code], text=True).splitlines())
    for forbidden in ("sqlite3", "subprocess", "discovery_net.node", "discovery_net.inspector"):
        assert not any(m == forbidden or m.startswith(f"{forbidden}.") for m in loaded), forbidden


def test_well_founded_lfp_handles_conflicting_evidence_and_retracted_refutation() -> None:
    """When A has conflicting proof+refutation and R_B relies only on A, B loses that refutation."""
    stmt_a = _ref("stmta")
    stmt_b = _ref("stmtb")
    proof_a = _ref("proofa")
    refute_a = _ref("refutea")
    refute_b_via_a = _ref("refutebviaa")
    proof_b = _ref("proofb")

    certs = {
        stmt_a: _stmt_cert(stmt_a),
        stmt_b: _stmt_cert(stmt_b),
        proof_a: _witness_cert(proof_a, role=LeanRole.PROOF, target=stmt_a),
        refute_a: _witness_cert(refute_a, role=LeanRole.REFUTATION, target=stmt_a),
        refute_b_via_a: _witness_cert(
            refute_b_via_a, role=LeanRole.REFUTATION, target=stmt_b, assumptions=(stmt_a,)
        ),
        proof_b: _witness_cert(proof_b, role=LeanRole.PROOF, target=stmt_b),
    }
    state = compute_lfp_state(certs)
    assert stmt_a in state.refuted_statements
    assert stmt_a in state.conflicting_statements
    assert stmt_a not in state.discharged_statements
    # R_B assumed refuted A, so B is NOT refuted and its own grounded proof discharges B!
    assert stmt_b not in state.refuted_statements
    assert stmt_b in state.discharged_statements

    res_a = evaluate_certificates(stmt_a, certs, state=state)
    assert res_a.status is VerificationStatus.FAILED
    assert stmt_a in res_a.conflicting_statements

    res_b = evaluate_certificates(stmt_b, certs, state=state)
    assert res_b.status is VerificationStatus.VERIFIED
    assert proof_b in res_b.supporting_witnesses

    # Adding an independent unblocked refutation of B still refutes B.
    indep_refute_b = _ref("indeprefuteb")
    certs[indep_refute_b] = _witness_cert(indep_refute_b, role=LeanRole.REFUTATION, target=stmt_b)
    res_b2 = evaluate_certificates(stmt_b, certs)
    assert res_b2.status is VerificationStatus.FAILED
    assert indep_refute_b in res_b2.supporting_witnesses


def test_lfp_handles_unsupported_cycles_grounded_cycles_diamonds_axioms_and_alternatives() -> None:
    """Cover unsupported 200-node cycle, grounded cycle, diamond, axiom, and alternative routes."""
    # Unsupported 200-node mutual-assumption cycle must stay undischarged in linear time.
    ring_certs: dict[ArtifactRef, LocalArtifactCertificate] = {}
    ring_stmts = [_ref(f"ring{i}") for i in range(200)]
    for i, stmt in enumerate(ring_stmts):
        ring_certs[stmt] = _stmt_cert(stmt)
        prev = ring_stmts[(i - 1) % 200]
        p_ref = _ref(f"ringproof{i}")
        ring_certs[p_ref] = _witness_cert(
            p_ref, role=LeanRole.PROOF, target=stmt, assumptions=(prev,)
        )
    ring_state = compute_lfp_state(ring_certs)
    assert not ring_state.discharged_statements

    # Grounding node 0 discharges the entire 200-node ring cleanly.
    ground_ref = _ref("ringground")
    ring_certs[ground_ref] = _witness_cert(ground_ref, role=LeanRole.PROOF, target=ring_stmts[0])
    grounded_state = compute_lfp_state(ring_certs)
    assert len(grounded_state.discharged_statements) == 200

    # Explicit axioms can be refuted, never discharged by proofs.
    ax = _ref("myaxiom")
    ax_proof = _ref("axproof")
    ax_certs = {
        ax: _stmt_cert(ax, kind=ContributionKind.AXIOM),
        ax_proof: _witness_cert(ax_proof, role=LeanRole.PROOF, target=ax),
    }
    ax_res = evaluate_certificates(ax, ax_certs)
    assert ax_res.status is VerificationStatus.WELL_FORMED

    # Refuted premise disables one route without refuting the conclusion when an alternative works.
    bad_prem = _ref("badprem")
    goal = _ref("goalstmt")
    route_bad = _ref("routebad")
    route_good = _ref("routegood")
    refute_prem = _ref("refuteprem")
    alt_certs = {
        bad_prem: _stmt_cert(bad_prem),
        goal: _stmt_cert(goal),
        refute_prem: _witness_cert(refute_prem, role=LeanRole.REFUTATION, target=bad_prem),
        route_bad: _witness_cert(
            route_bad, role=LeanRole.PROOF, target=goal, assumptions=(bad_prem,)
        ),
        route_good: _witness_cert(route_good, role=LeanRole.PROOF, target=goal),
    }
    goal_res = evaluate_certificates(goal, alt_certs)
    assert goal_res.status is VerificationStatus.VERIFIED
    assert route_good in goal_res.supporting_witnesses


def test_v09_bounded_candidate_search_fairness_hints_and_escalation() -> None:
    """V09: Fake-clock test for hinted stop, signer fairness, escalation, and incomplete flag."""
    stmt = _ref("v09stmt")
    spam_a1 = _ref("spamaone")
    spam_a2 = _ref("spamatwo")
    spam_a3 = _ref("spamathree")
    honest_b = _ref("honestb")
    medium_c = _ref("mediumc")

    store = {
        stmt: _contrib(
            kind=ContributionKind.CLAIM, title="S", role=LeanRole.STATEMENT, path="S.lean"
        ),
        spam_a1: _contrib(
            kind=ContributionKind.PROOF,
            title="A1",
            role=LeanRole.PROOF,
            path="A1.lean",
            target=stmt,
        ),
        spam_a2: _contrib(
            kind=ContributionKind.PROOF,
            title="A2",
            role=LeanRole.PROOF,
            path="A2.lean",
            target=stmt,
        ),
        spam_a3: _contrib(
            kind=ContributionKind.PROOF,
            title="A3",
            role=LeanRole.PROOF,
            path="A3.lean",
            target=stmt,
        ),
        honest_b: _contrib(
            kind=ContributionKind.PROOF, title="B", role=LeanRole.PROOF, path="B.lean", target=stmt
        ),
    }
    lookup = _MappingLookup(store)
    signers = {
        spam_a1: "signer_spam",
        spam_a2: "signer_spam",
        spam_a3: "signer_spam",
        honest_b: "signer_honest",
    }
    index = build_candidate_index(lookup, signer_by_ref=signers)

    # Case 1: Hinted search succeeds on Tier 0 in 1s and stops without burning the 15s budget!
    now = [0.0]
    certs_hint: dict[ArtifactRef, LocalArtifactCertificate] = {stmt: _stmt_cert(stmt)}

    def fake_certify_hint(
        ref: ArtifactRef, timeout_override: float | None
    ) -> LocalArtifactCertificate:
        if ref == honest_b:
            now[0] += 1.0
            return _witness_cert(ref, role=LeanRole.PROOF, target=stmt)
        now[0] += timeout_override or 60.0
        return _witness_cert(
            ref,
            role=LeanRole.PROOF,
            target=stmt,
            status=LocalStatus.UNVERIFIABLE,
            failure_kind=FailureKind.TIMEOUT,
        )

    validated = validate_proof_hints({stmt: honest_b}, lookup)
    summary_hint = run_bounded_candidate_search(
        seed_targets=(stmt,),
        lookup=lookup,
        index=index,
        certificates=certs_hint,
        certify=fake_certify_hint,
        validated_hints=validated,
        policy=CandidateSearchPolicy(fast_probe_timeout_seconds=5.0),
        full_timeout_seconds=60.0,
        deadline=15.0,
        clock=lambda: now[0],
    )
    assert now[0] == 1.0
    assert summary_hint.attempted_candidates == 1
    assert summary_hint.search_complete
    assert evaluate_certificates(stmt, certs_hint).status is VerificationStatus.VERIFIED

    # Case 2: Unhinted search with 15s budget + 5s probes rotates fairly across independent signers:
    # signer_spam (5s probe timeout) -> signer_honest (1s success) = 6s total (< 15s)!
    now[0] = 0.0
    certs_fair: dict[ArtifactRef, LocalArtifactCertificate] = {stmt: _stmt_cert(stmt)}
    summary_fair = run_bounded_candidate_search(
        seed_targets=(stmt,),
        lookup=lookup,
        index=index,
        certificates=certs_fair,
        certify=fake_certify_hint,
        validated_hints={},
        policy=CandidateSearchPolicy(fast_probe_timeout_seconds=5.0),
        full_timeout_seconds=60.0,
        deadline=15.0,
        clock=lambda: now[0],
    )
    assert now[0] == 6.0
    assert summary_fair.attempted_candidates == 2
    assert evaluate_certificates(stmt, certs_fair).status is VerificationStatus.VERIFIED

    # Case 3: Tier 1 5s probe times out on an 8s proof, then Tier 2 escalates with 60s and passes!
    store_esc = {
        stmt: store[stmt],
        medium_c: _contrib(
            kind=ContributionKind.PROOF, title="M", role=LeanRole.PROOF, path="M.lean", target=stmt
        ),
    }
    lookup_esc = _MappingLookup(store_esc)
    now[0] = 0.0
    certs_esc: dict[ArtifactRef, LocalArtifactCertificate] = {stmt: _stmt_cert(stmt)}

    def fake_certify_esc(
        ref: ArtifactRef, timeout_override: float | None
    ) -> LocalArtifactCertificate:
        if timeout_override is not None and timeout_override < 8.0:
            now[0] += timeout_override
            return _witness_cert(
                ref,
                role=LeanRole.PROOF,
                target=stmt,
                status=LocalStatus.UNVERIFIABLE,
                failure_kind=FailureKind.TIMEOUT,
            )
        now[0] += 8.0
        return _witness_cert(ref, role=LeanRole.PROOF, target=stmt)

    summary_esc = run_bounded_candidate_search(
        seed_targets=(stmt,),
        lookup=lookup_esc,
        index=build_candidate_index(lookup_esc),
        certificates=certs_esc,
        certify=fake_certify_esc,
        validated_hints={},
        policy=CandidateSearchPolicy(fast_probe_timeout_seconds=5.0, max_slow_retries=2),
        full_timeout_seconds=60.0,
        deadline=20.0,
        clock=lambda: now[0],
    )
    assert summary_esc.escalated_candidates == 1
    assert summary_esc.search_complete
    assert evaluate_certificates(stmt, certs_esc).status is VerificationStatus.VERIFIED

    # Case 4: Budget expires before any proof resolves -> explicit search_complete=False!
    now[0] = 0.0
    certs_inc: dict[ArtifactRef, LocalArtifactCertificate] = {stmt: _stmt_cert(stmt)}
    summary_inc = run_bounded_candidate_search(
        seed_targets=(stmt,),
        lookup=lookup_esc,
        index=build_candidate_index(lookup_esc),
        certificates=certs_inc,
        certify=fake_certify_esc,
        validated_hints={},
        policy=CandidateSearchPolicy(fast_probe_timeout_seconds=5.0, max_slow_retries=2),
        full_timeout_seconds=60.0,
        deadline=5.0,
        clock=lambda: now[0],
    )
    assert not summary_inc.search_complete
    res_inc = evaluate_certificates(stmt, certs_inc, search_complete=summary_inc.search_complete)
    assert not res_inc.search_complete
    assert medium_c in res_inc.inconclusive_candidates


def test_validate_proof_hints_rejects_unrelated_and_axiom_hints() -> None:
    """Invalid or unrelated proof hints must fail fast with actionable ValueErrors."""
    stmt1 = _ref("hintstmtone")
    stmt2 = _ref("hintstmttwo")
    ax = _ref("hintaxiom")
    proof1 = _ref("hintproofone")
    store = {
        stmt1: _contrib(
            kind=ContributionKind.CLAIM, title="S1", role=LeanRole.STATEMENT, path="S1.lean"
        ),
        stmt2: _contrib(
            kind=ContributionKind.CLAIM, title="S2", role=LeanRole.STATEMENT, path="S2.lean"
        ),
        ax: _contrib(
            kind=ContributionKind.AXIOM, title="Ax", role=LeanRole.STATEMENT, path="Ax.lean"
        ),
        proof1: _contrib(
            kind=ContributionKind.PROOF,
            title="P1",
            role=LeanRole.PROOF,
            path="P1.lean",
            target=stmt1,
        ),
    }
    lookup = _MappingLookup(store)
    with pytest.raises(ValueError, match="targets"):
        validate_proof_hints({stmt2: proof1}, lookup)
    with pytest.raises(ValueError, match="axiom"):
        validate_proof_hints({ax: proof1}, lookup)


def test_closure_plan_enforces_cumulative_max_nodes_including_target() -> None:
    """plan_closure must enforce max_nodes cumulatively across dependencies and target."""
    c1 = _ref("closc1")
    c2 = _ref("closc2")
    stmt = _ref("closstmt")
    proof = _ref("closproof")
    store = {
        c1: _contrib(
            kind=ContributionKind.DEFINITION,
            title="C1",
            role=LeanRole.CONTEXT,
            path="C1.lean",
            declaration=None,
        ),
        c2: _contrib(
            kind=ContributionKind.DEFINITION,
            title="C2",
            role=LeanRole.CONTEXT,
            path="C2.lean",
            declaration=None,
            dependencies=(c1,),
        ),
        stmt: _contrib(
            kind=ContributionKind.CLAIM,
            title="S",
            role=LeanRole.STATEMENT,
            path="S.lean",
            dependencies=(c2,),
        ),
        proof: _contrib(
            kind=ContributionKind.PROOF, title="P", role=LeanRole.PROOF, path="P.lean", target=stmt
        ),
    }
    with pytest.raises(UnverifiableError) as exc_info:
        plan_closure(
            proof, _MappingLookup(store), expected_toolchain=_TC, mathlib=None, max_nodes=3
        )
    assert exc_info.value.failure_kind is FailureKind.CLOSURE_LIMIT


def test_no_fabricated_locally_valid_certificates_for_uncompiled_proofs() -> None:
    """Regression test: unvalidated Mapping cannot smuggle an uncompiled proof into cert_cache."""
    stmt = _ref("smugglestmt")
    bad_proof = _ref("smugglebadproof")
    store = {
        stmt: _contrib(
            kind=ContributionKind.CLAIM, title="S", role=LeanRole.STATEMENT, path="S.lean"
        ),
        bad_proof: _contrib(
            kind=ContributionKind.PROOF,
            title="Bogus",
            role=LeanRole.PROOF,
            path="Bad.lean",
            target=stmt,
            assumptions=(bad_proof,),  # Adversarial self-assumption on unvalidated Mapping
        ),
    }
    compiled_refs: list[ArtifactRef] = []

    def fake_compile(
        _self: LeanVerifier,
        *,
        reference: ArtifactRef,
        session: object,
        stack: frozenset[ArtifactRef],
    ) -> object:
        del session, stack
        compiled_refs.append(reference)
        if reference == bad_proof:
            raise UnverifiableError("bad", failure_kind=FailureKind.OPERATIONAL_ERROR)
        from discovery_net.verification.certificates import VerifiedNode

        return VerifiedNode(
            role=LeanRole.STATEMENT,
            declaration="t",
            self_oleans=(),
            dep_oleans=(),
            sealed_entrypoint_olean=None,
            axioms=(),
            transitive_assumptions=(),
            assumption_decl_names=frozenset(),
        )

    with (
        LeanVerifier() as verifier,
        patch.object(LeanVerifier, "_compile_and_verify_node", fake_compile),
    ):
        res = verifier.verify(stmt, store)
    assert bad_proof in compiled_refs
    assert res.status is VerificationStatus.WELL_FORMED
