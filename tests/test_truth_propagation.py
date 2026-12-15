import random
from datetime import UTC, datetime

from discovery_net.indexing import (
    ClaimValuation,
    KnowledgeGraphIndex,
    LeanVerdict,
    TruthGraphEvaluator,
    TruthValue,
)
from discovery_net.indexing.truth_propagation import (
    HyperArc,
    SupportLevel,
    TierDelta,
    TierEngine,
    combine_truth,
    compute_grounded_defeated,
)
from discovery_net.inspector.seed import seed_ledger_snapshot
from discovery_net.knowledge_graph import (
    ArtifactRef,
    Contribution,
    ContributionKind,
    ContributionRelation,
    LeanRole,
    LeanSpec,
    RelationKind,
    SourceFile,
)

NOW = datetime(2026, 12, 14, 12, 0, tzinfo=UTC)


def _ref(name: str) -> ArtifactRef:
    return ArtifactRef(f"cid-{name}")


def _contrib(kind: ContributionKind, title: str) -> Contribution:
    return Contribution(kind=kind, title=title, body="", created_at=NOW)


def _lean_contrib(
    kind: ContributionKind,
    title: str,
    *,
    role: LeanRole,
    path: str,
    declaration: str | None = None,
    target: ArtifactRef | None = None,
    dependencies: tuple[ArtifactRef, ...] = (),
    assumptions: tuple[ArtifactRef, ...] = (),
) -> Contribution:
    return Contribution(
        kind=kind,
        title=title,
        body="",
        created_at=NOW,
        files=(SourceFile(path=path, content="-- lean source\n"),),
        lean=LeanSpec(
            toolchain="leanprover/lean4:v4.36.0",
            role=role,
            entrypoint=path,
            declaration=declaration,
            target=target,
            dependencies=tuple(sorted(dependencies)),
            assumptions=tuple(sorted(assumptions)),
        ),
    )


def _rel(src: ArtifactRef, dst: ArtifactRef, kind: RelationKind) -> ContributionRelation:
    return ContributionRelation(
        from_contribution=src,
        to_contribution=dst,
        kind=kind,
        created_at=NOW,
    )


def _assert_matches_full_recompute(ev: TruthGraphEvaluator) -> None:
    inc_claims = ev.all_claim_valuations()
    inc_witnesses = ev.all_witness_valuations()
    ev.recompute_all()
    assert inc_claims == ev.all_claim_valuations()
    assert inc_witnesses == ev.all_witness_valuations()


def test_generic_tier_engine_and_dung_grounded_extension_work_domain_agnostically() -> None:
    """Verify the B-hypergraph ADT and pure algorithms operate over arbitrary hashable node IDs."""
    engine: TierEngine[str] = TierEngine()
    delta: TierDelta[str] = TierDelta()
    delta.record_arc_change(
        "p_ab",
        engine.sync_arc(
            "p_ab",
            HyperArc(
                arc_id="p_ab",
                owner="p_ab",
                asms=frozenset({"A"}),
                positive_targets=frozenset({"B"}),
            ),
        ),
    )
    engine.apply_delta(delta)
    assert combine_truth(engine.support("A"), engine.is_refuted("A")) is TruthValue.UNPROVEN
    assert combine_truth(engine.support("B"), engine.is_refuted("B")) is TruthValue.CONDITIONAL

    # Grounded Dung semantics: mutual attack cycle (o1 <-> o2) leaves both UNDECIDED -> target safe.
    defeated_mutual = compute_grounded_defeated(
        {"p": {"o1"}, "o1": {"o2"}, "o2": {"o1"}},
        {"o1", "o2"},
    )
    assert "p" not in defeated_mutual

    # Unattacked attacker o3 defeats o2, making o1 IN and defeating p.
    defeated_chain = compute_grounded_defeated(
        {"p": {"o1"}, "o1": {"o2"}, "o2": {"o3"}},
        {"o1", "o2", "o3"},
    )
    assert defeated_chain == {"o2", "p"}
    assert SupportLevel.UNPROVEN < SupportLevel.CONDITIONAL < SupportLevel.VERIFIED


def test_rfc0002_four_stage_append_only_trajectory_and_no_denying_antecedent() -> None:
    """Covers RFC 0002 Figure 2 stages t0 -> t1 -> t2 (cut) -> t3 (OR-reroute)."""
    ev = TruthGraphEvaluator()
    a, b, c = _ref("A"), _ref("B"), _ref("C")
    p_b, p_c = _ref("P_B"), _ref("P_C")

    # Stage t0: Open conjecture A (U) supports conditional cone A |- B |- C.
    for r, title in ((a, "A"), (b, "B"), (c, "C")):
        ev.add_contribution(r, _contrib(ContributionKind.CLAIM, title))
    ev.add_contribution(p_b, _contrib(ContributionKind.PROOF, "A implies B"))
    ev.add_contribution(p_c, _contrib(ContributionKind.PROOF, "B implies C"))
    ev.add_relation(_rel(p_b, a, RelationKind.ASSUMES))
    ev.add_relation(_rel(p_b, b, RelationKind.PROVES))
    ev.add_relation(_rel(p_c, b, RelationKind.ASSUMES))
    ev.add_relation(_rel(p_c, c, RelationKind.PROVES))

    assert ev.claim_valuation(a).reviewed is TruthValue.UNPROVEN
    assert ev.claim_valuation(b).reviewed is TruthValue.CONDITIONAL
    assert ev.claim_valuation(c).reviewed is TruthValue.CONDITIONAL

    # Stage t1: Refutation K -> A flips A to REFUTED; P_B becomes inert and B reverts to UNPROVEN
    # (never REFUTED, avoiding denying the antecedent). P_C assumes unrefuted B, so C stays C.
    k = _ref("K_A")
    ev.add_contribution(k, _contrib(ContributionKind.COUNTEREXAMPLE, "Refutes A"))
    ev.add_relation(_rel(k, a, RelationKind.REFUTES))

    assert ev.claim_valuation(a).reviewed is TruthValue.REFUTED
    assert ev.witness_valuation(p_b).reviewed is TruthValue.UNPROVEN
    assert ev.claim_valuation(b).reviewed is TruthValue.UNPROVEN
    assert ev.claim_valuation(c).reviewed is TruthValue.CONDITIONAL

    # Trying to prove refuted A creates CONTRADICTORY on A, while keeping P_B permanently inert
    # (blocking ex falso explosion).
    p_a_bad = _ref("P_A_bad")
    ev.add_contribution(p_a_bad, _contrib(ContributionKind.PROOF, "Invalid proof of refuted A"))
    ev.add_relation(_rel(p_a_bad, a, RelationKind.PROVES))
    assert ev.claim_valuation(a).reviewed is TruthValue.CONTRADICTORY
    assert ev.witness_valuation(p_b).reviewed is TruthValue.UNPROVEN
    assert ev.claim_valuation(b).reviewed is TruthValue.UNPROVEN

    # Stage t3 (Path ii): Weakened-hypothesis OR-reroute P'_B(A') -> B rescues B and C -> T.
    a_prime, p_a_prime, p_b_prime = _ref("A_prime"), _ref("P_A_prime"), _ref("P_B_prime")
    ev.add_contribution(a_prime, _contrib(ContributionKind.CLAIM, "Weakened A'"))
    ev.add_contribution(p_a_prime, _contrib(ContributionKind.PROOF, "Proves A'"))
    ev.add_contribution(p_b_prime, _contrib(ContributionKind.PROOF, "A' implies B"))
    ev.add_relation(_rel(p_a_prime, a_prime, RelationKind.PROVES))
    ev.add_relation(_rel(p_b_prime, a_prime, RelationKind.ASSUMES))
    ev.add_relation(_rel(p_b_prime, b, RelationKind.PROVES))

    assert ev.claim_valuation(a_prime).reviewed is TruthValue.VERIFIED
    assert ev.claim_valuation(b).reviewed is TruthValue.VERIFIED
    assert ev.claim_valuation(c).reviewed is TruthValue.VERIFIED
    _assert_matches_full_recompute(ev)


def test_rfc0002_stage_t2_upstream_cut_discharge_via_implication_bridge() -> None:
    """Path (i): Proved implication bridge D => A* discharges Cut and revives B, C -> VERIFIED."""
    ev = TruthGraphEvaluator()
    a_star, b, c, d = _ref("A_star"), _ref("B"), _ref("C"), _ref("D")
    p_b, p_c, p_d, p_bridge = _ref("P_B"), _ref("P_C"), _ref("P_D"), _ref("P_bridge")

    for r in (a_star, b, c, d):
        ev.add_contribution(r, _contrib(ContributionKind.CLAIM, r))
    for r in (p_b, p_c, p_d, p_bridge):
        ev.add_contribution(r, _contrib(ContributionKind.PROOF, r))

    ev.add_relation(_rel(p_b, a_star, RelationKind.ASSUMES))
    ev.add_relation(_rel(p_b, b, RelationKind.PROVES))
    ev.add_relation(_rel(p_c, b, RelationKind.ASSUMES))
    ev.add_relation(_rel(p_c, c, RelationKind.PROVES))

    assert ev.claim_valuation(a_star).reviewed is TruthValue.UNPROVEN
    assert ev.claim_valuation(b).reviewed is TruthValue.CONDITIONAL
    assert ev.claim_valuation(c).reviewed is TruthValue.CONDITIONAL

    # Attach proved D and bridge D => A* without mutating any downstream CIDs.
    ev.add_relation(_rel(p_d, d, RelationKind.PROVES))
    ev.add_relation(_rel(p_bridge, d, RelationKind.ASSUMES))
    ev.add_relation(_rel(p_bridge, a_star, RelationKind.PROVES))

    assert ev.claim_valuation(a_star).reviewed is TruthValue.VERIFIED
    assert ev.claim_valuation(b).reviewed is TruthValue.VERIFIED
    assert ev.claim_valuation(c).reviewed is TruthValue.VERIFIED
    _assert_matches_full_recompute(ev)


def test_equivalence_cycle_never_bootstraps_and_collapses_when_anchor_defeated() -> None:
    """RFC 0002 Proposition 1 + DRed floating-cycle collapse."""
    ev = TruthGraphEvaluator()
    a, b = _ref("A"), _ref("B")
    p_ab, p_ba, p_anchor, obj = _ref("P_AB"), _ref("P_BA"), _ref("P_anchor"), _ref("Obj")

    ev.add_contribution(a, _contrib(ContributionKind.CLAIM, "A"))
    ev.add_contribution(b, _contrib(ContributionKind.CLAIM, "B"))
    ev.add_contribution(p_ab, _contrib(ContributionKind.PROOF, "B -> A"))
    ev.add_contribution(p_ba, _contrib(ContributionKind.PROOF, "A -> B"))
    ev.add_relation(_rel(p_ab, b, RelationKind.ASSUMES))
    ev.add_relation(_rel(p_ab, a, RelationKind.PROVES))
    ev.add_relation(_rel(p_ba, a, RelationKind.ASSUMES))
    ev.add_relation(_rel(p_ba, b, RelationKind.PROVES))

    # Open equivalence cycle A <-> B stays CONDITIONAL, never phantom VERIFIED.
    assert ev.claim_valuation(a).reviewed is TruthValue.CONDITIONAL
    assert ev.claim_valuation(b).reviewed is TruthValue.CONDITIONAL

    # Anchoring A with an unconditional proof upgrades both A and B to VERIFIED.
    ev.add_contribution(p_anchor, _contrib(ContributionKind.PROOF, "Proves A"))
    ev.add_relation(_rel(p_anchor, a, RelationKind.PROVES))
    assert ev.claim_valuation(a).reviewed is TruthValue.VERIFIED
    assert ev.claim_valuation(b).reviewed is TruthValue.VERIFIED

    # Defeating the anchor collapses BOTH A and B back to CONDITIONAL (no self-justified cycle).
    ev.add_contribution(obj, _contrib(ContributionKind.OBJECTION, "Flaw in anchor"))
    ev.add_relation(_rel(obj, p_anchor, RelationKind.CONTRADICTS))
    assert ev.claim_valuation(a).reviewed is TruthValue.CONDITIONAL
    assert ev.claim_valuation(b).reviewed is TruthValue.CONDITIONAL
    _assert_matches_full_recompute(ev)


def test_negation_cycle_converges_uniquely_without_oscillation() -> None:
    """RFC 0002 Theorem 2: P0 -> A, A |- B, B |- ~A converges uniquely to A=K, B=U."""
    ev = TruthGraphEvaluator()
    a, b = _ref("A"), _ref("B")
    p0, p_ab, k_ba = _ref("P0"), _ref("P_AB"), _ref("K_BA")

    ev.add_contribution(a, _contrib(ContributionKind.CLAIM, "A"))
    ev.add_contribution(b, _contrib(ContributionKind.CLAIM, "B"))
    ev.add_contribution(p0, _contrib(ContributionKind.PROOF, "P0"))
    ev.add_contribution(p_ab, _contrib(ContributionKind.PROOF, "A -> B"))
    ev.add_contribution(k_ba, _contrib(ContributionKind.COUNTEREXAMPLE, "B -> ~A"))

    ev.add_relation(_rel(p0, a, RelationKind.PROVES))
    ev.add_relation(_rel(p_ab, a, RelationKind.ASSUMES))
    ev.add_relation(_rel(p_ab, b, RelationKind.PROVES))
    ev.add_relation(_rel(k_ba, b, RelationKind.ASSUMES))
    ev.add_relation(_rel(k_ba, a, RelationKind.REFUTES))

    # Pass 1 freezes s^-(A) = 1; Pass 2 evaluates A = (T, 1) = K and blocks P_AB so B = U.
    assert ev.claim_valuation(a).reviewed is TruthValue.CONTRADICTORY
    assert ev.claim_valuation(b).reviewed is TruthValue.UNPROVEN
    assert ev.witness_valuation(p_ab).reviewed is TruthValue.UNPROVEN
    _assert_matches_full_recompute(ev)


def test_diamond_with_surviving_alternate_proof_preserves_downstream_verified() -> None:
    ev = TruthGraphEvaluator()
    a, e, d, f = _ref("A"), _ref("E"), _ref("D"), _ref("F")
    p_a, p_e, p_ad, p_ed, p_df, k_a = (
        _ref("P_A"),
        _ref("P_E"),
        _ref("P_AD"),
        _ref("P_ED"),
        _ref("P_DF"),
        _ref("K_A"),
    )

    for r in (a, e, d, f):
        ev.add_contribution(r, _contrib(ContributionKind.CLAIM, r))
    for r in (p_a, p_e, p_ad, p_ed, p_df):
        ev.add_contribution(r, _contrib(ContributionKind.PROOF, r))

    ev.add_relation(_rel(p_a, a, RelationKind.PROVES))
    ev.add_relation(_rel(p_e, e, RelationKind.PROVES))
    ev.add_relation(_rel(p_ad, a, RelationKind.ASSUMES))
    ev.add_relation(_rel(p_ad, d, RelationKind.PROVES))
    ev.add_relation(_rel(p_ed, e, RelationKind.ASSUMES))
    ev.add_relation(_rel(p_ed, d, RelationKind.PROVES))
    ev.add_relation(_rel(p_df, d, RelationKind.ASSUMES))
    ev.add_relation(_rel(p_df, f, RelationKind.PROVES))

    assert ev.claim_valuation(d).reviewed is TruthValue.VERIFIED
    assert ev.claim_valuation(f).reviewed is TruthValue.VERIFIED

    # Refuting A kills branch P_AD, but DRed preserves D and F via surviving branch P_ED.
    ev.add_contribution(k_a, _contrib(ContributionKind.COUNTEREXAMPLE, "Refutes A"))
    ev.add_relation(_rel(k_a, a, RelationKind.REFUTES))

    assert ev.claim_valuation(a).reviewed is TruthValue.CONTRADICTORY
    assert ev.witness_valuation(p_ad).reviewed is TruthValue.UNPROVEN
    assert ev.claim_valuation(d).reviewed is TruthValue.VERIFIED
    assert ev.claim_valuation(f).reviewed is TruthValue.VERIFIED
    _assert_matches_full_recompute(ev)


def test_formal_informal_firewall_and_formalizes_isolation() -> None:
    """RFC 0002 Section 5 Laws 1, 2, 3."""
    ev = TruthGraphEvaluator()
    a_lean, b_lean, a_prose = _ref("A_L"), _ref("B_L"), _ref("A_prose")
    p_a_informal, p_ab_lean, k_a_lean, obj_k = (
        _ref("P_A_inf"),
        _ref("P_AB_L"),
        _ref("K_A_L"),
        _ref("Obj_K"),
    )

    ev.add_contribution(
        a_lean,
        _lean_contrib(
            ContributionKind.CLAIM,
            "Formal A",
            role=LeanRole.STATEMENT,
            path="T/A.lean",
            declaration="claimA",
        ),
    )
    ev.add_contribution(
        b_lean,
        _lean_contrib(
            ContributionKind.CLAIM,
            "Formal B",
            role=LeanRole.STATEMENT,
            path="T/B.lean",
            declaration="claimB",
        ),
    )
    ev.add_contribution(a_prose, _contrib(ContributionKind.CLAIM, "Prose A"))
    ev.add_relation(_rel(a_lean, a_prose, RelationKind.FORMALIZES))

    # Informal proof of A_L elevates A_L only on tier R, never tier L (Law 1).
    ev.add_contribution(p_a_informal, _contrib(ContributionKind.PROOF, "Informal proof of A_L"))
    ev.add_relation(_rel(p_a_informal, a_lean, RelationKind.PROVES))

    # Certified Lean proof P_AB_L: A_L |-_L B_L gives B_L = (C_L, T_R).
    ev.add_contribution(
        p_ab_lean,
        _lean_contrib(
            ContributionKind.PROOF,
            "Formal A -> B",
            role=LeanRole.PROOF,
            path="T/AB.lean",
            declaration="proofAB",
            target=b_lean,
            assumptions=(a_lean,),
        ),
    )
    ev.set_lean_verdict(p_ab_lean, LeanVerdict.CERTIFIED)

    assert ev.claim_valuation(a_lean) == ClaimValuation(
        lean=TruthValue.UNPROVEN,
        reviewed=TruthValue.VERIFIED,
    )
    assert ev.claim_valuation(b_lean) == ClaimValuation(
        lean=TruthValue.CONDITIONAL,
        reviewed=TruthValue.VERIFIED,
    )
    # Law 2: formalizes never propagates truth into prose A.
    assert ev.claim_valuation(a_prose) == ClaimValuation(
        lean=TruthValue.UNPROVEN,
        reviewed=TruthValue.UNPROVEN,
    )

    # Law 3: Certified Lean refutation K_A_L forces refutation on BOTH tiers and is indefeasible.
    ev.add_contribution(
        k_a_lean,
        _lean_contrib(
            ContributionKind.COUNTEREXAMPLE,
            "Formal ~A",
            role=LeanRole.REFUTATION,
            path="T/RefuteA.lean",
            declaration="refuteA",
            target=a_lean,
        ),
    )
    ev.set_lean_verdict(k_a_lean, LeanVerdict.CERTIFIED)
    ev.add_contribution(obj_k, _contrib(ContributionKind.OBJECTION, "Informal objection to Lean"))
    ev.add_relation(_rel(obj_k, k_a_lean, RelationKind.CONTRADICTS))

    assert ev.claim_valuation(a_lean).lean is TruthValue.REFUTED
    assert ev.claim_valuation(a_lean).reviewed is TruthValue.CONTRADICTORY
    assert ev.claim_valuation(b_lean).lean is TruthValue.UNPROVEN
    assert ev.claim_valuation(b_lean).reviewed is TruthValue.UNPROVEN
    assert not ev.witness_valuation(k_a_lean).defeated_reviewed

    # A Lean-failed proof cannot certify even on tier R despite a PROVES relation.
    p_failed = _ref("P_failed")
    ev.add_contribution(
        p_failed,
        _lean_contrib(
            ContributionKind.PROOF,
            "Broken Lean proof",
            role=LeanRole.PROOF,
            path="T/Broken.lean",
            declaration="broken",
            target=b_lean,
        ),
    )
    ev.add_relation(_rel(p_failed, b_lean, RelationKind.PROVES))
    ev.set_lean_verdict(p_failed, LeanVerdict.FAILED)
    assert ev.witness_valuation(p_failed).defeated_reviewed
    assert ev.claim_valuation(b_lean).lean is TruthValue.UNPROVEN
    assert ev.claim_valuation(b_lean).reviewed is TruthValue.UNPROVEN
    _assert_matches_full_recompute(ev)


def test_dung_grounded_defeaters_reinstatement_and_custom_policy() -> None:
    ev = TruthGraphEvaluator()
    claim, proof, obj, retr = _ref("C"), _ref("P"), _ref("Obj"), _ref("Retr")
    ev.add_contribution(claim, _contrib(ContributionKind.CLAIM, "Claim"))
    ev.add_contribution(proof, _contrib(ContributionKind.PROOF, "Proof"))
    ev.add_relation(_rel(proof, claim, RelationKind.PROVES))
    assert ev.claim_valuation(claim).reviewed is TruthValue.VERIFIED

    # Undefeated objection undercuts informal proof.
    ev.add_contribution(obj, _contrib(ContributionKind.OBJECTION, "Gap in lemma 2"))
    ev.add_relation(_rel(obj, proof, RelationKind.CONTRADICTS))
    assert ev.witness_valuation(proof).defeated_reviewed
    assert ev.claim_valuation(claim).reviewed is TruthValue.UNPROVEN

    # Retraction of the objection reinstates the proof (Dung grounded semantics).
    ev.add_contribution(retr, _contrib(ContributionKind.RETRACTION, "Withdrawn objection"))
    ev.add_relation(_rel(retr, obj, RelationKind.RETRACTS))
    assert not ev.witness_valuation(proof).defeated_reviewed
    assert ev.claim_valuation(claim).reviewed is TruthValue.VERIFIED

    # Custom policy hook can override reviewed-tier defeat (RFC 0001 review committee seam).
    class _AlwaysDefeatProof:
        def is_defeated(
            self,
            target: ArtifactRef,
            incoming_defeaters: frozenset[ArtifactRef],
            grounded_defeated: bool,
        ) -> bool:
            del incoming_defeaters, grounded_defeated
            return target == proof

    ev.set_defeater_policy(_AlwaysDefeatProof())
    assert ev.claim_valuation(claim).reviewed is TruthValue.UNPROVEN
    _assert_matches_full_recompute(ev)


def test_axiom_footprints_propagate_override_and_block_refuted_axioms() -> None:
    ev = TruthGraphEvaluator()
    defn, ax1, c1, c2 = _ref("Def"), _ref("Ax1"), _ref("C1"), _ref("C2")
    p1, p2, p1_clean, k_ax = _ref("P1"), _ref("P2"), _ref("P1_clean"), _ref("K_Ax")

    ev.add_contribution(defn, _contrib(ContributionKind.DEFINITION, "Conservative def"))
    ev.add_contribution(ax1, _contrib(ContributionKind.AXIOM, "Custom axiom"))
    ev.add_contribution(c1, _contrib(ContributionKind.CLAIM, "Claim 1"))
    ev.add_contribution(c2, _contrib(ContributionKind.CLAIM, "Claim 2"))
    ev.add_contribution(p1, _contrib(ContributionKind.PROOF, "Ax1 |- C1"))
    ev.add_contribution(p2, _contrib(ContributionKind.PROOF, "C1 |- C2"))

    ev.add_relation(_rel(p1, defn, RelationKind.USES_CONTEXT))
    ev.add_relation(_rel(p1, ax1, RelationKind.ASSUMES))
    ev.add_relation(_rel(p1, c1, RelationKind.PROVES))
    ev.add_relation(_rel(p2, c1, RelationKind.ASSUMES))
    ev.add_relation(_rel(p2, c2, RelationKind.PROVES))

    # Definition contributes empty footprint; custom axiom propagates monotonically to C1 & C2.
    assert ev.claim_valuation(ax1).reviewed is TruthValue.VERIFIED
    assert ev.claim_valuation(ax1).reviewed_axioms == frozenset({ax1})
    assert ev.claim_valuation(c1).reviewed is TruthValue.VERIFIED
    assert ev.claim_valuation(c1).reviewed_axioms == frozenset({ax1})
    assert ev.claim_valuation(c2).reviewed is TruthValue.VERIFIED
    assert ev.claim_valuation(c2).reviewed_axioms == frozenset({ax1})

    # Adding an axiom-free proof of C1 strips Ax1 from both C1 and downstream C2.
    ev.add_contribution(p1_clean, _contrib(ContributionKind.PROOF, "Axiom-free C1"))
    ev.add_relation(_rel(p1_clean, c1, RelationKind.PROVES))
    assert ev.claim_valuation(c1).reviewed_axioms == frozenset()
    assert ev.claim_valuation(c2).reviewed_axioms == frozenset()

    # Refuting Ax1 marks it CONTRADICTORY and disables P1; C1/C2 stay VERIFIED via P1_clean.
    ev.add_contribution(k_ax, _contrib(ContributionKind.COUNTEREXAMPLE, "Ax1 inconsistent"))
    ev.add_relation(_rel(k_ax, ax1, RelationKind.REFUTES))
    assert ev.claim_valuation(ax1).reviewed is TruthValue.CONTRADICTORY
    assert ev.witness_valuation(p1).reviewed is TruthValue.UNPROVEN
    assert ev.claim_valuation(c1).reviewed is TruthValue.VERIFIED
    assert ev.claim_valuation(c2).reviewed is TruthValue.VERIFIED
    _assert_matches_full_recompute(ev)


def test_dred_locality_touches_only_affected_cone_on_large_graph() -> None:
    ev = TruthGraphEvaluator()
    for idx in range(80):
        c_a, c_b = _ref(f"A_{idx}"), _ref(f"B_{idx}")
        p_a, p_ab = _ref(f"PA_{idx}"), _ref(f"PAB_{idx}")
        ev.add_contribution(c_a, _contrib(ContributionKind.CLAIM, f"A {idx}"))
        ev.add_contribution(c_b, _contrib(ContributionKind.CLAIM, f"B {idx}"))
        ev.add_contribution(p_a, _contrib(ContributionKind.PROOF, f"PA {idx}"))
        ev.add_contribution(p_ab, _contrib(ContributionKind.PROOF, f"PAB {idx}"))
        ev.add_relation(_rel(p_a, c_a, RelationKind.PROVES))
        ev.add_relation(_rel(p_ab, c_a, RelationKind.ASSUMES))
        ev.add_relation(_rel(p_ab, c_b, RelationKind.PROVES))

    # Refuting A_0 triggers DRed ONLY on component 0 (<= 6 nodes), not all 320 nodes.
    k0 = _ref("K_0")
    ev.add_contribution(k0, _contrib(ContributionKind.COUNTEREXAMPLE, "Refutes A_0"))
    ev.add_relation(_rel(k0, _ref("A_0"), RelationKind.REFUTES))

    assert ev.claim_valuation(_ref("A_0")).reviewed is TruthValue.CONTRADICTORY
    assert ev.claim_valuation(_ref("B_0")).reviewed is TruthValue.UNPROVEN
    assert ev.claim_valuation(_ref("B_79")).reviewed is TruthValue.VERIFIED
    assert ev.last_metrics.last_affected_nodes <= 6
    _assert_matches_full_recompute(ev)


def test_from_index_and_from_snapshot_evaluate_seed_ledger_identically() -> None:
    snapshot = seed_ledger_snapshot()
    index = KnowledgeGraphIndex()
    index.refresh(snapshot)

    by_snapshot = TruthGraphEvaluator.from_snapshot(snapshot)
    by_index = TruthGraphEvaluator.from_index(index)

    assert by_snapshot.all_claim_valuations() == by_index.all_claim_valuations()
    assert by_snapshot.all_witness_valuations() == by_index.all_witness_valuations()

    # In seed_ledger_snapshot, the proof of Riemann hypothesis is contradicted by an objection.
    claims = {
        indexed.artifact.title: indexed.artifact_ref
        for indexed in index.contributions(ContributionKind.CLAIM)
        if isinstance(indexed.artifact, Contribution)
    }
    proofs = {
        indexed.artifact.title: indexed.artifact_ref
        for indexed in index.contributions(ContributionKind.PROOF)
        if isinstance(indexed.artifact, Contribution)
    }
    rh_ref = claims["Riemann hypothesis"]
    proof_ref = proofs["Trace-formula reduction"]
    assert by_index.witness_valuation(proof_ref).defeated_reviewed is True
    assert by_index.claim_valuation(rh_ref).reviewed is TruthValue.UNPROVEN


def test_incremental_dred_matches_full_recompute_across_randomized_mutations() -> None:
    """Differential fuzz test: incremental updates match scratch LFP on every mutation."""
    rng = random.Random(20261214)

    for trial in range(20):
        ev = TruthGraphEvaluator()
        claims: list[ArtifactRef] = []
        axioms: list[ArtifactRef] = []
        defs: list[ArtifactRef] = []
        proofs: list[ArtifactRef] = []
        counterexamples: list[ArtifactRef] = []
        defeaters: list[ArtifactRef] = []
        lean_nodes: list[ArtifactRef] = []
        step_id = 0

        def next_ref(prefix: str, *, trial_index: int = trial) -> ArtifactRef:
            nonlocal step_id
            step_id += 1
            return ArtifactRef(f"cid_t{trial_index}_{prefix}_{step_id}")

        # Seed initial definitions, axioms, and claims (mix of prose and Lean).
        for _ in range(2):
            r = next_ref("def")
            use_lean = rng.random() < 0.5
            contrib = (
                _lean_contrib(
                    ContributionKind.DEFINITION,
                    r,
                    role=LeanRole.CONTEXT,
                    path=f"D/{r}.lean",
                )
                if use_lean
                else _contrib(ContributionKind.DEFINITION, r)
            )
            ev.add_contribution(r, contrib)
            defs.append(r)
            if use_lean:
                lean_nodes.append(r)

        for _ in range(2):
            r = next_ref("ax")
            use_lean = rng.random() < 0.5
            contrib = (
                _lean_contrib(
                    ContributionKind.AXIOM,
                    r,
                    role=LeanRole.STATEMENT,
                    path=f"A/{r}.lean",
                    declaration=f"ax_{step_id}",
                )
                if use_lean
                else _contrib(ContributionKind.AXIOM, r)
            )
            ev.add_contribution(r, contrib)
            axioms.append(r)
            if use_lean:
                lean_nodes.append(r)

        for _ in range(5):
            r = next_ref("claim")
            use_lean = rng.random() < 0.5
            contrib = (
                _lean_contrib(
                    ContributionKind.CLAIM,
                    r,
                    role=LeanRole.STATEMENT,
                    path=f"C/{r}.lean",
                    declaration=f"c_{step_id}",
                )
                if use_lean
                else _contrib(ContributionKind.CLAIM, r)
            )
            ev.add_contribution(r, contrib)
            claims.append(r)
            if use_lean:
                lean_nodes.append(r)

        # Perform 40 random mutations per trial (cycles, diamonds, refutations, defeaters, Lean).
        for _ in range(40):
            action = rng.choice(
                (
                    "add_proof",
                    "add_counterexample",
                    "add_edge",
                    "add_defeater",
                    "toggle_lean",
                )
            )
            if action == "add_proof":
                r = next_ref("proof")
                lean_claims = [c for c in claims if c in lean_nodes]
                use_lean = bool(lean_claims) and rng.random() < 0.45
                if use_lean:
                    target = rng.choice(lean_claims)
                    lean_asms = [x for x in (claims + axioms) if x in lean_nodes and x != target]
                    chosen_asms = tuple(
                        rng.sample(lean_asms, k=min(len(lean_asms), rng.randint(0, 2)))
                    )
                    lean_deps = [
                        x for x in (defs + proofs) if x in lean_nodes and x not in chosen_asms
                    ]
                    chosen_deps = tuple(
                        rng.sample(lean_deps, k=min(len(lean_deps), rng.randint(0, 1)))
                    )
                    ev.add_contribution(
                        r,
                        _lean_contrib(
                            ContributionKind.PROOF,
                            r,
                            role=LeanRole.PROOF,
                            path=f"P/{r}.lean",
                            declaration=f"p_{step_id}",
                            target=target,
                            dependencies=chosen_deps,
                            assumptions=chosen_asms,
                        ),
                    )
                    lean_nodes.append(r)
                else:
                    ev.add_contribution(r, _contrib(ContributionKind.PROOF, r))
                    target = rng.choice(claims)
                    ev.add_relation(_rel(r, target, RelationKind.PROVES))
                    for asm in rng.sample(claims + axioms, k=rng.randint(0, 2)):
                        ev.add_relation(_rel(r, asm, RelationKind.ASSUMES))
                    if defs and rng.random() < 0.4:
                        ev.add_relation(_rel(r, rng.choice(defs), RelationKind.USES_CONTEXT))
                proofs.append(r)

            elif action == "add_counterexample":
                r = next_ref("cex")
                lean_targets = [x for x in (claims + axioms) if x in lean_nodes]
                use_lean = bool(lean_targets) and rng.random() < 0.4
                if use_lean:
                    target = rng.choice(lean_targets)
                    lean_asms = [x for x in (claims + axioms) if x in lean_nodes and x != target]
                    chosen_asms = tuple(
                        rng.sample(lean_asms, k=min(len(lean_asms), rng.randint(0, 1)))
                    )
                    ev.add_contribution(
                        r,
                        _lean_contrib(
                            ContributionKind.COUNTEREXAMPLE,
                            r,
                            role=LeanRole.REFUTATION,
                            path=f"K/{r}.lean",
                            declaration=f"k_{step_id}",
                            target=target,
                            assumptions=chosen_asms,
                        ),
                    )
                    lean_nodes.append(r)
                else:
                    ev.add_contribution(r, _contrib(ContributionKind.COUNTEREXAMPLE, r))
                    target = rng.choice(claims + axioms)
                    ev.add_relation(_rel(r, target, RelationKind.REFUTES))
                    if rng.random() < 0.5:
                        ev.add_relation(_rel(r, rng.choice(claims + axioms), RelationKind.ASSUMES))
                counterexamples.append(r)

            elif action == "add_edge" and (proofs or counterexamples):
                if proofs and rng.random() < 0.6:
                    w = rng.choice(proofs)
                    if rng.random() < 0.5:
                        ev.add_relation(_rel(w, rng.choice(claims), RelationKind.PROVES))
                    else:
                        ev.add_relation(_rel(w, rng.choice(claims + axioms), RelationKind.ASSUMES))
                elif counterexamples:
                    w = rng.choice(counterexamples)
                    ev.add_relation(_rel(w, rng.choice(claims + axioms), RelationKind.REFUTES))

            elif action == "add_defeater" and (proofs or counterexamples or defeaters or axioms):
                kind = rng.choice(
                    (
                        ContributionKind.OBJECTION,
                        ContributionKind.RETRACTION,
                        ContributionKind.ERRATUM,
                    )
                )
                rel_kind = {
                    ContributionKind.OBJECTION: RelationKind.CONTRADICTS,
                    ContributionKind.RETRACTION: RelationKind.RETRACTS,
                    ContributionKind.ERRATUM: RelationKind.CORRECTS,
                }[kind]
                r = next_ref("defeat")
                ev.add_contribution(r, _contrib(kind, r))
                pool = proofs + counterexamples + defeaters + axioms + defs
                ev.add_relation(_rel(r, rng.choice(pool), rel_kind))
                defeaters.append(r)

            elif action == "toggle_lean" and lean_nodes:
                node = rng.choice(lean_nodes)
                ev.set_lean_verdict(node, rng.choice(tuple(LeanVerdict)))

            _assert_matches_full_recompute(ev)
