# Tests for the minimal orthogonal stratified knowledge-graph grammar (RFC 0002).

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from discovery_net.knowledge_graph import (
    ACYCLIC_RELATION_KINDS,
    AUTHOR_GATED_DEDUCTIVE_RELATIONS,
    ArtifactRef,
    Contribution,
    ContributionKind,
    LeanRole,
    LeanSpec,
    NodePlane,
    NodeSort,
    RelationKind,
    SourceFile,
    ValidationFailure,
    is_acyclic_relation,
    plane_of,
    relation_plane,
    sort_of,
    validate_lean_reference_endpoints,
    validate_relation_endpoints,
)

_NOW = datetime(2026, 12, 14, 12, 0, tzinfo=UTC)
_TOOLCHAIN = "leanprover/lean4:v4.36.0"
_OTHER_TOOLCHAIN = "leanprover/lean4:v4.37.0"
_DUMMY_REF = ArtifactRef("bafkreigh2akiscaildcqabsyg3dfr6chu3fgpregiymsck7e7aqa4s52zy")


def _prose(kind: ContributionKind, title: str = "Node") -> Contribution:
    return Contribution(kind=kind, title=title, body="Body.", created_at=_NOW)


def _lean_contrib(
    kind: ContributionKind,
    role: LeanRole,
    *,
    target: ArtifactRef | None = None,
    toolchain: str = _TOOLCHAIN,
) -> Contribution:
    declaration = None if role is LeanRole.CONTEXT else "Demo.item"
    return Contribution(
        kind=kind,
        title="Formal node",
        body="Formal body.",
        created_at=_NOW,
        files=(SourceFile(path="Demo/Item.lean", content="def item : Nat := 1\n"),),
        lean=LeanSpec(
            toolchain=toolchain,
            role=role,
            entrypoint="Demo/Item.lean",
            declaration=declaration,
            target=target,
        ),
    )


def test_minimal_orthogonal_basis_cardinality_and_plane_mappings() -> None:
    assert len(ContributionKind) == 8
    assert len(RelationKind) == 12

    for kind in ContributionKind:
        assert isinstance(sort_of(kind), NodeSort)
        assert isinstance(plane_of(kind), NodePlane)

    assert plane_of(ContributionKind.DEFINITION) is NodePlane.DEDUCTIVE
    assert plane_of(ContributionKind.AXIOM) is NodePlane.DEDUCTIVE
    assert plane_of(ContributionKind.CLAIM) is NodePlane.DEDUCTIVE
    assert plane_of(ContributionKind.PROOF) is NodePlane.DEDUCTIVE
    assert plane_of(ContributionKind.COUNTEREXAMPLE) is NodePlane.DEDUCTIVE

    assert plane_of(ContributionKind.REVIEW) is NodePlane.EPISTEMIC

    assert plane_of(ContributionKind.MATHEMATICAL_AREA) is NodePlane.ORGANIZATIONAL
    assert plane_of(ContributionKind.DISCUSSION) is NodePlane.ORGANIZATIONAL


def test_every_relation_kind_maps_to_plane_and_acyclicity() -> None:
    for kind in RelationKind:
        assert isinstance(relation_plane(kind), NodePlane)
        assert is_acyclic_relation(kind) is (kind in ACYCLIC_RELATION_KINDS)

    assert set(ACYCLIC_RELATION_KINDS) == {
        RelationKind.SUBAREA_OF,
        RelationKind.USES_CONTEXT,
    }
    assert set(AUTHOR_GATED_DEDUCTIVE_RELATIONS) == {
        RelationKind.USES_CONTEXT,
        RelationKind.ASSUMES,
        RelationKind.PROVES,
        RelationKind.REFUTES,
    }
    assert not is_acyclic_relation(RelationKind.PROVES)
    assert not is_acyclic_relation(RelationKind.ASSUMES)


def test_lean_spec_coherence_accepts_matching_deductive_kinds() -> None:
    _lean_contrib(ContributionKind.DEFINITION, LeanRole.CONTEXT)
    _lean_contrib(ContributionKind.AXIOM, LeanRole.STATEMENT)
    _lean_contrib(ContributionKind.CLAIM, LeanRole.STATEMENT)
    _lean_contrib(ContributionKind.PROOF, LeanRole.PROOF)
    _lean_contrib(ContributionKind.COUNTEREXAMPLE, LeanRole.REFUTATION, target=_DUMMY_REF)


@pytest.mark.parametrize(
    ("kind", "role", "target"),
    [
        (ContributionKind.DISCUSSION, LeanRole.PROOF, None),
        (ContributionKind.MATHEMATICAL_AREA, LeanRole.CONTEXT, None),
        (ContributionKind.REVIEW, LeanRole.STATEMENT, None),
        (ContributionKind.REVIEW, LeanRole.REFUTATION, _DUMMY_REF),
        (ContributionKind.CLAIM, LeanRole.PROOF, None),
        (ContributionKind.PROOF, LeanRole.STATEMENT, None),
        (ContributionKind.DEFINITION, LeanRole.STATEMENT, None),
        (ContributionKind.COUNTEREXAMPLE, LeanRole.PROOF, None),
    ],
)
def test_lean_spec_coherence_rejects_mismatched_or_non_deductive_kinds(
    kind: ContributionKind,
    role: LeanRole,
    target: ArtifactRef | None,
) -> None:
    with pytest.raises(ValueError):
        _lean_contrib(kind, role, target=target)


def test_valid_deductive_review_and_org_edges_are_accepted() -> None:
    definition = _prose(ContributionKind.DEFINITION)
    axiom = _prose(ContributionKind.AXIOM)
    claim = _prose(ContributionKind.CLAIM)
    proof = _prose(ContributionKind.PROOF)
    counterexample = _prose(ContributionKind.COUNTEREXAMPLE)
    review = _prose(ContributionKind.REVIEW)
    area = _prose(ContributionKind.MATHEMATICAL_AREA)
    discussion = _prose(ContributionKind.DISCUSSION)

    # Plane M
    validate_relation_endpoints(RelationKind.USES_CONTEXT, claim, definition)
    validate_relation_endpoints(RelationKind.USES_CONTEXT, proof, definition)
    validate_relation_endpoints(RelationKind.USES_CONTEXT, definition, definition)
    validate_relation_endpoints(RelationKind.ASSUMES, proof, claim)
    validate_relation_endpoints(RelationKind.ASSUMES, proof, axiom)
    validate_relation_endpoints(RelationKind.ASSUMES, counterexample, claim)
    validate_relation_endpoints(RelationKind.PROVES, proof, claim)
    validate_relation_endpoints(RelationKind.REFUTES, counterexample, claim)
    validate_relation_endpoints(RelationKind.REFUTES, counterexample, axiom)

    # Plane E (structured peer review overlay)
    validate_relation_endpoints(RelationKind.ATTESTS, review, proof)
    validate_relation_endpoints(RelationKind.ATTESTS, review, review)
    validate_relation_endpoints(RelationKind.DEFEATS, review, proof)
    validate_relation_endpoints(RelationKind.DEFEATS, review, review)
    validate_relation_endpoints(RelationKind.RETRACTS, review, proof)
    validate_relation_endpoints(RelationKind.RETRACTS, review, review)

    # Plane O
    validate_relation_endpoints(RelationKind.SUBAREA_OF, area, area)
    validate_relation_endpoints(RelationKind.ABOUT, claim, area)
    validate_relation_endpoints(RelationKind.ABOUT, claim, claim)
    validate_relation_endpoints(RelationKind.ABOUT, discussion, area)
    validate_relation_endpoints(RelationKind.REPLIES_TO, discussion, proof)
    validate_relation_endpoints(RelationKind.REPLIES_TO, review, discussion)
    validate_relation_endpoints(RelationKind.CITES, discussion, area)


@pytest.mark.parametrize(
    ("relation_kind", "source_kind", "target_kind"),
    [
        # Stratified Non-Interference: org & meta nodes cannot enter deductive edges
        (RelationKind.PROVES, ContributionKind.DISCUSSION, ContributionKind.MATHEMATICAL_AREA),
        (RelationKind.PROVES, ContributionKind.DISCUSSION, ContributionKind.CLAIM),
        (RelationKind.PROVES, ContributionKind.REVIEW, ContributionKind.CLAIM),
        (RelationKind.PROVES, ContributionKind.CLAIM, ContributionKind.CLAIM),
        (RelationKind.PROVES, ContributionKind.PROOF, ContributionKind.AXIOM),
        (RelationKind.REFUTES, ContributionKind.REVIEW, ContributionKind.CLAIM),
        (RelationKind.REFUTES, ContributionKind.PROOF, ContributionKind.CLAIM),
        (RelationKind.ASSUMES, ContributionKind.PROOF, ContributionKind.DISCUSSION),
        (RelationKind.ASSUMES, ContributionKind.PROOF, ContributionKind.REVIEW),
        (RelationKind.ASSUMES, ContributionKind.PROOF, ContributionKind.MATHEMATICAL_AREA),
        (RelationKind.ASSUMES, ContributionKind.PROOF, ContributionKind.PROOF),
        (RelationKind.ASSUMES, ContributionKind.CLAIM, ContributionKind.CLAIM),
        (RelationKind.USES_CONTEXT, ContributionKind.DISCUSSION, ContributionKind.DEFINITION),
        (RelationKind.USES_CONTEXT, ContributionKind.PROOF, ContributionKind.CLAIM),
        # Epistemic review polarity strictly originates from REVIEW and targets M | E
        (RelationKind.ATTESTS, ContributionKind.DISCUSSION, ContributionKind.PROOF),
        (RelationKind.ATTESTS, ContributionKind.CLAIM, ContributionKind.PROOF),
        (RelationKind.ATTESTS, ContributionKind.REVIEW, ContributionKind.DISCUSSION),
        (RelationKind.DEFEATS, ContributionKind.CLAIM, ContributionKind.REVIEW),
        (RelationKind.DEFEATS, ContributionKind.DISCUSSION, ContributionKind.PROOF),
        (RelationKind.DEFEATS, ContributionKind.REVIEW, ContributionKind.MATHEMATICAL_AREA),
        (RelationKind.RETRACTS, ContributionKind.DISCUSSION, ContributionKind.PROOF),
        (RelationKind.RETRACTS, ContributionKind.REVIEW, ContributionKind.DISCUSSION),
        # Organizational rules
        (RelationKind.SUBAREA_OF, ContributionKind.CLAIM, ContributionKind.MATHEMATICAL_AREA),
        (RelationKind.SUBAREA_OF, ContributionKind.MATHEMATICAL_AREA, ContributionKind.DISCUSSION),
        (
            RelationKind.ABOUT,
            ContributionKind.MATHEMATICAL_AREA,
            ContributionKind.MATHEMATICAL_AREA,
        ),
        (RelationKind.ABOUT, ContributionKind.DISCUSSION, ContributionKind.DISCUSSION),
        (RelationKind.REPLIES_TO, ContributionKind.PROOF, ContributionKind.CLAIM),
        (RelationKind.REPLIES_TO, ContributionKind.MATHEMATICAL_AREA, ContributionKind.CLAIM),
    ],
)
def test_forbidden_edges_are_rejected(
    relation_kind: RelationKind,
    source_kind: ContributionKind,
    target_kind: ContributionKind,
) -> None:
    with pytest.raises(ValueError):
        validate_relation_endpoints(relation_kind, _prose(source_kind), _prose(target_kind))


def test_deductive_relations_reject_lean_bearing_sources() -> None:
    lean_def = _lean_contrib(ContributionKind.DEFINITION, LeanRole.CONTEXT)
    lean_claim = _lean_contrib(ContributionKind.CLAIM, LeanRole.STATEMENT)
    lean_proof = _lean_contrib(ContributionKind.PROOF, LeanRole.PROOF)
    lean_cex = _lean_contrib(
        ContributionKind.COUNTEREXAMPLE,
        LeanRole.REFUTATION,
        target=_DUMMY_REF,
    )
    prose_def = _prose(ContributionKind.DEFINITION)
    prose_claim = _prose(ContributionKind.CLAIM)

    for rel_kind, src, dst in (
        (RelationKind.USES_CONTEXT, lean_def, prose_def),
        (RelationKind.USES_CONTEXT, lean_claim, prose_def),
        (RelationKind.PROVES, lean_proof, prose_claim),
        (RelationKind.ASSUMES, lean_proof, prose_claim),
        (RelationKind.REFUTES, lean_cex, prose_claim),
    ):
        with pytest.raises(ValueError, match="LeanSpec"):
            validate_relation_endpoints(rel_kind, src, dst)


def test_formalizes_requires_lean_source_and_prose_target_of_same_deductive_kind() -> None:
    formal_claim = _lean_contrib(ContributionKind.CLAIM, LeanRole.STATEMENT)
    prose_claim = _prose(ContributionKind.CLAIM)
    formal_proof = _lean_contrib(ContributionKind.PROOF, LeanRole.PROOF)
    prose_proof = _prose(ContributionKind.PROOF)

    validate_relation_endpoints(RelationKind.FORMALIZES, formal_claim, prose_claim)
    validate_relation_endpoints(RelationKind.FORMALIZES, formal_proof, prose_proof)

    with pytest.raises(ValueError, match="LeanSpec"):
        validate_relation_endpoints(RelationKind.FORMALIZES, prose_claim, prose_claim)
    with pytest.raises(ValueError, match="unformalized"):
        validate_relation_endpoints(RelationKind.FORMALIZES, formal_claim, formal_claim)
    with pytest.raises(ValueError, match="share kind"):
        validate_relation_endpoints(RelationKind.FORMALIZES, formal_proof, prose_claim)


def test_validate_lean_reference_endpoints_enforces_parity_and_conservativity() -> None:
    lean_def = _lean_contrib(ContributionKind.DEFINITION, LeanRole.CONTEXT)
    lean_axiom = _lean_contrib(ContributionKind.AXIOM, LeanRole.STATEMENT)
    lean_claim = _lean_contrib(ContributionKind.CLAIM, LeanRole.STATEMENT)
    lean_proof = _lean_contrib(ContributionKind.PROOF, LeanRole.PROOF)
    lean_cex = _lean_contrib(
        ContributionKind.COUNTEREXAMPLE,
        LeanRole.REFUTATION,
        target=_DUMMY_REF,
    )
    other_tc_def = _lean_contrib(
        ContributionKind.DEFINITION,
        LeanRole.CONTEXT,
        toolchain=_OTHER_TOOLCHAIN,
    )

    # Valid endpoints
    validate_lean_reference_endpoints(lean_def, dependencies=(lean_def,))
    validate_lean_reference_endpoints(lean_claim, dependencies=(lean_def,))
    validate_lean_reference_endpoints(
        lean_proof,
        dependencies=(lean_def, lean_proof),
        assumptions=(lean_claim, lean_axiom),
        target=lean_claim,
    )
    validate_lean_reference_endpoints(lean_cex, target=lean_axiom)

    # DEFINITION and CLAIM cannot depend on PROOF (conservativity)
    with pytest.raises(ValueError, match="dependency requires role"):
        validate_lean_reference_endpoints(lean_def, dependencies=(lean_proof,))
    with pytest.raises(ValueError, match="dependency requires role"):
        validate_lean_reference_endpoints(lean_claim, dependencies=(lean_proof,))

    # PROOF target must be CLAIM, never AXIOM
    with pytest.raises(ValueError, match="not an axiom"):
        validate_lean_reference_endpoints(lean_proof, target=lean_axiom)

    # Mismatched toolchains are rejected
    with pytest.raises(ValueError, match="toolchain"):
        validate_lean_reference_endpoints(lean_claim, dependencies=(other_tc_def,))


def test_validate_lean_reference_endpoints_names_ref_role_and_toolchain_for_pairs() -> None:
    lean_claim = _lean_contrib(ContributionKind.CLAIM, LeanRole.STATEMENT)
    lean_axiom = _lean_contrib(ContributionKind.AXIOM, LeanRole.STATEMENT)
    lean_proof = _lean_contrib(ContributionKind.PROOF, LeanRole.PROOF)
    prose_claim = _prose(ContributionKind.CLAIM)
    other_tc_def = _lean_contrib(
        ContributionKind.DEFINITION,
        LeanRole.CONTEXT,
        toolchain=_OTHER_TOOLCHAIN,
    )

    with pytest.raises(ValidationFailure) as dep_role_err:
        validate_lean_reference_endpoints(lean_proof, dependencies=((_DUMMY_REF, lean_claim),))
    assert str(_DUMMY_REF) in dep_role_err.value.public_reason
    assert "(context, proof)" in dep_role_err.value.public_reason
    assert "got 'statement'" in dep_role_err.value.public_reason

    with pytest.raises(ValidationFailure) as dep_tc_err:
        validate_lean_reference_endpoints(lean_proof, dependencies=((_DUMMY_REF, other_tc_def),))
    assert str(_DUMMY_REF) in dep_tc_err.value.public_reason
    assert _OTHER_TOOLCHAIN in dep_tc_err.value.public_reason
    assert f"does not match contribution toolchain '{_TOOLCHAIN}'" in dep_tc_err.value.public_reason

    with pytest.raises(ValidationFailure) as assumption_err:
        validate_lean_reference_endpoints(lean_proof, assumptions=((_DUMMY_REF, prose_claim),))
    assert str(_DUMMY_REF) in assumption_err.value.public_reason
    assert "unformalized 'claim'" in assumption_err.value.public_reason

    with pytest.raises(ValidationFailure) as target_err:
        validate_lean_reference_endpoints(lean_proof, target=(_DUMMY_REF, lean_axiom))
    assert str(_DUMMY_REF) in target_err.value.public_reason
    assert "must be a claim, not an axiom" in target_err.value.public_reason


def test_validate_relation_endpoints_lists_allowed_kinds() -> None:
    with pytest.raises(ValidationFailure) as err:
        validate_relation_endpoints(
            RelationKind.PROVES,
            _prose(ContributionKind.PROOF),
            _prose(ContributionKind.AXIOM),
        )
    assert "does not allow target kind 'axiom'" in err.value.public_reason
    assert "(allowed: claim)" in err.value.public_reason


def test_validate_lean_reference_endpoints_caps_long_toolchain_strings() -> None:
    long_attacker_tc = "leanprover/lean4:v4." + ("9" * 280)
    attacker_proof = _lean_contrib(
        ContributionKind.PROOF, LeanRole.PROOF, toolchain=long_attacker_tc
    )
    normal_def = _lean_contrib(ContributionKind.DEFINITION, LeanRole.CONTEXT, toolchain=_TOOLCHAIN)

    with pytest.raises(ValidationFailure) as err:
        validate_lean_reference_endpoints(attacker_proof, dependencies=((_DUMMY_REF, normal_def),))

    reason = err.value.public_reason
    assert str(_DUMMY_REF) in reason
    assert _TOOLCHAIN in reason
    assert "does not match contribution toolchain '" in reason
    assert "..." in reason
    assert len(reason) <= 256
