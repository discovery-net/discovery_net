# Tests for the stratified knowledge-graph grammar (RFC 0002).

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from discovery_net.knowledge_graph import (
    ACYCLIC_RELATION_KINDS,
    ArtifactRef,
    Contribution,
    ContributionKind,
    LeanRole,
    LeanSpec,
    NodePlane,
    NodeSort,
    RelationKind,
    SourceFile,
    is_acyclic_relation,
    plane_of,
    relation_plane,
    sort_of,
    validate_relation_endpoints,
)

_NOW = datetime(2026, 12, 14, 12, 0, tzinfo=UTC)
_TOOLCHAIN = "leanprover/lean4:v4.36.0"
_DUMMY_REF = ArtifactRef("bafkreigh2akiscaildcqabsyg3dfr6chu3fgpregiymsck7e7aqa4s52zy")


def _prose(kind: ContributionKind, title: str = "Node") -> Contribution:
    return Contribution(kind=kind, title=title, body="Body.", created_at=_NOW)


def _lean_contrib(
    kind: ContributionKind,
    role: LeanRole,
    *,
    target: ArtifactRef | None = None,
) -> Contribution:
    declaration = None if role is LeanRole.CONTEXT else "Demo.item"
    return Contribution(
        kind=kind,
        title="Formal node",
        body="Formal body.",
        created_at=_NOW,
        files=(SourceFile(path="Demo/Item.lean", content="def item : Nat := 1\n"),),
        lean=LeanSpec(
            toolchain=_TOOLCHAIN,
            role=role,
            entrypoint="Demo/Item.lean",
            declaration=declaration,
            target=target,
        ),
    )


def test_every_contribution_kind_maps_to_plane_and_sort() -> None:
    for kind in ContributionKind:
        sort = sort_of(kind)
        plane = plane_of(kind)
        assert isinstance(sort, NodeSort)
        assert isinstance(plane, NodePlane)

    assert plane_of(ContributionKind.DEFINITION) is NodePlane.DEDUCTIVE
    assert plane_of(ContributionKind.AXIOM) is NodePlane.DEDUCTIVE
    assert plane_of(ContributionKind.CLAIM) is NodePlane.DEDUCTIVE
    assert plane_of(ContributionKind.PROOF) is NodePlane.DEDUCTIVE
    assert plane_of(ContributionKind.COUNTEREXAMPLE) is NodePlane.DEDUCTIVE

    assert plane_of(ContributionKind.REVIEW) is NodePlane.EPISTEMIC
    assert plane_of(ContributionKind.OBJECTION) is NodePlane.EPISTEMIC
    assert plane_of(ContributionKind.RETRACTION) is NodePlane.EPISTEMIC
    assert plane_of(ContributionKind.ERRATUM) is NodePlane.EPISTEMIC
    assert plane_of(ContributionKind.REPRODUCTION) is NodePlane.EPISTEMIC

    assert plane_of(ContributionKind.MATHEMATICAL_AREA) is NodePlane.ORGANIZATIONAL
    assert plane_of(ContributionKind.DISCUSSION) is NodePlane.ORGANIZATIONAL
    assert plane_of(ContributionKind.SUMMARY) is NodePlane.ORGANIZATIONAL
    assert plane_of(ContributionKind.QUESTION) is NodePlane.ORGANIZATIONAL


def test_every_relation_kind_maps_to_plane_and_acyclicity() -> None:
    for kind in RelationKind:
        assert isinstance(relation_plane(kind), NodePlane)
        assert is_acyclic_relation(kind) is (kind in ACYCLIC_RELATION_KINDS)

    assert set(ACYCLIC_RELATION_KINDS) == {
        RelationKind.SUBAREA_OF,
        RelationKind.USES_CONTEXT,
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
        (ContributionKind.OBJECTION, LeanRole.REFUTATION, _DUMMY_REF),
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


def test_valid_deductive_edges_satisfy_bipartite_and_or_grammar() -> None:
    definition = _prose(ContributionKind.DEFINITION)
    axiom = _prose(ContributionKind.AXIOM)
    claim = _prose(ContributionKind.CLAIM)
    proof = _prose(ContributionKind.PROOF)
    counterexample = _prose(ContributionKind.COUNTEREXAMPLE)

    validate_relation_endpoints(RelationKind.USES_CONTEXT, claim, definition)
    validate_relation_endpoints(RelationKind.USES_CONTEXT, proof, definition)
    validate_relation_endpoints(RelationKind.USES_CONTEXT, definition, definition)
    validate_relation_endpoints(RelationKind.ASSUMES, proof, claim)
    validate_relation_endpoints(RelationKind.ASSUMES, proof, axiom)
    validate_relation_endpoints(RelationKind.ASSUMES, counterexample, claim)
    validate_relation_endpoints(RelationKind.PROVES, proof, claim)
    validate_relation_endpoints(RelationKind.REFUTES, counterexample, claim)
    validate_relation_endpoints(RelationKind.REFUTES, counterexample, axiom)


@pytest.mark.parametrize(
    ("relation_kind", "source_kind", "target_kind"),
    [
        # Stratified Non-Interference: org & meta nodes cannot enter deductive edges
        (RelationKind.PROVES, ContributionKind.DISCUSSION, ContributionKind.MATHEMATICAL_AREA),
        (RelationKind.PROVES, ContributionKind.DISCUSSION, ContributionKind.CLAIM),
        (RelationKind.PROVES, ContributionKind.REVIEW, ContributionKind.CLAIM),
        (RelationKind.PROVES, ContributionKind.CLAIM, ContributionKind.CLAIM),
        (RelationKind.PROVES, ContributionKind.PROOF, ContributionKind.AXIOM),
        (RelationKind.REFUTES, ContributionKind.OBJECTION, ContributionKind.CLAIM),
        (RelationKind.REFUTES, ContributionKind.PROOF, ContributionKind.CLAIM),
        (RelationKind.ASSUMES, ContributionKind.PROOF, ContributionKind.DISCUSSION),
        (RelationKind.ASSUMES, ContributionKind.PROOF, ContributionKind.REVIEW),
        (RelationKind.ASSUMES, ContributionKind.PROOF, ContributionKind.MATHEMATICAL_AREA),
        (RelationKind.ASSUMES, ContributionKind.PROOF, ContributionKind.PROOF),
        (RelationKind.ASSUMES, ContributionKind.CLAIM, ContributionKind.CLAIM),
        (RelationKind.USES_CONTEXT, ContributionKind.DISCUSSION, ContributionKind.DEFINITION),
        (RelationKind.USES_CONTEXT, ContributionKind.PROOF, ContributionKind.CLAIM),
        # Taxonomic and meta typing
        (RelationKind.SUBAREA_OF, ContributionKind.CLAIM, ContributionKind.MATHEMATICAL_AREA),
        (RelationKind.SUBAREA_OF, ContributionKind.MATHEMATICAL_AREA, ContributionKind.DISCUSSION),
        (RelationKind.VERIFIES, ContributionKind.DISCUSSION, ContributionKind.PROOF),
        (RelationKind.RETRACTS, ContributionKind.OBJECTION, ContributionKind.PROOF),
        (RelationKind.CORRECTS, ContributionKind.REVIEW, ContributionKind.CLAIM),
        (RelationKind.SUPERSEDES, ContributionKind.PROOF, ContributionKind.CLAIM),
        (RelationKind.DUPLICATE_OF, ContributionKind.CLAIM, ContributionKind.DISCUSSION),
        (RelationKind.REPLIES_TO, ContributionKind.PROOF, ContributionKind.CLAIM),
    ],
)
def test_forbidden_edges_are_rejected(
    relation_kind: RelationKind,
    source_kind: ContributionKind,
    target_kind: ContributionKind,
) -> None:
    with pytest.raises(ValueError):
        validate_relation_endpoints(relation_kind, _prose(source_kind), _prose(target_kind))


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
