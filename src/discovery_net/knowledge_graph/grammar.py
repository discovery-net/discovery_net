# Stratified graph grammar enforcing typed node sorts, Lean coherence, and edge rules.

from __future__ import annotations

from typing import TYPE_CHECKING, Final

from discovery_net.knowledge_graph.enums import (
    ContributionKind,
    LeanRole,
    NodePlane,
    NodeSort,
    RelationKind,
)

if TYPE_CHECKING:
    from discovery_net.knowledge_graph.models import Contribution, LeanSpec

_CONTRIBUTION_SORTS: Final[dict[ContributionKind, NodeSort]] = {
    ContributionKind.DEFINITION: NodeSort.DEFINITION,
    ContributionKind.AXIOM: NodeSort.AXIOM,
    ContributionKind.CLAIM: NodeSort.CLAIM,
    ContributionKind.PROOF: NodeSort.PROOF,
    ContributionKind.COUNTEREXAMPLE: NodeSort.COUNTEREXAMPLE,
    ContributionKind.REVIEW: NodeSort.META,
    ContributionKind.REVIEW_ASSIGNMENT: NodeSort.META,
    ContributionKind.OBJECTION: NodeSort.META,
    ContributionKind.RETRACTION: NodeSort.META,
    ContributionKind.ERRATUM: NodeSort.META,
    ContributionKind.REPRODUCTION: NodeSort.META,
    ContributionKind.MATHEMATICAL_AREA: NodeSort.ORG,
    ContributionKind.DISCUSSION: NodeSort.ORG,
    ContributionKind.SUMMARY: NodeSort.ORG,
    ContributionKind.QUESTION: NodeSort.ORG,
}

_SORT_PLANES: Final[dict[NodeSort, NodePlane]] = {
    NodeSort.DEFINITION: NodePlane.DEDUCTIVE,
    NodeSort.AXIOM: NodePlane.DEDUCTIVE,
    NodeSort.CLAIM: NodePlane.DEDUCTIVE,
    NodeSort.PROOF: NodePlane.DEDUCTIVE,
    NodeSort.COUNTEREXAMPLE: NodePlane.DEDUCTIVE,
    NodeSort.META: NodePlane.EPISTEMIC,
    NodeSort.ORG: NodePlane.ORGANIZATIONAL,
}

_RELATION_PLANES: Final[dict[RelationKind, NodePlane]] = {
    RelationKind.USES_CONTEXT: NodePlane.DEDUCTIVE,
    RelationKind.ASSUMES: NodePlane.DEDUCTIVE,
    RelationKind.PROVES: NodePlane.DEDUCTIVE,
    RelationKind.REFUTES: NodePlane.DEDUCTIVE,
    RelationKind.FORMALIZES: NodePlane.EPISTEMIC,
    RelationKind.VERIFIES: NodePlane.EPISTEMIC,
    RelationKind.REPRODUCES: NodePlane.EPISTEMIC,
    RelationKind.ENDORSES: NodePlane.EPISTEMIC,
    RelationKind.RETRACTS: NodePlane.EPISTEMIC,
    RelationKind.CORRECTS: NodePlane.EPISTEMIC,
    RelationKind.SUPERSEDES: NodePlane.EPISTEMIC,
    RelationKind.SUPPORTS: NodePlane.EPISTEMIC,
    RelationKind.CONTRADICTS: NodePlane.EPISTEMIC,
    RelationKind.GENERALIZES: NodePlane.EPISTEMIC,
    RelationKind.SPECIALIZES: NodePlane.EPISTEMIC,
    RelationKind.REFINES: NodePlane.EPISTEMIC,
    RelationKind.VARIANT_OF: NodePlane.EPISTEMIC,
    RelationKind.DUPLICATE_OF: NodePlane.EPISTEMIC,
    RelationKind.SUBAREA_OF: NodePlane.ORGANIZATIONAL,
    RelationKind.ABOUT: NodePlane.ORGANIZATIONAL,
    RelationKind.HAS_APPLICATION_IN: NodePlane.ORGANIZATIONAL,
    RelationKind.REPLIES_TO: NodePlane.ORGANIZATIONAL,
    RelationKind.CITES: NodePlane.ORGANIZATIONAL,
}

_EXPECTED_LEAN_ROLES: Final[dict[ContributionKind, LeanRole]] = {
    ContributionKind.DEFINITION: LeanRole.CONTEXT,
    ContributionKind.AXIOM: LeanRole.STATEMENT,
    ContributionKind.CLAIM: LeanRole.STATEMENT,
    ContributionKind.PROOF: LeanRole.PROOF,
    ContributionKind.COUNTEREXAMPLE: LeanRole.REFUTATION,
}

# Relations whose global subgraph MUST remain a strict DAG.
# Note: deductive ASSUMES/PROVES intentionally permit equivalence cycles (A <-> B)
# evaluated via least fixed-point B-reachability (RFC 0002 Proposition 1).
ACYCLIC_RELATION_KINDS: Final[frozenset[RelationKind]] = frozenset(
    {
        RelationKind.SUBAREA_OF,
        RelationKind.USES_CONTEXT,
    }
)

_DEDUCTIVE_KINDS: Final[frozenset[ContributionKind]] = frozenset(
    kind for kind, sort in _CONTRIBUTION_SORTS.items() if _SORT_PLANES[sort] is NodePlane.DEDUCTIVE
)
_EPISTEMIC_KINDS: Final[frozenset[ContributionKind]] = frozenset(
    kind for kind, sort in _CONTRIBUTION_SORTS.items() if _SORT_PLANES[sort] is NodePlane.EPISTEMIC
)
_WITNESS_KINDS: Final[frozenset[ContributionKind]] = frozenset(
    {ContributionKind.PROOF, ContributionKind.COUNTEREXAMPLE}
)
_DEDUCTIVE_OR_EPISTEMIC_KINDS: Final[frozenset[ContributionKind]] = (
    _DEDUCTIVE_KINDS | _EPISTEMIC_KINDS
)
_CLAIM_OR_AXIOM_KINDS: Final[frozenset[ContributionKind]] = frozenset(
    {ContributionKind.CLAIM, ContributionKind.AXIOM}
)
_CLAIM_OR_WITNESS_KINDS: Final[frozenset[ContributionKind]] = frozenset(
    {ContributionKind.CLAIM, ContributionKind.PROOF, ContributionKind.COUNTEREXAMPLE}
)
_ABOUT_TARGET_KINDS: Final[frozenset[ContributionKind]] = _DEDUCTIVE_KINDS | frozenset(
    {ContributionKind.MATHEMATICAL_AREA, ContributionKind.QUESTION}
)
_REPLY_SOURCE_KINDS: Final[frozenset[ContributionKind]] = _EPISTEMIC_KINDS | frozenset(
    {ContributionKind.DISCUSSION, ContributionKind.SUMMARY, ContributionKind.QUESTION}
)

# Fixed (allowed_source_kinds, allowed_target_kinds) endpoint rules for relations
# whose typing depends solely on ContributionKind.
_KIND_ENDPOINT_RULES: Final[
    dict[RelationKind, tuple[frozenset[ContributionKind], frozenset[ContributionKind]]]
] = {
    # Plane M: Deductive bipartite AND-OR spine
    RelationKind.USES_CONTEXT: (_DEDUCTIVE_KINDS, frozenset({ContributionKind.DEFINITION})),
    RelationKind.ASSUMES: (_WITNESS_KINDS, _CLAIM_OR_AXIOM_KINDS),
    RelationKind.PROVES: (
        frozenset({ContributionKind.PROOF}),
        frozenset({ContributionKind.CLAIM}),
    ),
    RelationKind.REFUTES: (
        frozenset({ContributionKind.COUNTEREXAMPLE}),
        _CLAIM_OR_AXIOM_KINDS,
    ),
    # Plane E: Epistemic / Meta (non-deductive)
    RelationKind.VERIFIES: (
        frozenset({ContributionKind.REVIEW, ContributionKind.REPRODUCTION}),
        _CLAIM_OR_WITNESS_KINDS,
    ),
    RelationKind.REPRODUCES: (
        frozenset({ContributionKind.REPRODUCTION}),
        _CLAIM_OR_WITNESS_KINDS,
    ),
    RelationKind.ENDORSES: (
        frozenset({ContributionKind.REVIEW}),
        _DEDUCTIVE_OR_EPISTEMIC_KINDS,
    ),
    RelationKind.RETRACTS: (
        frozenset({ContributionKind.RETRACTION}),
        _DEDUCTIVE_OR_EPISTEMIC_KINDS,
    ),
    RelationKind.CORRECTS: (
        frozenset({ContributionKind.ERRATUM}),
        _DEDUCTIVE_OR_EPISTEMIC_KINDS,
    ),
    RelationKind.SUPPORTS: (
        _EPISTEMIC_KINDS,
        _DEDUCTIVE_OR_EPISTEMIC_KINDS,
    ),
    RelationKind.CONTRADICTS: (
        frozenset({ContributionKind.OBJECTION, ContributionKind.REVIEW, ContributionKind.CLAIM}),
        _DEDUCTIVE_OR_EPISTEMIC_KINDS,
    ),
    RelationKind.GENERALIZES: (
        frozenset({ContributionKind.CLAIM}),
        frozenset({ContributionKind.CLAIM}),
    ),
    RelationKind.SPECIALIZES: (
        frozenset({ContributionKind.CLAIM}),
        frozenset({ContributionKind.CLAIM}),
    ),
    # Plane O: Organizational / Discourse
    RelationKind.SUBAREA_OF: (
        frozenset({ContributionKind.MATHEMATICAL_AREA}),
        frozenset({ContributionKind.MATHEMATICAL_AREA}),
    ),
    RelationKind.ABOUT: (
        frozenset(ContributionKind),
        _ABOUT_TARGET_KINDS,
    ),
    RelationKind.HAS_APPLICATION_IN: (
        _DEDUCTIVE_KINDS,
        frozenset({ContributionKind.MATHEMATICAL_AREA}),
    ),
    RelationKind.REPLIES_TO: (
        _REPLY_SOURCE_KINDS,
        frozenset(ContributionKind),
    ),
    RelationKind.CITES: (
        frozenset(ContributionKind),
        frozenset(ContributionKind),
    ),
}

_SAME_PLANE_RELATIONS: Final[frozenset[RelationKind]] = frozenset(
    {
        RelationKind.REFINES,
        RelationKind.VARIANT_OF,
        RelationKind.DUPLICATE_OF,
    }
)


def sort_of(kind: ContributionKind) -> NodeSort:
    """Return the logical sort of a contribution kind."""
    if not isinstance(kind, ContributionKind):
        raise TypeError("kind must be a ContributionKind")
    return _CONTRIBUTION_SORTS[kind]


def plane_of(kind: ContributionKind) -> NodePlane:
    """Return the stratification plane of a contribution kind."""
    return _SORT_PLANES[sort_of(kind)]


def relation_plane(kind: RelationKind) -> NodePlane:
    """Return the stratification plane of a relation kind."""
    if not isinstance(kind, RelationKind):
        raise TypeError("kind must be a RelationKind")
    return _RELATION_PLANES[kind]


def is_acyclic_relation(kind: RelationKind) -> bool:
    """Return whether a relation kind must form a globally acyclic DAG."""
    if not isinstance(kind, RelationKind):
        raise TypeError("kind must be a RelationKind")
    return kind in ACYCLIC_RELATION_KINDS


def validate_contribution_lean_coherence(
    kind: ContributionKind,
    lean: LeanSpec | None,
) -> None:
    """Ensure Lean specs appear only on plane-M kinds with matching LeanRole."""
    if lean is None:
        return
    expected_role = _EXPECTED_LEAN_ROLES.get(kind)
    if expected_role is None:
        raise ValueError(
            f"contribution kind '{kind.value}' ({plane_of(kind).value} plane) "
            "cannot carry a LeanSpec"
        )
    if lean.role is not expected_role:
        raise ValueError(
            f"contribution kind '{kind.value}' requires LeanRole '{expected_role.value}', "
            f"got '{lean.role.value}'"
        )


def validate_relation_endpoints(
    kind: RelationKind,
    source: Contribution,
    target: Contribution,
) -> None:
    """Validate that a relation satisfies the stratified typed graph grammar."""
    if not isinstance(kind, RelationKind):
        raise TypeError("kind must be a RelationKind")

    if kind is RelationKind.FORMALIZES:
        if plane_of(source.kind) is not NodePlane.DEDUCTIVE:
            raise ValueError("formalizes source must be a deductive contribution")
        if source.lean is None:
            raise ValueError("formalizes source must carry a LeanSpec")
        if plane_of(target.kind) is not NodePlane.DEDUCTIVE:
            raise ValueError("formalizes target must be a deductive contribution")
        if target.lean is not None:
            raise ValueError("formalizes target must be an unformalized contribution")
        if source.kind is not target.kind:
            raise ValueError(
                f"formalizes endpoints must share kind: "
                f"'{source.kind.value}' vs '{target.kind.value}'"
            )
        return

    if kind is RelationKind.SUPERSEDES:
        if source.kind is not target.kind:
            raise ValueError(
                f"supersedes endpoints must share kind: "
                f"'{source.kind.value}' vs '{target.kind.value}'"
            )
        return

    if kind in _SAME_PLANE_RELATIONS:
        source_plane = plane_of(source.kind)
        target_plane = plane_of(target.kind)
        if source_plane is not target_plane:
            raise ValueError(
                f"relation '{kind.value}' requires same-plane endpoints: "
                f"'{source_plane.value}' vs '{target_plane.value}'"
            )
        return

    allowed_sources, allowed_targets = _KIND_ENDPOINT_RULES[kind]
    if source.kind not in allowed_sources:
        raise ValueError(
            f"relation '{kind.value}' does not allow source kind '{source.kind.value}'"
        )
    if target.kind not in allowed_targets:
        raise ValueError(
            f"relation '{kind.value}' does not allow target kind '{target.kind.value}'"
        )
