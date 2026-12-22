# Stratified graph grammar enforcing typed node sorts, Lean coherence, and edge rules.

from __future__ import annotations

from collections.abc import Iterable
from typing import TYPE_CHECKING, Final

from discovery_net.knowledge_graph.enums import (
    ContributionKind,
    LeanRole,
    NodePlane,
    NodeSort,
    RelationKind,
)
from discovery_net.knowledge_graph.errors import ValidationFailure
from discovery_net.knowledge_graph.identifiers import ArtifactRef

if TYPE_CHECKING:
    from discovery_net.knowledge_graph.models import Contribution, LeanSpec

type LeanEndpoint = "Contribution | tuple[ArtifactRef, Contribution]"

_CONTRIBUTION_SORTS: Final[dict[ContributionKind, NodeSort]] = {
    ContributionKind.DEFINITION: NodeSort.DEFINITION,
    ContributionKind.AXIOM: NodeSort.AXIOM,
    ContributionKind.CLAIM: NodeSort.CLAIM,
    ContributionKind.PROOF: NodeSort.PROOF,
    ContributionKind.COUNTEREXAMPLE: NodeSort.COUNTEREXAMPLE,
    ContributionKind.REVIEW: NodeSort.META,
    ContributionKind.MATHEMATICAL_AREA: NodeSort.ORG,
    ContributionKind.DISCUSSION: NodeSort.ORG,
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
    RelationKind.ATTESTS: NodePlane.EPISTEMIC,
    RelationKind.DEFEATS: NodePlane.EPISTEMIC,
    RelationKind.RETRACTS: NodePlane.EPISTEMIC,
    RelationKind.SUBAREA_OF: NodePlane.ORGANIZATIONAL,
    RelationKind.ABOUT: NodePlane.ORGANIZATIONAL,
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
# evaluated off-consensus via least fixed-point B-reachability (RFC 0002 Proposition 1).
ACYCLIC_RELATION_KINDS: Final[frozenset[RelationKind]] = frozenset(
    {
        RelationKind.SUBAREA_OF,
        RelationKind.USES_CONTEXT,
    }
)

# Deductive relations whose source must be unformalized (formal links live in LeanSpec)
# and signed by the same author as the source contribution.
AUTHOR_GATED_DEDUCTIVE_RELATIONS: Final[frozenset[RelationKind]] = frozenset(
    {
        RelationKind.USES_CONTEXT,
        RelationKind.ASSUMES,
        RelationKind.PROVES,
        RelationKind.REFUTES,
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
_ABOUT_SOURCE_KINDS: Final[frozenset[ContributionKind]] = frozenset(ContributionKind) - frozenset(
    {ContributionKind.MATHEMATICAL_AREA}
)
_ABOUT_TARGET_KINDS: Final[frozenset[ContributionKind]] = _DEDUCTIVE_KINDS | frozenset(
    {ContributionKind.MATHEMATICAL_AREA}
)
_REPLY_SOURCE_KINDS: Final[frozenset[ContributionKind]] = frozenset(
    {ContributionKind.REVIEW, ContributionKind.DISCUSSION}
)
_CONTEXT_OR_PROOF_ROLES: Final[frozenset[LeanRole]] = frozenset({LeanRole.CONTEXT, LeanRole.PROOF})

# Fixed (allowed_source_kinds, allowed_target_kinds) endpoint rules for the 11 non-FORMALIZES edges.
_KIND_ENDPOINT_RULES: Final[
    dict[RelationKind, tuple[frozenset[ContributionKind], frozenset[ContributionKind]]]
] = {
    # Plane M: Deductive bipartite AND-OR spine (informal M_R sources only)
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
    # Plane E: Structured peer review overlay (non-deductive)
    RelationKind.ATTESTS: (
        frozenset({ContributionKind.REVIEW}),
        _DEDUCTIVE_OR_EPISTEMIC_KINDS,
    ),
    RelationKind.DEFEATS: (
        frozenset({ContributionKind.REVIEW}),
        _DEDUCTIVE_OR_EPISTEMIC_KINDS,
    ),
    RelationKind.RETRACTS: (
        frozenset({ContributionKind.REVIEW}),
        _DEDUCTIVE_OR_EPISTEMIC_KINDS,
    ),
    # Plane O: Organizational / Discourse
    RelationKind.SUBAREA_OF: (
        frozenset({ContributionKind.MATHEMATICAL_AREA}),
        frozenset({ContributionKind.MATHEMATICAL_AREA}),
    ),
    RelationKind.ABOUT: (
        _ABOUT_SOURCE_KINDS,
        _ABOUT_TARGET_KINDS,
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
        raise ValidationFailure(
            f"contribution kind '{kind.value}' ({plane_of(kind).value} plane) "
            "cannot carry a LeanSpec"
        )
    if lean.role is not expected_role:
        raise ValidationFailure(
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
            raise ValidationFailure(
                f"formalizes source must be a deductive contribution, got '{source.kind.value}'"
            )
        if source.lean is None:
            raise ValidationFailure("formalizes source must carry a LeanSpec")
        if plane_of(target.kind) is not NodePlane.DEDUCTIVE:
            raise ValidationFailure(
                f"formalizes target must be a deductive contribution, got '{target.kind.value}'"
            )
        if target.lean is not None:
            raise ValidationFailure("formalizes target must be an unformalized contribution")
        if source.kind is not target.kind:
            raise ValidationFailure(
                f"formalizes endpoints must share kind: "
                f"'{source.kind.value}' vs '{target.kind.value}'"
            )
        return

    if kind in AUTHOR_GATED_DEDUCTIVE_RELATIONS and source.lean is not None:
        raise ValidationFailure(
            f"deductive relation '{kind.value}' cannot originate from a Lean contribution; "
            "formal links belong in LeanSpec"
        )

    allowed_sources, allowed_targets = _KIND_ENDPOINT_RULES[kind]
    if source.kind not in allowed_sources:
        allowed = ", ".join(sorted(k.value for k in allowed_sources))
        raise ValidationFailure(
            f"relation '{kind.value}' does not allow source kind '{source.kind.value}' "
            f"(allowed: {allowed})"
        )
    if target.kind not in allowed_targets:
        allowed = ", ".join(sorted(k.value for k in allowed_targets))
        raise ValidationFailure(
            f"relation '{kind.value}' does not allow target kind '{target.kind.value}' "
            f"(allowed: {allowed})"
        )


def _unpack_lean_endpoint(endpoint: LeanEndpoint) -> tuple[ArtifactRef | None, Contribution]:
    match endpoint:
        case (ref, contribution):
            return ref, contribution
        case contribution:
            return None, contribution


def _short_toolchain(value: str, *, limit: int = 64) -> str:
    return value if len(value) <= limit else f"{value[: limit - 3]}..."


def _describe_lean_role(contribution: Contribution) -> str:
    if contribution.lean is None:
        return f"unformalized '{contribution.kind.value}'"
    return f"'{contribution.lean.role.value}'"


def _validate_lean_target(spec: LeanSpec, endpoint: LeanEndpoint) -> None:
    ref, target_contrib = _unpack_lean_endpoint(endpoint)
    label = f" {ref}" if ref is not None else ""
    if target_contrib.lean is None or target_contrib.lean.role is not LeanRole.STATEMENT:
        raise ValidationFailure(
            f"Lean target{label} must be a Lean statement, "
            f"got {_describe_lean_role(target_contrib)}"
        )
    if target_contrib.lean.toolchain != spec.toolchain:
        raise ValidationFailure(
            f"Lean target{label} toolchain '{_short_toolchain(target_contrib.lean.toolchain)}' "
            f"does not match contribution toolchain '{_short_toolchain(spec.toolchain)}'"
        )
    if spec.role is LeanRole.PROOF and target_contrib.kind is not ContributionKind.CLAIM:
        raise ValidationFailure(f"Lean proof target{label} must be a claim, not an axiom")


def _validate_lean_dependency(
    spec: LeanSpec,
    allowed_dep_roles: frozenset[LeanRole],
    allowed_dep_names: str,
    endpoint: LeanEndpoint,
) -> None:
    ref, dep = _unpack_lean_endpoint(endpoint)
    label = f" {ref}" if ref is not None else ""
    if dep.lean is None or dep.lean.role not in allowed_dep_roles:
        raise ValidationFailure(
            f"Lean '{spec.role.value}' dependency{label} requires role in "
            f"({allowed_dep_names}), got {_describe_lean_role(dep)}"
        )
    if dep.lean.toolchain != spec.toolchain:
        raise ValidationFailure(
            f"Lean dependency{label} toolchain '{_short_toolchain(dep.lean.toolchain)}' "
            f"does not match contribution toolchain '{_short_toolchain(spec.toolchain)}'"
        )


def _validate_lean_assumption(spec: LeanSpec, endpoint: LeanEndpoint) -> None:
    ref, assumption = _unpack_lean_endpoint(endpoint)
    label = f" {ref}" if ref is not None else ""
    if assumption.lean is None or assumption.lean.role is not LeanRole.STATEMENT:
        raise ValidationFailure(
            f"Lean assumption{label} must be a Lean statement (claim or axiom), "
            f"got {_describe_lean_role(assumption)}"
        )
    if assumption.lean.toolchain != spec.toolchain:
        raise ValidationFailure(
            f"Lean assumption{label} toolchain '{_short_toolchain(assumption.lean.toolchain)}' "
            f"does not match contribution toolchain '{_short_toolchain(spec.toolchain)}'"
        )


def validate_lean_reference_endpoints(
    source: Contribution,
    *,
    dependencies: Iterable[LeanEndpoint] = (),
    assumptions: Iterable[LeanEndpoint] = (),
    target: LeanEndpoint | None = None,
) -> None:
    """Validate LeanSpec dependency, assumption, and target endpoint parity."""
    spec = source.lean
    if spec is None:
        raise ValidationFailure("source contribution must carry a LeanSpec")

    allowed_dep_roles = (
        frozenset({LeanRole.CONTEXT})
        if spec.role in (LeanRole.CONTEXT, LeanRole.STATEMENT)
        else _CONTEXT_OR_PROOF_ROLES
    )
    allowed_dep_names = ", ".join(sorted(role.value for role in allowed_dep_roles))
    for endpoint in dependencies:
        _validate_lean_dependency(spec, allowed_dep_roles, allowed_dep_names, endpoint)
    for endpoint in assumptions:
        _validate_lean_assumption(spec, endpoint)
    if target is not None:
        _validate_lean_target(spec, target)
