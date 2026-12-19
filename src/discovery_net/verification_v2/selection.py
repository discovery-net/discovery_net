"""Bound and validate a citation without assigning it mathematical meaning."""

from collections import defaultdict
from collections.abc import Mapping
from graphlib import CycleError, TopologicalSorter

from .context import validate_ref
from .contracts import Artifact, Discharge, InvalidRequest, LimitExceeded, Ref, Route
from .resources import Budget, Limits

_MAX_DISCHARGES = 4096
type _Failure = InvalidRequest | LimitExceeded


def validate_route(
    route: Route,
    *,
    members: Mapping[Ref, Artifact] | None = None,
    budget: Budget | None = None,
) -> _Failure | None:
    """Reject ambiguous selections and cycles before invoking any verifier."""
    if type(route) is not Route:
        return InvalidRequest("malformed_envelope")
    try:
        start, edges = route.root_witness, route.discharges
    except AttributeError:
        return InvalidRequest("malformed_envelope")
    if type(edges) is not tuple:
        return InvalidRequest("malformed_envelope")
    if len(edges) > _MAX_DISCHARGES:
        return LimitExceeded(stage="selection", cause="size")
    if error := _validate_member(start, members):
        return error
    owner = budget or Budget(Limits(), stage="selection")
    with owner.reserve(2048 * len(edges)):
        return _validate_edges(edges, members, owner)


def _validate_edges(
    edges: tuple[Discharge, ...], members: Mapping[Ref, Artifact] | None, budget: Budget
) -> _Failure | None:
    selected: set[tuple[Ref, Ref]] = set()
    by_consumer: dict[Ref, list[Ref]] = defaultdict(list)
    for edge in edges:
        budget.charge()
        if error := _validate_edge(edge, members):
            return error
        key = (edge.consumer, edge.premise)
        if key in selected:
            return InvalidRequest("malformed_envelope")
        selected.add(key)
        by_consumer[edge.consumer].append(edge.witness)

    # Sharing a witness is legal, including across several independent branches.
    try:
        TopologicalSorter(by_consumer).prepare()
    except CycleError:
        return InvalidRequest("malformed_envelope")
    return None


def _validate_edge(edge: Discharge, members: Mapping[Ref, Artifact] | None) -> _Failure | None:
    if type(edge) is not Discharge:
        return InvalidRequest("malformed_envelope")
    try:
        refs = edge.consumer, edge.premise, edge.witness
    except AttributeError:
        return InvalidRequest("malformed_envelope")
    for ref in refs:
        if error := _validate_member(ref, members):
            return error
    return None


def _validate_member(ref: Ref, members: Mapping[Ref, Artifact] | None) -> _Failure | None:
    if error := validate_ref(ref):
        return error
    if members is not None and ref not in members:
        return InvalidRequest("malformed_envelope")
    return None
