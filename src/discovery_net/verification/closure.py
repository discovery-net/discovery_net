"""Iterative dependency-closure validation for Lean verification."""

from __future__ import annotations

from enum import Enum, auto

from discovery_net.knowledge_graph import (
    ArtifactRef,
    Contribution,
)
from discovery_net.verification._mathlib import EMPTY_MATHLIB, MathlibInstallation
from discovery_net.verification.artifacts import LeanModuleLayout
from discovery_net.verification.certificates import (
    ContributionLookup,
    PipelineCounters,
    VerificationFailure,
)


class _VisitState(Enum):
    UNVISITED = auto()
    VISITING = auto()
    VISITED = auto()


def check_closure_invariants(
    root_ref: ArtifactRef,
    lookup: ContributionLookup,
    *,
    expected_toolchain: str,
    mathlib: MathlibInstallation = EMPTY_MATHLIB,
    counters: PipelineCounters | None = None,
) -> None:
    """Validate cycles, toolchains, and module-path uniqueness iteratively over a closure."""
    state: dict[ArtifactRef, _VisitState] = {}
    seen_paths: dict[str, tuple[ArtifactRef, str]] = {}
    stack: list[tuple[ArtifactRef, bool]] = [(root_ref, False)]

    while stack:
        ref, leaving = stack.pop()
        if leaving:
            state[ref] = _VisitState.VISITED
            continue
        node_state = state.get(ref, _VisitState.UNVISITED)
        if node_state is _VisitState.VISITED:
            continue
        if node_state is _VisitState.VISITING:
            raise VerificationFailure(f"cyclic Lean dependency involving '{ref}'")
        state[ref] = _VisitState.VISITING
        if counters is not None:
            counters.closure_visits += 1
        stack.append((ref, True))
        contribution = _require_closure_contribution(ref, lookup, expected_toolchain)
        _register_module_paths(ref, contribution, seen_paths, mathlib)
        _push_closure_children(contribution, state, stack)


def _push_closure_children(
    contribution: Contribution,
    state: dict[ArtifactRef, _VisitState],
    stack: list[tuple[ArtifactRef, bool]],
) -> None:
    assert contribution.lean is not None
    upstream = (*contribution.lean.dependencies, *contribution.lean.assumptions)
    for upstream_ref in reversed(upstream):
        child_state = state.get(upstream_ref, _VisitState.UNVISITED)
        if child_state is _VisitState.VISITING:
            raise VerificationFailure(f"cyclic Lean dependency involving '{upstream_ref}'")
        if child_state is _VisitState.UNVISITED:
            stack.append((upstream_ref, False))


def _require_closure_contribution(
    ref: ArtifactRef,
    lookup: ContributionLookup,
    expected_toolchain: str,
) -> Contribution:
    contribution = lookup.get(ref)
    if contribution is None:
        raise VerificationFailure(f"missing referenced artifact '{ref}'")
    if contribution.lean is None:
        raise VerificationFailure(f"referenced artifact '{ref}' has no LeanSpec")
    if contribution.lean.toolchain != expected_toolchain:
        raise VerificationFailure(
            f"toolchain mismatch: '{ref}' pins '{contribution.lean.toolchain}', "
            f"expected '{expected_toolchain}'"
        )
    return contribution


def _register_module_paths(
    ref: ArtifactRef,
    contribution: Contribution,
    seen_paths: dict[str, tuple[ArtifactRef, str]],
    mathlib: MathlibInstallation,
) -> None:
    for source_file in contribution.files:
        if not source_file.path.endswith(".lean"):
            continue
        _validate_source_file(ref, source_file.path, seen_paths, mathlib)


def _validate_source_file(
    ref: ArtifactRef,
    rel_path: str,
    seen_paths: dict[str, tuple[ArtifactRef, str]],
    mathlib: MathlibInstallation,
) -> None:
    try:
        layout = LeanModuleLayout.from_source_path(rel_path)
    except ValueError as error:
        raise VerificationFailure(str(error)) from error
    if layout.root_segment.casefold() in mathlib.reserved_roots:
        raise VerificationFailure(f"'{rel_path}' shadows a trusted Mathlib package")
    folded = rel_path.casefold()
    previous = seen_paths.get(folded)
    if previous is not None and previous[0] != ref:
        raise VerificationFailure(
            f"Lean module path collision on '{rel_path}' between '{previous[0]}' and '{ref}'"
        )
    seen_paths[folded] = (ref, rel_path)
