"""Iterative dependency-closure validation and topological build planning."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final

from discovery_net.knowledge_graph import (
    ArtifactRef,
    Contribution,
    LeanRole,
    validate_lean_module_path,
)
from discovery_net.verification._mathlib import MathlibInstallation
from discovery_net.verification.certificates import (
    DEFAULT_MAX_CLOSURE_NODES,
    ContributionLookup,
    FailureKind,
    UnverifiableError,
    VerificationFailure,
)

_ALLOWED_DEPENDENCY_ROLES: Final = frozenset({LeanRole.CONTEXT, LeanRole.PROOF})


@dataclass(frozen=True, slots=True)
class ClosurePlan:
    """Validated iterative build order for one Lean artifact's complete pinned closure."""

    ordered_refs: tuple[ArtifactRef, ...]
    contributions: dict[ArtifactRef, Contribution]


def path_to_module(path: str) -> str:
    """Convert a relative `.lean` file path into its Lean module name."""
    return path[: -len(".lean")].replace("/", ".")


def plan_closure(
    root_ref: ArtifactRef,
    lookup: ContributionLookup,
    *,
    expected_toolchain: str,
    mathlib: MathlibInstallation | None,
    max_nodes: int = DEFAULT_MAX_CLOSURE_NODES,
) -> ClosurePlan:
    """Validate and topologically plan a pinned Lean closure iteratively.

    Includes `dependencies`, `assumptions`, and `target` in one cumulative `max_nodes`
    budget without Python recursion, rejecting cycles, incompatible roles, toolchain
    mismatches, Mathlib shadowing, and case-insensitive module-path collisions.

    Args:
        root_ref: Root Lean artifact reference to plan.
        lookup: Contribution lookup providing referenced artifacts.
        expected_toolchain: Pinned Lean toolchain string all closure nodes must match.
        mathlib: Optional trusted Mathlib installation whose roots cannot be shadowed.
        max_nodes: Maximum total closure nodes permitted across dependencies, assumptions,
            and target subgraphs combined.

    Returns:
        A `ClosurePlan` listing references in bottom-up dependency order.

    Raises:
        VerificationFailure: On cycles, missing artifacts, invalid roles, toolchain
            mismatches, Mathlib shadowing, or module collisions.
        UnverifiableError: With `FailureKind.CLOSURE_LIMIT` when `max_nodes` is exceeded.
    """
    state: dict[ArtifactRef, int] = {}
    contributions: dict[ArtifactRef, Contribution] = {}
    ordered: list[ArtifactRef] = []
    stack: list[tuple[ArtifactRef, bool]] = [(root_ref, False)]

    while stack:
        ref, leaving = stack.pop()
        if leaving:
            state[ref] = 2
            ordered.append(ref)
            continue
        node_state = state.get(ref, 0)
        if node_state == 2:
            continue
        if node_state == 1:
            raise VerificationFailure(f"cyclic Lean reference involving '{ref}'")
        if len(contributions) >= max_nodes:
            raise UnverifiableError(
                f"Lean dependency closure exceeded {max_nodes} nodes",
                failure_kind=FailureKind.CLOSURE_LIMIT,
            )
        contrib = _require_closure_contribution(ref, lookup, expected_toolchain)
        contributions[ref] = contrib
        state[ref] = 1
        stack.append((ref, True))
        _push_upstream_edges(ref, contrib, lookup, expected_toolchain, state, stack)

    _check_module_paths_across_closure(root_ref, contributions, mathlib)
    return ClosurePlan(ordered_refs=tuple(ordered), contributions=contributions)


def check_closure_invariants(
    root_ref: ArtifactRef,
    lookup: ContributionLookup,
    *,
    expected_toolchain: str,
    mathlib: MathlibInstallation | None,
    max_nodes: int = DEFAULT_MAX_CLOSURE_NODES,
) -> None:
    """Validate closure invariants iteratively (compatibility wrapper over `plan_closure`)."""
    plan_closure(
        root_ref,
        lookup,
        expected_toolchain=expected_toolchain,
        mathlib=mathlib,
        max_nodes=max_nodes,
    )


def _push_upstream_edges(
    ref: ArtifactRef,
    contribution: Contribution,
    lookup: ContributionLookup,
    expected_toolchain: str,
    state: dict[ArtifactRef, int],
    stack: list[tuple[ArtifactRef, bool]],
) -> None:
    assert contribution.lean is not None
    spec = contribution.lean
    upstream: list[ArtifactRef] = []
    for dep_ref in spec.dependencies:
        _validate_role(dep_ref, lookup, _ALLOWED_DEPENDENCY_ROLES, "dependency", "context or proof")
        upstream.append(dep_ref)
    for assumed_ref in spec.assumptions:
        _validate_role(
            assumed_ref, lookup, frozenset({LeanRole.STATEMENT}), "assumption", "statement"
        )
        upstream.append(assumed_ref)
    if spec.target is not None:
        target_contrib = _validate_role(
            spec.target, lookup, frozenset({LeanRole.STATEMENT}), "target", "statement"
        )
        assert target_contrib.lean is not None
        if target_contrib.lean.toolchain != expected_toolchain:
            raise VerificationFailure(
                f"toolchain mismatch between '{ref}' and target '{spec.target}'"
            )
        upstream.append(spec.target)

    for child_ref in reversed(upstream):
        if state.get(child_ref, 0) == 1:
            raise VerificationFailure(f"cyclic Lean dependency involving '{child_ref}'")
        if state.get(child_ref, 0) == 0:
            stack.append((child_ref, False))


def _validate_role(
    ref: ArtifactRef,
    lookup: ContributionLookup,
    allowed_roles: frozenset[LeanRole],
    edge_kind: str,
    expected_label: str,
) -> Contribution:
    contrib = lookup.get(ref)
    if contrib is None:
        raise VerificationFailure(f"missing {edge_kind} '{ref}'")
    if contrib.lean is None or contrib.lean.role not in allowed_roles:
        raise VerificationFailure(f"{edge_kind} '{ref}' must be a Lean {expected_label} artifact")
    return contrib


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


def _check_module_paths_across_closure(
    root_ref: ArtifactRef,
    contributions: dict[ArtifactRef, Contribution],
    mathlib: MathlibInstallation | None,
) -> None:
    """Validate module paths across deps+assumptions of `root_ref` and (separately) its target."""
    root_contrib = contributions[root_ref]
    _validate_subgraph_module_paths(root_ref, contributions, mathlib)
    if root_contrib.lean is not None and root_contrib.lean.target is not None:
        _validate_subgraph_module_paths(root_contrib.lean.target, contributions, mathlib)


def _validate_subgraph_module_paths(
    start_ref: ArtifactRef,
    contributions: dict[ArtifactRef, Contribution],
    mathlib: MathlibInstallation | None,
) -> None:
    visited: set[ArtifactRef] = set()
    seen_paths: dict[str, tuple[ArtifactRef, str]] = {}
    stack: list[ArtifactRef] = [start_ref]
    while stack:
        ref = stack.pop()
        if ref in visited:
            continue
        visited.add(ref)
        contrib = contributions[ref]
        for source_file in contrib.files:
            if source_file.path.endswith(".lean"):
                _validate_source_file(ref, source_file.path, seen_paths, mathlib)
        if contrib.lean is not None:
            for upstream in (*contrib.lean.dependencies, *contrib.lean.assumptions):
                if upstream not in visited:
                    stack.append(upstream)


def _validate_source_file(
    ref: ArtifactRef,
    rel_path: str,
    seen_paths: dict[str, tuple[ArtifactRef, str]],
    mathlib: MathlibInstallation | None,
) -> None:
    try:
        validate_lean_module_path(rel_path)
    except ValueError as error:
        raise VerificationFailure(str(error)) from error
    if mathlib is not None:
        root = path_to_module(rel_path).partition(".")[0]
        if root.casefold() in mathlib.reserved_roots:
            raise VerificationFailure(f"'{rel_path}' shadows a trusted Mathlib package")
    folded = rel_path.casefold()
    previous = seen_paths.get(folded)
    if previous is not None and previous[0] != ref:
        raise VerificationFailure(
            f"Lean module path collision on '{rel_path}' between '{previous[0]}' and '{ref}'"
        )
    seen_paths[folded] = (ref, rel_path)
