"""Iterative dependency-closure validation for Lean verification."""

from __future__ import annotations

from discovery_net.knowledge_graph import (
    ArtifactRef,
    Contribution,
    validate_lean_module_path,
)
from discovery_net.verification._mathlib import MathlibInstallation
from discovery_net.verification.certificates import ContributionLookup, VerificationFailure


def path_to_module(path: str) -> str:
    """Convert a relative `.lean` file path into its Lean module name."""
    return path[: -len(".lean")].replace("/", ".")


def check_closure_invariants(
    root_ref: ArtifactRef,
    lookup: ContributionLookup,
    *,
    expected_toolchain: str,
    mathlib: MathlibInstallation | None,
) -> None:
    """Validate cycles, toolchains, and module-path uniqueness iteratively over a closure.

    Args:
        root_ref: Starting Lean artifact reference.
        lookup: Contribution lookup providing upstream artifacts.
        expected_toolchain: Pinned Lean toolchain string that all closure members must match.
        mathlib: Optional trusted Mathlib installation whose root namespaces cannot be shadowed.

    Raises:
        VerificationFailure: On cycles, missing artifacts, toolchain mismatches, shadowing,
            or case-insensitive module-path collisions.
    """
    state: dict[ArtifactRef, int] = {}
    seen_paths: dict[str, tuple[ArtifactRef, str]] = {}
    stack: list[tuple[ArtifactRef, bool]] = [(root_ref, False)]

    while stack:
        ref, leaving = stack.pop()
        if leaving:
            state[ref] = 2
            continue
        node_state = state.get(ref, 0)
        if node_state == 2:
            continue
        if node_state == 1:
            raise VerificationFailure(f"cyclic Lean dependency involving '{ref}'")
        state[ref] = 1
        stack.append((ref, True))
        contribution = _require_closure_contribution(ref, lookup, expected_toolchain)
        _register_module_paths(ref, contribution, seen_paths, mathlib)
        assert contribution.lean is not None
        for upstream_ref in reversed(
            (*contribution.lean.dependencies, *contribution.lean.assumptions)
        ):
            if state.get(upstream_ref, 0) == 1:
                raise VerificationFailure(f"cyclic Lean dependency involving '{upstream_ref}'")
            if state.get(upstream_ref, 0) == 0:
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
    mathlib: MathlibInstallation | None,
) -> None:
    for source_file in contribution.files:
        if not source_file.path.endswith(".lean"):
            continue
        _validate_source_file(ref, source_file.path, seen_paths, mathlib)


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
