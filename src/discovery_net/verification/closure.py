"""Iterative closure validation. Pinned targets are prerequisites, never implicit imports."""

from collections.abc import Callable
from dataclasses import dataclass

from discovery_net.knowledge_graph import ArtifactRef as Ref
from discovery_net.knowledge_graph import (
    Contribution,
    LeanRole,
    LeanSpec,
    validate_lean_module_path,
)

from .certificates import FailureKind
from .certificates import _UnverifiableError as Incomplete
from .certificates import _VerificationFailure as Invalid
from .lookup import ContributionLookup
from .process_limits import Limits


@dataclass(frozen=True)
class Input:
    ref: Ref
    item: Contribution
    spec: LeanSpec
    parents: tuple[Ref, ...]


def _paths(node: Input, reserved: frozenset[str]) -> int:
    size = 0
    for file in node.item.files:
        size += len(file.content.encode())
        if not file.path.endswith(".lean"):
            continue
        try:
            validate_lean_module_path(file.path)
        except ValueError as error:
            raise Invalid(str(error)) from error
        key = file.path.casefold()
        if key.partition("/")[0].removesuffix(".lean") in reserved:
            raise Invalid(f"{file.path} shadows a trusted Mathlib package")
    return size


def _load(lookup: ContributionLookup, ref: Ref, version: str) -> Input:
    c = lookup.get(ref)
    if c is None:
        raise Incomplete(f"missing referenced artifact '{ref}'")
    if c.lean is None:
        raise Invalid(f"artifact '{ref}' does not declare a LeanSpec")
    spec = c.lean
    if spec.toolchain != version:
        raise Invalid(f"toolchain mismatch for {ref}")
    statements = (*spec.assumptions, *((spec.target,) if spec.target else ()))
    for parent in (*spec.dependencies, *statements):
        other = lookup.get(parent)
        if not other:
            raise Incomplete(f"missing referenced artifact '{parent}'")
        roles = (
            (LeanRole.STATEMENT,) if parent in statements else (LeanRole.CONTEXT, LeanRole.PROOF)
        )
        if not other.lean or other.lean.role not in roles:
            raise Invalid(f"incompatible upstream role for {parent}")
    return Input(ref, c, spec, (*spec.dependencies, *statements))


def plan(
    lookup: ContributionLookup,
    root: Ref,
    version: str,
    reserved: frozenset[str],
    limits: Limits,
    check: Callable[[], None],
) -> list[Input]:
    """Validate each reachable input once per plan and return dependency-first order."""
    nodes: dict[Ref, Input] = {}
    active: set[Ref] = set()
    stack = [(root, False)]
    result = []
    size = 0
    while stack:
        check()
        ref, done = stack.pop()
        if done:
            active.remove(ref)
            result.append(nodes[ref])
            continue
        if ref in active:
            raise Invalid(f"cyclic Lean dependency at {ref}")
        if ref in nodes:
            continue
        node = _load(lookup, ref, version)
        size += _paths(node, reserved)
        if len(nodes) >= limits.max_nodes or size > limits.source_bytes:
            raise Incomplete("closure budget exhausted", FailureKind.CLOSURE_LIMIT)
        nodes[ref] = node
        active.add(ref)
        stack.append((ref, True))
        stack.extend((parent, False) for parent in reversed(node.parents))
    _check_namespaces(result)
    return result


def _check_namespaces(plan: list[Input]) -> None:
    """Targets have independent import environments. Only co-imports can collide."""
    namespaces: dict[Ref, dict[str, Ref]] = {}
    for node in plan:
        owners = {f.path.casefold(): node.ref for f in node.item.files if f.path.endswith(".lean")}
        for dep in (*node.spec.dependencies, *node.spec.assumptions):
            for path, owner in namespaces[dep].items():
                if owners.setdefault(path, owner) != owner:
                    raise Invalid(f"Lean module path collision on {path}")
        namespaces[node.ref] = owners
