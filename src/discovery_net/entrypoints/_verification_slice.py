"""Pure ledger-to-``verification`` conversion and fixpoint deductive slicing.

Converts committed ``Contribution`` records from ``KnowledgeGraphIndex`` into
immutable ``verification`` graph artifacts (strictly filtering ``.lean`` files
with verbatim UTF-8 bytes and mapping ``AXIOM`` to ``Axiom``), and slices only
the deductively relevant subgraph via forward edges plus reverse witnesses.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass

from discovery_net.indexing import KnowledgeGraphIndex
from discovery_net.knowledge_graph import (
    ArtifactRef,
    Contribution,
    ContributionKind,
    LeanRole,
    LeanSpec,
)
from discovery_net.knowledge_graph.grammar import validate_contribution_lean_coherence
from discovery_net.verification import (
    Artifact,
    Axiom,
    Claim,
    Definition,
    Proof,
    Ref,
    Refutation,
    Source,
    VerificationContext,
    VerificationRequest,
)


@dataclass(frozen=True, slots=True)
class RootMetadata:
    """Ledger metadata preserved for the CLI verification output."""

    artifact_ref: ArtifactRef
    role: LeanRole
    declaration: str | None
    target: ArtifactRef | None


def _convert_statement(
    artifact_ref: Ref,
    kind: ContributionKind,
    spec: LeanSpec,
    sources: tuple[Source, ...],
    deps: tuple[Ref, ...],
) -> Axiom | Claim | None:
    if spec.declaration is None:
        return None
    if kind is ContributionKind.AXIOM:
        return Axiom(
            ref=artifact_ref,
            toolchain=spec.toolchain,
            entrypoint=spec.entrypoint,
            sources=sources,
            declaration=spec.declaration,
            dependencies=deps,
        )
    if kind is ContributionKind.CLAIM:
        return Claim(
            ref=artifact_ref,
            toolchain=spec.toolchain,
            entrypoint=spec.entrypoint,
            sources=sources,
            declaration=spec.declaration,
            dependencies=deps,
        )
    return None


def _convert_witness(
    artifact_ref: Ref,
    kind: ContributionKind,
    spec: LeanSpec,
    sources: tuple[Source, ...],
    deps: tuple[Ref, ...],
) -> Proof | Refutation | None:
    if spec.declaration is None:
        return None
    assumps = tuple(Ref(item) for item in spec.assumptions)
    if kind is ContributionKind.PROOF:
        return Proof(
            ref=artifact_ref,
            toolchain=spec.toolchain,
            entrypoint=spec.entrypoint,
            sources=sources,
            declaration=spec.declaration,
            dependencies=deps,
            assumptions=assumps,
            target=Ref(spec.target) if spec.target is not None else None,
        )
    if kind is ContributionKind.COUNTEREXAMPLE and spec.target is not None:
        return Refutation(
            ref=artifact_ref,
            toolchain=spec.toolchain,
            entrypoint=spec.entrypoint,
            sources=sources,
            declaration=spec.declaration,
            target=Ref(spec.target),
            dependencies=deps,
            assumptions=assumps,
        )
    return None


def convert_contribution(ref: ArtifactRef, contrib: Contribution) -> Artifact | None:
    """Converts one Lean ``Contribution`` into a ``verification.Artifact``."""
    spec = contrib.lean
    if spec is None:
        return None
    try:
        validate_contribution_lean_coherence(contrib.kind, spec)
    except ValueError:
        return None
    sources = tuple(
        Source(path=sf.path, content=sf.content.encode("utf-8"))
        for sf in contrib.files
        if sf.path.endswith(".lean")
    )
    artifact_ref = Ref(ref)
    deps = tuple(Ref(dep) for dep in spec.dependencies)
    if contrib.kind is ContributionKind.DEFINITION:
        return Definition(
            ref=artifact_ref,
            toolchain=spec.toolchain,
            entrypoint=spec.entrypoint,
            sources=sources,
            dependencies=deps,
        )
    if contrib.kind in (ContributionKind.AXIOM, ContributionKind.CLAIM):
        return _convert_statement(artifact_ref, contrib.kind, spec, sources, deps)
    return _convert_witness(artifact_ref, contrib.kind, spec, sources, deps)


def _index_reverse_witnesses(index: KnowledgeGraphIndex) -> dict[ArtifactRef, list[ArtifactRef]]:
    witnesses: dict[ArtifactRef, list[ArtifactRef]] = {}
    for item in index.contributions():
        spec = item.contribution_detail.lean
        if spec is None or spec.target is None:
            continue
        if spec.role in (LeanRole.PROOF, LeanRole.REFUTATION):
            witnesses.setdefault(spec.target, []).append(item.artifact_ref)
    return witnesses


def _neighbor_refs(
    ref: ArtifactRef,
    art: Artifact,
    spec: LeanSpec,
    witnesses_by_target: dict[ArtifactRef, list[ArtifactRef]],
) -> list[ArtifactRef]:
    neighbors: list[ArtifactRef] = [*spec.dependencies, *spec.assumptions]
    if spec.target is not None:
        neighbors.append(spec.target)
    if isinstance(art, Claim | Axiom):
        neighbors.extend(witnesses_by_target.get(ref, ()))
    return neighbors


def slice_verification_context(
    root: ArtifactRef, index: KnowledgeGraphIndex
) -> VerificationContext:
    """Builds the deterministically sorted deductively relevant slice for ``root``."""
    witnesses_by_target = _index_reverse_witnesses(index)
    visited: set[ArtifactRef] = {root}
    queue: deque[ArtifactRef] = deque((root,))
    converted: list[Artifact] = []
    while queue:
        ref = queue.popleft()
        indexed = index.get(ref)
        if indexed is None or not isinstance(indexed.artifact, Contribution):
            continue
        contrib = indexed.artifact
        spec = contrib.lean
        art = convert_contribution(ref, contrib)
        if spec is None or art is None:
            continue
        converted.append(art)
        fresh = [
            nxt for nxt in _neighbor_refs(ref, art, spec, witnesses_by_target) if nxt not in visited
        ]
        visited.update(fresh)
        queue.extend(fresh)
    converted.sort(key=lambda item: item.ref)
    return VerificationContext(artifacts=tuple(converted))


def slice_request(
    root: ArtifactRef, index: KnowledgeGraphIndex
) -> tuple[VerificationRequest, RootMetadata] | tuple[str, RootMetadata | None]:
    """Validates ``root`` and returns ``(request, meta)`` or ``(error_reason, meta?)``."""
    indexed = index.get(root)
    if indexed is None:
        return "artifact_not_found", None
    if not isinstance(indexed.artifact, Contribution):
        return "artifact_not_contribution", None
    spec = indexed.artifact.lean
    if spec is None:
        return "artifact_not_lean", None
    meta = RootMetadata(root, spec.role, spec.declaration, spec.target)
    if convert_contribution(root, indexed.artifact) is None:
        return "incoherent_lean_role", meta
    context = slice_verification_context(root, index)
    return VerificationRequest(context=context, root=Ref(root)), meta
