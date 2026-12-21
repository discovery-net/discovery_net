"""Pure ledger-to-``verification`` conversion and fixpoint deductive slicing.

Converts committed ``Contribution`` records from ``KnowledgeGraphIndex`` into
immutable ``verification`` graph artifacts (strictly filtering ``.lean`` files
with verbatim UTF-8 bytes and mapping ``AXIOM`` to ``Axiom``), and slices only
the deductively relevant subgraph via forward edges plus reverse witnesses.
"""

from __future__ import annotations

import math
from collections import deque
from dataclasses import dataclass
from time import monotonic
from typing import Final, Literal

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

DEFAULT_MAX_SLICE_ARTIFACTS: Final[int] = 10_000
DEFAULT_MAX_SLICE_SOURCE_BYTES: Final[int] = 128 * 1024 * 1024


@dataclass(frozen=True, slots=True)
class RootMetadata:
    """Ledger metadata preserved for the CLI verification output."""

    artifact_ref: ArtifactRef
    role: LeanRole
    declaration: str | None
    target: ArtifactRef | None


@dataclass(frozen=True, slots=True)
class SliceReady:
    """Validated verification request paired with its root ledger metadata."""

    request: VerificationRequest
    meta: RootMetadata


type SliceFailureKind = Literal["invalid", "operational"]


@dataclass(frozen=True, slots=True)
class SliceRejected:
    """Pre-engine rejection reason and optional root ledger metadata."""

    reason: str
    meta: RootMetadata | None = None
    kind: SliceFailureKind = "invalid"


type SliceResult = SliceReady | SliceRejected


@dataclass(frozen=True, slots=True)
class _SliceBounds:
    max_artifacts: int = DEFAULT_MAX_SLICE_ARTIFACTS
    max_source_bytes: int = DEFAULT_MAX_SLICE_SOURCE_BYTES
    deadline_monotonic: float | None = None

    def __post_init__(self) -> None:
        if isinstance(self.max_artifacts, bool) or self.max_artifacts <= 0:
            raise ValueError("max_artifacts must be a positive int")
        if isinstance(self.max_source_bytes, bool) or self.max_source_bytes <= 0:
            raise ValueError("max_source_bytes must be a positive int")
        if self.deadline_monotonic is not None and (
            isinstance(self.deadline_monotonic, bool) or not math.isfinite(self.deadline_monotonic)
        ):
            raise ValueError("deadline_monotonic must be a finite float or None")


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
        Source.from_text(sf.path, sf.content) for sf in contrib.files if sf.path.endswith(".lean")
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


def _deadline_expired(deadline_monotonic: float | None) -> bool:
    return deadline_monotonic is not None and monotonic() >= deadline_monotonic


def _index_reverse_witnesses(
    index: KnowledgeGraphIndex, *, deadline_monotonic: float | None = None
) -> dict[ArtifactRef, list[ArtifactRef]] | SliceRejected:
    witnesses: dict[ArtifactRef, list[ArtifactRef]] = {}
    for item in index.contributions():
        if _deadline_expired(deadline_monotonic):
            return SliceRejected("slice_timeout", kind="operational")
        spec = item.contribution_detail.lean
        if spec is None or spec.target is None:
            continue
        if spec.role in (LeanRole.PROOF, LeanRole.REFUTATION):
            witnesses.setdefault(spec.target, []).append(item.artifact_ref)
    return witnesses


def _lean_char_lower_bound(contrib: Contribution) -> int:
    return sum(len(sf.content) for sf in contrib.files if sf.path.endswith(".lean"))


@dataclass(slots=True)
class _SliceState:
    index: KnowledgeGraphIndex
    bounds: _SliceBounds
    preconverted: tuple[ArtifactRef, Artifact, LeanSpec] | None
    witnesses_by_target: dict[ArtifactRef, list[ArtifactRef]] | None = None
    total_source_bytes: int = 0

    def _load_from_index(
        self, ref: ArtifactRef
    ) -> tuple[Artifact, LeanSpec] | SliceRejected | None:
        indexed = self.index.get(ref)
        if indexed is None or not isinstance(indexed.artifact, Contribution):
            return None
        contrib = indexed.artifact
        loaded_spec = contrib.lean
        if loaded_spec is None:
            return None
        if self.total_source_bytes + _lean_char_lower_bound(contrib) > self.bounds.max_source_bytes:
            return SliceRejected("context_too_large", kind="operational")
        loaded_art = convert_contribution(ref, contrib)
        if loaded_art is None:
            return None
        return loaded_art, loaded_spec

    def resolve_node(self, ref: ArtifactRef) -> tuple[Artifact, LeanSpec] | SliceRejected | None:
        if self.preconverted is not None and ref == self.preconverted[0]:
            art, spec = self.preconverted[1], self.preconverted[2]
        else:
            loaded = self._load_from_index(ref)
            if loaded is None or isinstance(loaded, SliceRejected):
                return loaded
            art, spec = loaded
        art_bytes = sum(len(src.content) for src in art.sources)
        if self.total_source_bytes + art_bytes > self.bounds.max_source_bytes:
            return SliceRejected("context_too_large", kind="operational")
        self.total_source_bytes += art_bytes
        return art, spec

    def _ensure_reverse_witnesses(self) -> dict[ArtifactRef, list[ArtifactRef]] | SliceRejected:
        if self.witnesses_by_target is None:
            indexed = _index_reverse_witnesses(
                self.index, deadline_monotonic=self.bounds.deadline_monotonic
            )
            if isinstance(indexed, SliceRejected):
                return indexed
            self.witnesses_by_target = indexed
        return self.witnesses_by_target

    def neighbors_for(
        self, ref: ArtifactRef, art: Artifact, spec: LeanSpec
    ) -> list[ArtifactRef] | SliceRejected:
        neighbors: list[ArtifactRef] = [*spec.dependencies, *spec.assumptions]
        if spec.target is not None:
            neighbors.append(spec.target)
        if not isinstance(art, Claim | Axiom):
            return neighbors
        witnesses = self._ensure_reverse_witnesses()
        if isinstance(witnesses, SliceRejected):
            return witnesses
        neighbors.extend(witnesses.get(ref, ()))
        return neighbors


def _enqueue_neighbors(
    neighbors: list[ArtifactRef],
    visited: set[ArtifactRef],
    queue: deque[ArtifactRef],
    bounds: _SliceBounds,
) -> SliceRejected | None:
    for nxt in neighbors:
        if _deadline_expired(bounds.deadline_monotonic):
            return SliceRejected("slice_timeout", kind="operational")
        if nxt in visited:
            continue
        if len(visited) >= bounds.max_artifacts:
            return SliceRejected("context_too_large", kind="operational")
        visited.add(nxt)
        queue.append(nxt)
    return None


def _run_slice_bfs(root: ArtifactRef, state: _SliceState) -> VerificationContext | SliceRejected:
    visited: set[ArtifactRef] = {root}
    queue: deque[ArtifactRef] = deque((root,))
    converted: list[Artifact] = []
    while queue:
        if _deadline_expired(state.bounds.deadline_monotonic):
            return SliceRejected("slice_timeout", kind="operational")
        ref = queue.popleft()
        resolved = state.resolve_node(ref)
        if isinstance(resolved, SliceRejected):
            return resolved
        if resolved is None:
            continue
        art, spec = resolved
        converted.append(art)
        neighbors = state.neighbors_for(ref, art, spec)
        if isinstance(neighbors, SliceRejected):
            return neighbors
        err = _enqueue_neighbors(neighbors, visited, queue, state.bounds)
        if err is not None:
            return err
    converted.sort(key=lambda item: item.ref)
    return VerificationContext(artifacts=tuple(converted))


def slice_verification_context(
    root: ArtifactRef,
    index: KnowledgeGraphIndex,
    *,
    max_artifacts: int = DEFAULT_MAX_SLICE_ARTIFACTS,
    max_source_bytes: int = DEFAULT_MAX_SLICE_SOURCE_BYTES,
    deadline_monotonic: float | None = None,
) -> VerificationContext | SliceRejected:
    """Builds the deterministically sorted deductively relevant slice for ``root``."""
    bounds = _SliceBounds(max_artifacts, max_source_bytes, deadline_monotonic)
    state = _SliceState(index=index, bounds=bounds, preconverted=None)
    return _run_slice_bfs(root, state)


def slice_request(
    root: ArtifactRef,
    index: KnowledgeGraphIndex,
    *,
    max_artifacts: int = DEFAULT_MAX_SLICE_ARTIFACTS,
    max_source_bytes: int = DEFAULT_MAX_SLICE_SOURCE_BYTES,
    deadline_monotonic: float | None = None,
) -> SliceResult:
    """Validates ``root`` and returns ``SliceReady`` or ``SliceRejected``."""
    bounds = _SliceBounds(max_artifacts, max_source_bytes, deadline_monotonic)
    indexed = index.get(root)
    if indexed is None:
        return SliceRejected("artifact_not_found")
    if not isinstance(indexed.artifact, Contribution):
        return SliceRejected("artifact_not_contribution")
    spec = indexed.artifact.lean
    if spec is None:
        return SliceRejected("artifact_not_lean")
    meta = RootMetadata(root, spec.role, spec.declaration, spec.target)
    if _deadline_expired(bounds.deadline_monotonic):
        return SliceRejected("slice_timeout", meta, kind="operational")
    if _lean_char_lower_bound(indexed.artifact) > bounds.max_source_bytes:
        return SliceRejected("context_too_large", meta, kind="operational")
    root_art = convert_contribution(root, indexed.artifact)
    if root_art is None:
        return SliceRejected("incoherent_lean_role", meta)
    state = _SliceState(index=index, bounds=bounds, preconverted=(root, root_art, spec))
    sliced = _run_slice_bfs(root, state)
    if isinstance(sliced, SliceRejected):
        return SliceRejected(sliced.reason, meta, kind=sliced.kind)
    return SliceReady(VerificationRequest(context=sliced, root=Ref(root)), meta)
