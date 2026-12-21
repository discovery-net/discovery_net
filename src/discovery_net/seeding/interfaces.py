"""External I/O interface for inspecting and seeding a target chain.

Defines ``SeedTarget``, the sole ``Protocol`` seam in ``discovery_net.seeding``.
Pack validation, dependency ordering, selection, and transaction chunking stay
as plain functions in ``loader.py`` rather than protocol abstractions.
"""

from collections.abc import Mapping
from typing import Protocol

from discovery_net.seeding.models import (
    ExistingArtifacts,
    LogicalId,
    Ref,
    SeedEdge,
    SeedNode,
    SeedPack,
    SubmitResult,
)


class SeedTarget(Protocol):
    """Chain boundary for resolving existing seed artifacts and submitting net-new items."""

    def resolve_existing(self, pack: SeedPack) -> ExistingArtifacts:
        """Returns committed nodes and edges matching ``pack`` or its dependencies.

        For ``definition`` and ``claim`` packs, target implementations should match
        existing contributions by the trailing ``Seed ID: <logical_id>`` line in
        ``body``, scoped to the expected seeding signer key. When callers select
        sticky alias winners outside the requested packs, this method must also
        return ``Ref`` entries for those external ``LogicalId`` values referenced by
        ``pack.edges`` or ``node.lean.dependencies``.
        """
        ...

    def submit(
        self,
        nodes: tuple[SeedNode, ...],
        edges: tuple[SeedEdge, ...],
        *,
        resolved: Mapping[LogicalId, Ref],
    ) -> SubmitResult:
        """Signs, submits, and awaits commit confirmation for one non-empty transaction chunk.

        When a node carries ``SeedLeanSpec``, implementations embed ``node.files``
        inline, translate ``node.lean.dependencies`` to strictly sorted unique
        ``Ref`` values using ``resolved``, leave ``target=None`` and
        ``assumptions=()``, and never emit author-gated deductive relation edges.
        """
        ...
