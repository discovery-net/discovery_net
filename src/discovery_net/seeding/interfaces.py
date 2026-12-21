"""External I/O interface for inspecting and seeding a target chain.

Defines ``SeedTarget``, the sole ``Protocol`` seam in ``discovery_net.seeding``.
Pack validation, dependency ordering, and transaction chunking stay as plain
functions in the future loader rather than protocol abstractions.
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
        """Returns committed nodes and edges already matching ``pack`` or its dependencies."""
        ...

    def submit(
        self,
        nodes: tuple[SeedNode, ...],
        edges: tuple[SeedEdge, ...],
        *,
        resolved: Mapping[LogicalId, Ref],
    ) -> SubmitResult:
        """Signs, submits, and awaits commit confirmation for one non-empty transaction chunk."""
        ...
