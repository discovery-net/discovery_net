"""External I/O interface for inspecting and seeding a target chain.

Defines ``SeedTarget``, the sole ``Protocol`` seam in ``discovery_net.seeding``.
Pure pack validation, dependency ordering, and batch slicing live in plain
functions without protocol indirection.
"""

from collections.abc import Mapping
from typing import Protocol

from discovery_net.seeding.models import (
    BatchOutcome,
    ExistingArtifacts,
    LogicalId,
    PackManifest,
    Ref,
    SeedBatch,
    SeedPack,
)


class SeedTarget(Protocol):
    """Chain boundary for resolving existing seed artifacts and submitting batches."""

    @property
    def chain_id(self) -> str:
        """Identifier of the target chain this adapter writes to."""
        ...

    def resolve_existing(self, pack: SeedPack) -> ExistingArtifacts:
        """Returns committed nodes and edges already matching ``pack`` or its dependencies."""
        ...

    def submit_batch(
        self,
        batch: SeedBatch,
        *,
        manifest: PackManifest,
        resolved: Mapping[LogicalId, Ref],
    ) -> BatchOutcome:
        """Signs, submits, and awaits commit confirmation for one net-new batch."""
        ...
