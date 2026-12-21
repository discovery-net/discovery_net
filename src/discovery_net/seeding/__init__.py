"""Draft protocol-agnostic models, loader, and target interface for network seeding.

Defines immutable seed-pack records, loader/selection/applier helpers backed by
``graphlib.TopologicalSorter``, and the ``SeedTarget`` I/O seam for Issue #71.

This package stays decoupled from internal graph, wire, node, and verification
layers and is excluded from wheel/sdist builds until a concrete CLI lands.
"""

from discovery_net.seeding.interfaces import SeedTarget
from discovery_net.seeding.loader import (
    apply_seed_packs,
    load_seed_pack,
    load_seed_packs,
    select_seed_packs,
)
from discovery_net.seeding.models import (
    ExistingArtifacts,
    LogicalId,
    Ref,
    SeedEdge,
    SeedEdgeKind,
    SeedLeanRole,
    SeedLeanSpec,
    SeedManifest,
    SeedNode,
    SeedNodeKind,
    SeedPack,
    SeedSource,
    SeedSourceFile,
    SubmitCommitted,
    SubmitRejected,
    SubmitResult,
)

__all__ = [
    "ExistingArtifacts",
    "LogicalId",
    "Ref",
    "SeedEdge",
    "SeedEdgeKind",
    "SeedLeanRole",
    "SeedLeanSpec",
    "SeedManifest",
    "SeedNode",
    "SeedNodeKind",
    "SeedPack",
    "SeedSource",
    "SeedSourceFile",
    "SeedTarget",
    "SubmitCommitted",
    "SubmitRejected",
    "SubmitResult",
    "apply_seed_packs",
    "load_seed_pack",
    "load_seed_packs",
    "select_seed_packs",
]
