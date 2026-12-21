"""Draft protocol-agnostic models, loader, and target interface for network seeding.

Defines immutable seed-pack records, loader/applier helpers backed by
``graphlib.TopologicalSorter``, and the ``SeedTarget`` I/O seam for Issue #71.

This package stays decoupled from internal graph, wire, and node layers and is
excluded from wheel/sdist builds until a concrete CLI lands in follow-up work.
"""

from discovery_net.seeding.interfaces import SeedTarget
from discovery_net.seeding.loader import apply_seed_packs, load_seed_pack, load_seed_packs
from discovery_net.seeding.models import (
    ExistingArtifacts,
    LogicalId,
    Ref,
    SeedEdge,
    SeedManifest,
    SeedNode,
    SeedPack,
    SubmitCommitted,
    SubmitRejected,
    SubmitResult,
)

__all__ = [
    "ExistingArtifacts",
    "LogicalId",
    "Ref",
    "SeedEdge",
    "SeedManifest",
    "SeedNode",
    "SeedPack",
    "SeedTarget",
    "SubmitCommitted",
    "SubmitRejected",
    "SubmitResult",
    "apply_seed_packs",
    "load_seed_pack",
    "load_seed_packs",
]
