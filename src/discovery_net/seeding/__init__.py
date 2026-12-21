"""Draft protocol-agnostic models and target interface for network seeding.

Defines immutable seed-pack metadata, taxonomy node and edge records, planning
types, and the ``SeedTarget`` I/O seam used to inspect committed artifacts and
submit net-new batches to a chain.

This package is stdlib-only and excluded from wheel/sdist builds until a
concrete loader and CLI land in follow-up work for Issue #71.
"""

from discovery_net.seeding.interfaces import SeedTarget
from discovery_net.seeding.models import (
    BatchCommitted,
    BatchLimits,
    BatchOutcome,
    BatchRejected,
    EdgeKind,
    ExistingArtifacts,
    LogicalId,
    NodeKind,
    PackLicense,
    PackManifest,
    PackSource,
    PlanError,
    PlanProblemKind,
    PlanResult,
    Ref,
    SeedBatch,
    SeedEdge,
    SeedNode,
    SeedPack,
    SeedPlan,
)

__all__ = [
    "BatchCommitted",
    "BatchLimits",
    "BatchOutcome",
    "BatchRejected",
    "EdgeKind",
    "ExistingArtifacts",
    "LogicalId",
    "NodeKind",
    "PackLicense",
    "PackManifest",
    "PackSource",
    "PlanError",
    "PlanProblemKind",
    "PlanResult",
    "Ref",
    "SeedBatch",
    "SeedEdge",
    "SeedNode",
    "SeedPack",
    "SeedPlan",
    "SeedTarget",
]
