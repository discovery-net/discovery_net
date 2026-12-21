"""Draft protocol-agnostic models and target interface for network seeding.

Defines immutable seed-pack records, existing-artifact lookup data, submission
outcomes, and the ``SeedTarget`` I/O seam for Issue #71.

This package stays decoupled from internal graph, wire, and node layers and is
excluded from wheel/sdist builds until a concrete loader and CLI land in
follow-up work.
"""

from discovery_net.seeding.interfaces import SeedTarget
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
]
