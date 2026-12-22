"""Load and apply seed packs independently of the node, wire format and graph model.

The loader resolves dependencies in topological order. A ``SeedTarget`` supplies
existing artifacts and submits the missing nodes and edges.
"""

from discovery_net.seeding.interfaces import SeedTarget
from discovery_net.seeding.loader import (
    PUBLIC_DOMAIN_LICENSE,
    apply_seed_packs,
    check_seed_licenses,
    license_allowed,
    load_seed_pack,
    load_seed_packs,
    parse_spdx_terms,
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
    "PUBLIC_DOMAIN_LICENSE",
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
    "check_seed_licenses",
    "license_allowed",
    "load_seed_pack",
    "load_seed_packs",
    "parse_spdx_terms",
    "select_seed_packs",
]
