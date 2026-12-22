"""Protocol-agnostic models, catalog, loader, and target interface for network seeding.

Defines immutable seed-pack records, fast metadata catalog discovery,
loader/selection/applier helpers backed by ``graphlib.TopologicalSorter``, and
the ``SeedTarget`` I/O seam for Issue #71.

This package stays decoupled from internal graph, wire, node, and verification
layers.
"""

from discovery_net.seeding.catalog import (
    SeedCatalog,
    SeedPackGroup,
    SeedPackSummary,
    discover_seed_catalog,
)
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
    "SeedCatalog",
    "SeedEdge",
    "SeedEdgeKind",
    "SeedLeanRole",
    "SeedLeanSpec",
    "SeedManifest",
    "SeedNode",
    "SeedNodeKind",
    "SeedPack",
    "SeedPackGroup",
    "SeedPackSummary",
    "SeedSource",
    "SeedSourceFile",
    "SeedTarget",
    "SubmitCommitted",
    "SubmitRejected",
    "SubmitResult",
    "apply_seed_packs",
    "check_seed_licenses",
    "discover_seed_catalog",
    "license_allowed",
    "load_seed_pack",
    "load_seed_packs",
    "parse_spdx_terms",
    "select_seed_packs",
]
