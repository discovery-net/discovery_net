"""Expose the SDK's graph types lazily so independent subpackages can load alone."""

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from discovery_net.knowledge_graph import (
        ArtifactRef,
        Contribution,
        ContributionKind,
        ContributionRelation,
        RelationKind,
    )

__all__ = [
    "ArtifactRef",
    "Contribution",
    "ContributionKind",
    "ContributionRelation",
    "RelationKind",
]


def __getattr__(name: str) -> object:
    if name not in __all__:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")

    from discovery_net import knowledge_graph

    value: object = getattr(knowledge_graph, name)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))
