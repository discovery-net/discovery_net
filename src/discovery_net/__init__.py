"""Public interface for the Discovery Net knowledge graph.

Uses PEP 562 lazy re-exports so importing standalone stdlib-only subpackages
such as ``discovery_net.verification_v2`` never pulls in ``knowledge_graph``
or third-party dependencies.
"""

from importlib import import_module
from typing import TYPE_CHECKING, Final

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

_LAZY_EXPORTS: Final[frozenset[str]] = frozenset(__all__)


def __getattr__(name: str) -> object:
    if name in _LAZY_EXPORTS:
        module = import_module("discovery_net.knowledge_graph")
        value: object = vars(module)[name]
        globals()[name] = value
        return value
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted((*globals(), *__all__))
