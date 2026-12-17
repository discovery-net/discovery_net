"""Defines the read-only sources consumed by the inspector service."""

from typing import Protocol

from discovery_net.inspector.models import NodeObservation
from discovery_net.ledger.reader import ArtifactLedgerReader, ArtifactLedgerUpdate


class NodeObservationSource(Protocol):
    """Observes the current state of one local consensus node."""

    def observe(self) -> NodeObservation: ...


__all__ = [
    "ArtifactLedgerReader",
    "ArtifactLedgerUpdate",
    "NodeObservationSource",
]
