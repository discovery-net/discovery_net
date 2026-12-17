"""Inspector observation source and compatibility exports."""

from typing import Protocol

from discovery_net.inspector.models import NodeObservation
from discovery_net.ledger.reader import ArtifactLedgerReader as ArtifactLedgerReader
from discovery_net.ledger.reader import ArtifactLedgerUpdate as ArtifactLedgerUpdate


class NodeObservationSource(Protocol):
    """Observes the current state of one local consensus node."""

    def observe(self) -> NodeObservation: ...
