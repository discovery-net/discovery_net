"""Public interface for the next Lean verifier."""

from __future__ import annotations

from typing import TYPE_CHECKING, Protocol

from discovery_net.knowledge_graph import ArtifactRef

if TYPE_CHECKING:
    from discovery_net.verification import ContributionSource, VerificationResult


class Verifier(Protocol):
    """Evaluate a Lean contribution against the supplied ledger view."""

    def verify(
        self,
        reference: ArtifactRef,
        contributions: ContributionSource,
    ) -> VerificationResult: ...
