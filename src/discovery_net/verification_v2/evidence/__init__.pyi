"""Evidence lookup, reproduction, and discrepancy tracking for a verification call."""

from collections.abc import Mapping
from contextlib import AbstractContextManager

from ..contracts import Artifact, LocalOutcome, Mode, Observation, Ref, Source
from ..resources import Budget
from .ports import EvidenceStore, Execution

class EvidenceSession:
    """Per-call coordinator for cache lookups, pinned baselines, and local checks.

    Resolves cache hits, recorded disputes, and missing bindings before running
    the execution backend, and preserves any confirmed contradiction against a
    pinned baseline.
    """

    def resolve(
        self,
        artifact: Artifact,
        sources: tuple[Source, ...],
        observed: Mapping[Ref, Observation],
        *,
        budget: Budget,
    ) -> LocalOutcome:
        """Resolves a single artifact using cached evidence or the execution backend.

        Args:
            artifact: Structurally validated artifact to check.
            sources: Artifact source files ordered by intra-artifact imports.
            observed: Local observations already recorded for prerequisites in this call.
            budget: Active resource budget for lookup, compilation, or replay.
        """
        ...

def open_session(
    forced: frozenset[Ref],
    *,
    mode: Mode,
    execution: Execution,
    store: EvidenceStore,
    budget: Budget,
) -> AbstractContextManager[EvidenceSession]:
    """Opens a call-scoped evidence session and releases all store pins on exit.

    Args:
        forced: Artifacts that must bypass cached verdicts according to ``mode``.
        mode: Reuse, replay, or rebuild policy for this call.
        execution: Backend used when a fresh check or replay is required.
        store: Storage backend queried for retained records and disputes.
        budget: Active resource budget for session setup and pin management.
    """
    ...
