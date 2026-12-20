"""Per-artifact check policy: cache lookups, replay/rebuild rules, and disputes.

Abstracts how a single structurally validated artifact is resolved into a
``LocalOutcome`` by coordinating an ``ArtifactChecker`` and a ``CheckStore``
under a call-scoped ``CheckSession``. Enforces ``Mode`` semantics (reuse,
replay without compilation, forced rebuild), binds exact prerequisite
instances, never stores ``Incomplete`` results, and records contradictions as
``Dispute``s.

Knows nothing about graph-wide mathematical inference, dependency planning,
Lean subprocesses, or storage layouts; all backend I/O stays behind
``checking.backends``.
"""

from collections.abc import Mapping
from contextlib import AbstractContextManager

from ..budget import Budget
from ..models import Artifact, LocalOutcome, Mode, Observation, Ref, Source
from .backends import ArtifactChecker, CheckStore

class CheckSession:
    """Per-call coordinator for cache lookups, pinned baselines, and local checks.

    Resolves cache hits, recorded disputes, and missing bindings before running
    the checker backend, and preserves any confirmed contradiction against a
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
        """Resolves a single artifact using stored results or the checker backend.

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
    checker: ArtifactChecker,
    store: CheckStore,
    budget: Budget,
) -> AbstractContextManager[CheckSession]:
    """Opens a call-scoped check session and releases all store pins on exit.

    Args:
        forced: Artifacts that must bypass stored verdicts according to ``mode``.
        mode: Reuse, replay, or rebuild policy for this call.
        checker: Backend used when a fresh check or replay is required.
        store: Storage backend queried for retained records and disputes.
        budget: Active resource budget for session setup and pin management.
    """
    ...
