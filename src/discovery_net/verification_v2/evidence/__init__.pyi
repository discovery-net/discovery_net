"""Evidence lookup, reproduction, and discrepancy tracking for a verification call."""

from collections.abc import Mapping
from contextlib import AbstractContextManager
from dataclasses import dataclass
from typing import Literal

from ..contracts import Mode, Observation, Ref
from ..planning import Plan, PlannedJob
from ..resources import Budget
from .ports import Busy as Busy
from .ports import EvidenceStore, Execution

@dataclass(frozen=True, slots=True)
class PendingCheck:
    """Authorized local check waiting to be dispatched to an execution backend.

    Attributes:
        ref: Artifact identifier to check.
        action: Whether to compile from source or replay an existing bundle.
    """

    ref: Ref
    action: Literal["compile", "replay"]

class EvidenceSession:
    """Per-call coordinator for cache lookups, pinned baselines, and local checks.

    Resolves cache hits, recorded disputes, and missing bindings during
    ``prepare()`` without starting subprocesses, and executes authorized work via
    ``dispatch()``.
    """

    def prepare(
        self, job: PlannedJob, observed: Mapping[Ref, Observation], *, budget: Budget
    ) -> Observation | PendingCheck:
        """Resolves cached evidence or returns a pending check if execution is required."""
        ...
    def dispatch(self, pending: PendingCheck, *, budget: Budget) -> Observation | Busy:
        """Runs an authorized check and records any conflict with a pinned baseline."""
        ...

def open_session(
    plan: Plan,
    selected: frozenset[Ref],
    *,
    mode: Mode,
    execution: Execution,
    store: EvidenceStore,
    budget: Budget,
) -> AbstractContextManager[EvidenceSession]:
    """Opens a call-scoped evidence session and releases all store pins on exit.

    Determines which artifacts in ``selected`` must be rebuilt or replayed before
    any lookup runs.
    """
    ...
