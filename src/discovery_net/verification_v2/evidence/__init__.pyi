"""Own eligibility, reproduction and reconciliation for one question."""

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
    """A session-bound request for work. Preparation starts no processes."""

    ref: Ref
    action: Literal["compile", "replay"]

class EvidenceSession:
    """Own the forced set and pins for the whole call, including dependent checks."""

    def prepare(
        self, job: PlannedJob, observed: Mapping[Ref, Observation], *, budget: Budget
    ) -> Observation | PendingCheck:
        """Resolve hits, disputes and missing bindings before requesting execution."""
        ...
    def dispatch(self, pending: PendingCheck, *, budget: Budget) -> Observation | Busy:
        """Execute authorized work once and reconcile it with the pinned baseline."""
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
    """Determine forced inputs before lookup. Release all pins at the end of the call."""
    ...
