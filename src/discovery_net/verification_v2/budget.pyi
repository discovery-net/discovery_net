"""Resource limits and shared budget accounting for verification operations.

Abstracts cooperative work-unit charging, live transient-memory reservations,
and wall-clock deadlines across an entire verification operation. Child budgets
created via ``Budget.restrict()`` may only tighten enclosing ceilings, and
charged work is never refunded after failed or cancelled attempts.

Callers configure ``Limits``; internal subsystems charge and reserve through
``Budget`` without knowing which outer scope owns the ceiling.
"""

from contextlib import AbstractContextManager
from dataclasses import dataclass
from typing import Literal

@dataclass(frozen=True, slots=True)
class Limits:
    """Maximum resource ceilings for a verification operation, call, or attempt.

    Attributes:
        work: Maximum abstract work units that may be charged.
        transient_bytes: Maximum simultaneously reserved temporary bytes.
        seconds: Maximum wall-clock duration in seconds.
    """

    work: int
    transient_bytes: int
    seconds: float

class BudgetExceeded(Exception):
    """Raised when a resource limit or cancellation stops execution.

    When both an outer scope and a nested attempt are exhausted, ``scope``
    identifies the enclosing governing scope.

    Attributes:
        scope: Enclosing boundary whose limit fired (``operation``, ``call``, or ``attempt``).
        cause: Specific limit or signal that stopped execution.
    """

    scope: Literal["operation", "call", "attempt"]
    cause: Literal["work", "transient_bytes", "deadline", "cancelled"]

class Budget:
    """Shared resource tracker for cumulative work, live memory, and wall time.

    Work charged through ``charge()`` is cumulative and never refunded on failure.
    Nested budgets created with ``restrict()`` can only tighten ceilings and still
    charge against their parent.
    """

    def __init__(self, limits: Limits) -> None: ...
    @property
    def seconds_remaining(self) -> float:
        """Remaining wall-clock seconds until the earliest active deadline."""
        ...
    def check(self) -> None:
        """Raises BudgetExceeded if the deadline expired or the run was cancelled."""
        ...
    def charge(self, work: int) -> None:
        """Debits work units from this budget and all enclosing scopes.

        Raises:
            BudgetExceeded: If the charge exceeds remaining work or the run stopped.
        """
        ...
    def reserve(self, transient_bytes: int) -> AbstractContextManager[None]:
        """Temporarily reserves transient bytes for the duration of a ``with`` block.

        Raises:
            BudgetExceeded: If reserving ``transient_bytes`` exceeds the live ceiling.
        """
        ...
    def restrict(self, limits: Limits, *, scope: Literal["call", "attempt"]) -> Budget:
        """Returns a child budget tightened to ``limits`` that shares parent usage."""
        ...
