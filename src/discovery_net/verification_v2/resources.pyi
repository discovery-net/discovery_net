"""One finite operation allowance shared by preparation, checks and reporting."""

from contextlib import AbstractContextManager
from dataclasses import dataclass
from typing import Literal

@dataclass(frozen=True, slots=True)
class Limits:
    work: int
    transient_bytes: int
    seconds: float

class BudgetExceeded(Exception):
    """Identify the governing limit. An outer refusal takes priority over a probe."""

    scope: Literal["operation", "call", "attempt"]
    cause: Literal["work", "transient_bytes", "deadline", "cancelled"]

class Budget:
    """A child can tighten an allowance. Failed work remains charged."""

    def __init__(self, limits: Limits) -> None: ...
    @property
    def seconds_remaining(self) -> float: ...
    def check(self) -> None: ...
    def charge(self, work: int) -> None: ...
    def reserve(self, transient_bytes: int) -> AbstractContextManager[None]: ...
    def restrict(self, limits: Limits, *, scope: Literal["call", "attempt"]) -> Budget: ...
