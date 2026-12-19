"""Capabilities consumed by Evidence. Only trusted wiring chooses implementations."""

from contextlib import AbstractContextManager
from dataclasses import dataclass
from typing import Literal, NewType, Protocol

from ..contracts import Checked, LocalOutcome, Ref, Rejected
from ..planning import PlannedJob
from ..resources import Budget

EvidenceKey = NewType("EvidenceKey", bytes)
"""Identity of the job, exact input bindings, installation and governing policy."""

class Bundle:
    """Opaque handle to immutable artifacts. The native format is still open."""

@dataclass(frozen=True, slots=True)
class Binding:
    ref: Ref
    role: Literal["dependency", "assumption", "target"]
    checked: Checked
    bundle: Bundle | None

@dataclass(frozen=True, slots=True)
class CheckRequest:
    key: EvidenceKey
    job: PlannedJob
    inputs: tuple[Binding, ...]

@dataclass(frozen=True, slots=True)
class CheckResult:
    outcome: LocalOutcome
    bundle: Bundle | None

class Busy:
    """No dispatch took place. The engine retains its candidate slot."""

class Execution(Protocol):
    """Check one bound job. Search and persistence are outside this capability."""

    def compile_and_check(self, request: CheckRequest, *, budget: Budget) -> CheckResult | Busy: ...
    def replay(
        self, request: CheckRequest, bundle: Bundle, *, budget: Budget
    ) -> CheckResult | Busy:
        """Independently check the supplied instance with compilation disabled."""
        ...

@dataclass(frozen=True, slots=True)
class Record:
    """Only conclusive local results are eligible for retention."""

    outcome: Checked | Rejected
    bundle: Bundle | None

@dataclass(frozen=True, slots=True)
class Dispute:
    first: Record
    second: Record

class EvidenceStore(Protocol):
    """Retain exact records and preserve disagreement. Evidence decides eligibility."""

    def pin(
        self, key: EvidenceKey, *, budget: Budget
    ) -> AbstractContextManager[Record | Dispute | None]: ...
    def commit(self, key: EvidenceKey, record: Record, *, budget: Budget) -> Record | Dispute:
        """Record atomically and preserve both sides of any conclusive disagreement."""
        ...
