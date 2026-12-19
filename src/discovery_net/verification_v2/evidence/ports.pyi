"""Execution and storage protocol boundaries consumed by the evidence layer."""

from contextlib import AbstractContextManager
from dataclasses import dataclass
from typing import Literal, NewType, Protocol

from ..contracts import Checked, LocalOutcome, Ref, Rejected
from ..planning import PlannedJob
from ..resources import Budget

EvidenceKey = NewType("EvidenceKey", bytes)
"""Canonical digest of a planned job, its exact input bindings, and policy."""

class Bundle:
    """Opaque handle to immutable compiled artifacts for independent replay."""

@dataclass(frozen=True, slots=True)
class Binding:
    """Verified prerequisite bound to an input slot of a downstream check.

    Attributes:
        ref: Prerequisite artifact identifier.
        role: Relationship to the downstream artifact (dependency, assumption, or target).
        checked: Verified local binding for the prerequisite.
        bundle: Optional compiled artifact handle needed for compilation or replay.
    """

    ref: Ref
    role: Literal["dependency", "assumption", "target"]
    checked: Checked
    bundle: Bundle | None

@dataclass(frozen=True, slots=True)
class CheckRequest:
    """Self-contained local check request passed to an execution backend.

    Attributes:
        key: Canonical evidence key for this check.
        job: Structurally validated artifact and source compilation order.
        inputs: Verified bindings for all direct prerequisites of ``job``.
    """

    key: EvidenceKey
    job: PlannedJob
    inputs: tuple[Binding, ...]

@dataclass(frozen=True, slots=True)
class CheckResult:
    """Outcome returned by an execution backend for a single check request.

    Attributes:
        outcome: Local check outcome (checked, rejected, or incomplete).
        bundle: Optional compiled artifact handle produced for future replay.
    """

    outcome: LocalOutcome
    bundle: Bundle | None

class Busy:
    """Sentinel indicating the execution backend could not accept a check right now.

    Returning ``Busy`` records no observation and does not consume a candidate slot.
    """

class Execution(Protocol):
    """Backend interface for compiling and kernel-checking a single bound job."""

    def compile_and_check(self, request: CheckRequest, *, budget: Budget) -> CheckResult | Busy:
        """Compiles sources from scratch and verifies the resulting declarations."""
        ...
    def replay(
        self, request: CheckRequest, bundle: Bundle, *, budget: Budget
    ) -> CheckResult | Busy:
        """Independently re-verifies ``bundle`` against ``request`` without compiling."""
        ...

@dataclass(frozen=True, slots=True)
class Record:
    """Conclusive local check outcome and optional bundle retained in storage.

    Attributes:
        outcome: Conclusive verified or rejected check result.
        bundle: Optional compiled artifact handle retained for replay.
    """

    outcome: Checked | Rejected
    bundle: Bundle | None

@dataclass(frozen=True, slots=True)
class Dispute:
    """Two conflicting conclusive records observed for the same evidence key.

    Attributes:
        first: Previously retained record for the key.
        second: Conflicting conclusive record observed on a later check.
    """

    first: Record
    second: Record

class EvidenceStore(Protocol):
    """Storage interface for retaining conclusive check records and disputes."""

    def pin(
        self, key: EvidenceKey, *, budget: Budget
    ) -> AbstractContextManager[Record | Dispute | None]:
        """Looks up ``key`` and protects any existing entry from eviction until exit."""
        ...
    def commit(self, key: EvidenceKey, record: Record, *, budget: Budget) -> Record | Dispute:
        """Atomically stores ``record`` or records a ``Dispute`` on contradiction."""
        ...
