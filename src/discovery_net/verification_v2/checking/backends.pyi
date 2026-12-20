"""Checker and storage protocol boundaries consumed by the checking layer.

Defines the dependency-inverted interfaces implemented by external adapters:
``ArtifactChecker`` (compiles and independently kernel-checks one artifact)
and ``CheckStore`` (retains conclusive ``Record``s and ``Dispute``s keyed by
``CheckKey``).

Backend implementations depend inward on this module rather than on
``planning``, ``runtime``, or ``evaluation``. ``ArtifactChecker`` never sees
storage keys, and ``CheckStore`` never interprets Lean artifacts or modes.
"""

from contextlib import AbstractContextManager
from dataclasses import dataclass
from typing import Literal, NewType, Protocol

from ..budget import Budget
from ..models import Artifact, Checked, LocalOutcome, Ref, Rejected, Source

CheckKey = NewType("CheckKey", bytes)
"""Canonical digest of an artifact, its exact input bindings, and policy."""

Bundle = NewType("Bundle", bytes)
"""Serialized immutable artifact payload retained for independent replay."""

@dataclass(frozen=True, slots=True)
class Binding:
    """Verified prerequisite bound to an input slot of a downstream check.

    Attributes:
        ref: Prerequisite artifact identifier.
        role: Relationship to the downstream artifact (dependency, assumption, or target).
        checked: Verified local binding for the prerequisite.
        bundle: Optional serialized artifact payload needed for compilation or replay.
    """

    ref: Ref
    role: Literal["dependency", "assumption", "target"]
    checked: Checked
    bundle: Bundle | None

@dataclass(frozen=True, slots=True)
class CheckRequest:
    """Self-contained local check request passed to an artifact checker backend.

    Attributes:
        artifact: Immutable artifact record to compile or replay.
        sources: Artifact source files ordered by intra-artifact imports.
        inputs: Verified bindings for all direct prerequisites of ``artifact``.
    """

    artifact: Artifact
    sources: tuple[Source, ...]
    inputs: tuple[Binding, ...]

@dataclass(frozen=True, slots=True)
class CheckResult:
    """Outcome returned by an artifact checker backend for a single check request.

    Attributes:
        outcome: Local check outcome (checked, rejected, or incomplete).
        bundle: Optional serialized artifact payload produced for future replay.
    """

    outcome: LocalOutcome
    bundle: Bundle | None

class ArtifactChecker(Protocol):
    """Backend interface for compiling and kernel-checking a single bound artifact."""

    def compile_and_check(self, request: CheckRequest, *, budget: Budget) -> CheckResult:
        """Compiles sources from scratch and verifies the resulting declarations."""
        ...
    def replay(self, request: CheckRequest, bundle: Bundle, *, budget: Budget) -> CheckResult:
        """Independently re-verifies ``bundle`` against ``request`` without compiling."""
        ...

@dataclass(frozen=True, slots=True)
class Record:
    """Conclusive local check outcome and optional bundle retained in storage.

    Attributes:
        outcome: Conclusive verified or rejected check result.
        bundle: Optional serialized artifact payload retained for replay.
    """

    outcome: Checked | Rejected
    bundle: Bundle | None

@dataclass(frozen=True, slots=True)
class Dispute:
    """Two conflicting conclusive records observed for the same check key.

    Attributes:
        first: Previously retained record for the key.
        second: Conflicting conclusive record observed on a later check.
    """

    first: Record
    second: Record

class CheckStore(Protocol):
    """Storage interface for retaining conclusive check records and disputes."""

    def pin(
        self, key: CheckKey, *, budget: Budget
    ) -> AbstractContextManager[Record | Dispute | None]:
        """Looks up ``key`` and protects any existing entry from eviction until exit."""
        ...
    def commit(self, key: CheckKey, record: Record, *, budget: Budget) -> Record | Dispute:
        """Atomically stores ``record`` or records a ``Dispute`` on contradiction."""
        ...
