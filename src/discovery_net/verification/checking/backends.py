"""Checker and storage protocol boundaries consumed by the checking layer.

Defines the dependency-inverted interfaces implemented by external adapters:
``ArtifactChecker`` (compiles and independently kernel-checks one artifact)
and ``CheckStore`` (retains conclusive ``Record``s and ``Dispute``s keyed by
``CheckKey``).

Backend implementations depend inward on this module rather than on
``planning``, ``runtime``, or ``evaluation``. ``ArtifactChecker`` never sees
storage keys, and ``CheckStore`` never interprets Lean artifacts or check
policies.
"""

from contextlib import AbstractContextManager
from dataclasses import dataclass
from typing import Literal, NewType, Protocol, assert_never

from ..budget import Budget
from ..models import Artifact, Checked, Incomplete, Ref, Rejected, Source

CheckKey = NewType("CheckKey", bytes)
"""Canonical digest of an artifact, its exact input bindings, and checker policy."""

Bundle = NewType("Bundle", bytes)
"""Serialized immutable artifact payload retained for independent replay."""

type InputRole = Literal["dependency", "assumption", "target"]
type Verdict = Checked | Rejected


@dataclass(frozen=True, slots=True)
class Binding:
    """Verified prerequisite bound to an input slot of a downstream check.

    Attributes:
        ref: Prerequisite artifact identifier for deterministic ordering and diagnostics.
        role: Relationship to the downstream artifact (dependency, assumption, or target).
        checked: Verified local binding for the prerequisite.
        bundle: Serialized artifact payload required for compilation or replay.
    """

    ref: Ref
    role: InputRole
    checked: Checked
    bundle: Bundle


@dataclass(frozen=True, slots=True)
class CheckedBundle:
    """Verified local check outcome paired with its serialized replay bundle.

    Attributes:
        checked: Verified local binding returned by the checker.
        bundle: Serialized artifact payload retained for replay and downstream bindings.
    """

    checked: Checked
    bundle: Bundle


@dataclass(frozen=True, slots=True)
class CheckRequest:
    """Self-contained local check request passed to an artifact checker backend.

    Attributes:
        artifact: Immutable artifact record to compile or replay.
        compilation_order: Artifact source files ordered by intra-artifact imports.
        inputs: Verified bindings for all direct prerequisites of ``artifact``.
        ancestors: Verified transitive prerequisite bundles beyond direct ``inputs``,
            ordered topologically and deduplicated by ``Checked.instance``,
            populated lazily when invoking the backend.
    """

    artifact: Artifact
    compilation_order: tuple[Source, ...]
    inputs: tuple[Binding, ...]
    ancestors: tuple[CheckedBundle, ...] = ()


type CompileResult = CheckedBundle | Rejected | Incomplete
type ReplayResult = Checked | Rejected | Incomplete
type Record = CheckedBundle | Rejected


@dataclass(frozen=True, slots=True)
class Dispute:
    """Two conflicting conclusive verdicts observed for the same check key.

    Disputes intentionally retain only the conflicting verdicts (never heavy
    ``Bundle`` payloads) because a disputed key is never replayed or bound
    downstream.

    Attributes:
        first: Previously retained conclusive verdict for the key.
        second: Conflicting conclusive verdict observed on a later check.
    """

    first: Verdict
    second: Verdict


def verdict_of(record: Record) -> Verdict:
    """Returns the conclusive ``Checked`` or ``Rejected`` verdict carried by ``record``."""
    match record:
        case CheckedBundle(checked=checked):
            return checked
        case Rejected():
            return record
        case _:
            assert_never(record)


class ArtifactChecker(Protocol):
    """Backend interface for compiling and kernel-checking a single bound artifact.

    Implementations must return canonical ``Checked`` digests and ``Rejected``
    causes that depend only on the semantic content of ``CheckRequest`` (not on
    context-local ``Ref`` names or temporary workspace paths).
    """

    @property
    def policy_fingerprint(self) -> bytes:
        """Non-empty opaque digest identifying checker, kernel, and policy semantics."""
        ...

    def compile_and_check(self, request: CheckRequest, *, budget: Budget) -> CompileResult:
        """Compiles sources from scratch and verifies the resulting declarations."""
        ...

    def replay(self, request: CheckRequest, bundle: Bundle, *, budget: Budget) -> ReplayResult:
        """Independently re-verifies ``bundle`` against ``request`` without compiling."""
        ...


class CheckStore(Protocol):
    """Storage interface for retaining conclusive check records and disputes.

    Implementations are pure key-value vaults keyed by ``CheckKey``. Active pins
    protect existing entries from eviction until every enclosing ``with`` block
    exits, and pin exit must never charge ``budget`` or raise ``BudgetExceeded``.
    Contradictory commits (``verdict_of(existing) != verdict_of(incoming)``)
    atomically promote the key to a terminal, non-evictable ``Dispute``.
    """

    def pin(
        self, key: CheckKey, *, budget: Budget
    ) -> AbstractContextManager[Record | Dispute | None]:
        """Looks up ``key`` and protects any existing entry from eviction until exit."""
        ...

    def commit(self, key: CheckKey, record: Record, *, budget: Budget) -> Record | Dispute:
        """Atomically stores ``record`` or records a ``Dispute`` on contradiction."""
        ...


__all__ = [
    "ArtifactChecker",
    "Binding",
    "Bundle",
    "CheckKey",
    "CheckRequest",
    "CheckStore",
    "CheckedBundle",
    "CompileResult",
    "Dispute",
    "InputRole",
    "Record",
    "ReplayResult",
    "Verdict",
    "verdict_of",
]
