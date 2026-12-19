"""Resolve one planned artifact using an isolated, trusted test double.

This port models local observations only. It has no access to discovery, durable
certificates, Lean bundles or production assurance. One resolver belongs to one
executor with fixed semantics for its lifetime.
"""

import re
from collections.abc import Iterator, Mapping
from contextlib import AbstractContextManager, nullcontext
from dataclasses import dataclass, replace
from typing import Literal, Protocol, TypeGuard

from .contracts import Artifact, Ref
from .identity import artifact_digest, digest_record
from .policy import Installation
from .resources import Budget

type Mode = Literal["reuse", "rebuild", "rebuild_closure", "replay"]
type _Role = Literal["dependency", "assumption", "target"]


@dataclass(frozen=True, slots=True)
class CheckedBinding:
    ref: Ref
    instance: bytes
    role: _Role
    checked_type: bytes


@dataclass(frozen=True, slots=True)
class LocalObservation:
    """Only an accepted result supplies an instance for a downstream input."""

    status: Literal["accepted", "rejected", "incomplete", "unattempted"]
    cause: str | None = None
    instance: bytes | None = None
    checked_type: bytes | None = None
    reused: bool = False
    subject: Ref | None = None
    culprit: Ref | None = None


@dataclass(frozen=True, slots=True)
class Accepted:
    """Synthetic digests of the checked type and complete semantic result."""

    checked_type: bytes
    semantic_result: bytes


@dataclass(frozen=True, slots=True)
class Rejected:
    cause: str


@dataclass(frozen=True, slots=True)
class Incomplete:
    cause: str


@dataclass(frozen=True, slots=True)
class Discrepancy[T]:
    first: T
    second: T


type _Conclusive = Accepted | Rejected
type _Stored = _Conclusive | Discrepancy[_Conclusive]


class Execution(Protocol):
    """Trusted test port with fixed semantics for one resolver's lifetime.

    A conclusive answer must depend only on the supplied canonical artifact
    and bound parents. Report operational uncertainty as Incomplete. Charge
    work through the given budget and let BudgetExceeded propagate.
    """

    def check(
        self, artifact: Artifact, inputs: tuple[CheckedBinding, ...], budget: Budget, /
    ) -> Accepted | Rejected | Incomplete: ...


class EvidenceStore(Protocol):
    """An engine-owned store accessed only under exclusive admission."""

    def pin_baseline(self) -> AbstractContextManager[None]:
        """Protect the currently retained records against eviction until exit."""
        ...

    def lookup(self, key: bytes) -> _Stored | None: ...

    def quarantine(self, key: bytes, result: _Conclusive) -> Discrepancy[_Conclusive]: ...

    def insert(self, key: bytes, result: _Conclusive) -> None: ...

    def clear(self) -> None: ...


def _digest(value: bytes | None) -> TypeGuard[bytes]:
    return type(value) is bytes and len(value) == 32


def _validated(result: Accepted | Rejected | Incomplete) -> Accepted | Rejected | Incomplete:
    # Retain only immutable scalars from a well-formed result, never the executor's record.
    if type(result) is Accepted:
        if _digest(result.checked_type) and _digest(result.semantic_result):
            return Accepted(result.checked_type, result.semantic_result)
    elif type(result) is Rejected or type(result) is Incomplete:
        cause = result.cause
        if type(cause) is str and re.fullmatch("[a-z][a-z0-9_]{0,63}", cause):
            return Rejected(cause) if type(result) is Rejected else Incomplete(cause)
    return Incomplete("invalid_outcome")


def _canonical(artifact: Artifact) -> Artifact:
    # The execution port must see the same input for every permutation sharing a key.
    return replace(
        artifact,
        sources=tuple(sorted(artifact.sources, key=lambda source: source.path)),
        dependencies=tuple(sorted(artifact.dependencies)),
        assumptions=tuple(sorted(artifact.assumptions)),
    )


def _parents(artifact: Artifact) -> Iterator[tuple[_Role, Ref]]:
    for ref in artifact.dependencies:
        yield "dependency", ref
    for ref in artifact.assumptions:
        yield "assumption", ref
    if artifact.target is not None:
        yield "target", artifact.target


def _inputs(
    artifact: Artifact, observations: Mapping[Ref, LocalObservation]
) -> tuple[CheckedBinding, ...] | Incomplete:
    bindings = []
    for role, ref in _parents(artifact):
        parent = observations.get(ref)
        if parent is None or parent.status != "accepted":
            return Incomplete("missing_input")
        if (
            parent.subject != ref
            or not _digest(parent.instance)
            or not _digest(parent.checked_type)
        ):
            return Incomplete("binding_mismatch")
        bindings.append(CheckedBinding(ref, parent.instance, role, parent.checked_type))
    return tuple(bindings)


def _input_digest(
    artifact: Artifact,
    inputs: tuple[CheckedBinding, ...],
    budget: Budget,
    *,
    installation: Installation,
) -> bytes:
    return digest_record(
        "test-input",
        {
            "ref": artifact.ref,
            "artifact": artifact_digest(artifact, budget).hex(),
            "installation": installation.fingerprint.hex(),
            "parents": [(i.role, i.ref, i.instance.hex(), i.checked_type.hex()) for i in inputs],
        },
    )


def _observation(
    ref: Ref,
    key: bytes,
    result: _Stored | Incomplete,
    *,
    reused: bool,
) -> LocalObservation:
    if isinstance(result, Discrepancy):
        return LocalObservation("incomplete", "discrepancy", reused=reused, subject=ref)
    if isinstance(result, Incomplete):
        return LocalObservation("incomplete", result.cause, subject=ref)
    if isinstance(result, Rejected):
        return LocalObservation("rejected", result.cause, reused=reused, subject=ref)
    instance = digest_record(
        "test-instance",
        {
            "input": key.hex(),
            "checked_type": result.checked_type.hex(),
            "semantic_result": result.semantic_result.hex(),
        },
    )
    return LocalObservation(
        "accepted", instance=instance, checked_type=result.checked_type, reused=reused, subject=ref
    )


class EvidenceResolver:
    """Resolve only members of the current validated plan, under exclusive admission.

    The coordinator passes the same per-call observation map in dependency order
    and never replaces an accepted parent. Thus each direct instance binds its
    entire lineage, without copying a transitive closure into every cache entry.
    """

    def __init__(
        self, execution: Execution, store: EvidenceStore, *, installation: Installation
    ) -> None:
        self._execution = execution
        self._store = store
        self._installation = installation

    def pin_baseline(self, mode: Mode, *, budget: Budget) -> AbstractContextManager[None]:
        """Retain prior results while a forced call resolves its prerequisites."""
        if mode in ("rebuild", "rebuild_closure"):
            budget.charge()
            return self._store.pin_baseline()
        return nullcontext()

    def resolve(
        self,
        artifact: Artifact,
        observations: Mapping[Ref, LocalObservation],
        *,
        budget: Budget,
        mode: Mode = "reuse",
        force: bool = False,
    ) -> LocalObservation:
        count = (
            len(artifact.dependencies)
            + len(artifact.assumptions)
            + int(artifact.target is not None)
        )
        budget.charge(1 + count)
        if artifact.toolchain != self._installation.toolchain:
            return LocalObservation("incomplete", "installation_unavailable", subject=artifact.ref)
        with budget.reserve(32 * 1024 + 512 * count):
            artifact = _canonical(artifact)
            inputs = _inputs(artifact, observations)
            if isinstance(inputs, Incomplete):
                return LocalObservation("incomplete", inputs.cause, subject=artifact.ref)
            if mode == "replay":
                # This experimental store has observations only, with no replayable bytes.
                return LocalObservation("incomplete", "missing_bundle", subject=artifact.ref)
            key = _input_digest(artifact, inputs, budget, installation=self._installation)
            budget.charge()
            known = self._store.lookup(key)
            if known is not None and (mode == "reuse" or not force):
                return _observation(artifact.ref, key, known, reused=True)
            budget.charge()
            raw = self._execution.check(artifact, inputs, budget)
            try:
                result = _validated(raw)
            except AttributeError:
                # An uninitialized slots record can have the right type and missing fields.
                result = Incomplete("invalid_outcome")
            resolved = self._reconcile(key, known, result, budget)
            return _observation(artifact.ref, key, resolved, reused=False)

    def _reconcile(
        self,
        key: bytes,
        known: _Stored | None,
        result: Accepted | Rejected | Incomplete,
        budget: Budget,
    ) -> _Stored | Incomplete:
        # A completed contradiction withdraws trust even if the caller just
        # cancelled. Only a live operation can make new evidence reusable.
        if (
            isinstance(known, (Accepted, Rejected))
            and not isinstance(result, Incomplete)
            and known != result
        ):
            known = self._store.quarantine(key, result)
        budget.check()
        if isinstance(known, Discrepancy):
            return known
        if known is None and not isinstance(result, Incomplete):
            self._store.insert(key, result)
        return result

    def clear(self) -> None:
        self._store.clear()
