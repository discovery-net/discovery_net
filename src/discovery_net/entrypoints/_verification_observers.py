"""Boundary observers, diagnostic reason resolution, and P0 dispute logging for CLI verification."""

from __future__ import annotations

import logging
import sys
from contextlib import AbstractContextManager
from dataclasses import dataclass, field
from types import TracebackType
from typing import Final, Literal, assert_never

from discovery_net.entrypoints._verification_slice import RootMetadata
from discovery_net.verification import (
    AssessmentStatus,
    Blocked,
    Budget,
    Checked,
    Incomplete,
    Observation,
    Ref,
    Rejected,
)
from discovery_net.verification.checking.backends import (
    ArtifactChecker,
    Bundle,
    CheckedBundle,
    CheckKey,
    CheckRequest,
    CheckStore,
    CompileResult,
    Dispute,
    Record,
    ReplayResult,
)

_LOGGER: Final = logging.getLogger("discovery_net.entrypoints.verification")


@dataclass(slots=True)
class _ObservationState:
    """Per-run ``VerificationObserver``, counters, and P0 dispute state."""

    root_ref: Ref
    compile_calls: int = 0
    replay_calls: int = 0
    store_pins: int = 0
    store_commits: int = 0
    dispute_detected: bool = False
    observations: dict[Ref, Observation] = field(default_factory=dict)
    last_rejected: str | None = None
    last_incomplete: str | None = None

    @property
    def root_observation(self) -> Observation | None:
        return self.observations.get(self.root_ref)

    def resolve_cause(self, obs: Observation) -> str:
        cur, seen = obs, set[Ref]()
        while isinstance(cur.result, Blocked):
            if cur.ref in seen or (nxt := self.observations.get(cur.result.blocker)) is None:
                return cur.result.cause
            seen.add(cur.ref)
            cur = nxt
        if isinstance(cur.result, Rejected | Incomplete):
            return cur.result.cause
        return obs.result.cause if isinstance(obs.result, Blocked) else "checked"

    def on_observation(self, observation: Observation, /) -> None:
        self.observations[observation.ref] = observation
        match observation.result:
            case Checked():
                return
            case Rejected(cause=cause):
                self.last_rejected = cause
            case Blocked(cause="rejected_prerequisite"):
                self.last_rejected = self.resolve_cause(observation)
            case Blocked():
                self.last_incomplete = self.resolve_cause(observation)
            case Incomplete(cause=cause):
                if cause == "disputed":
                    self.dispute_detected = True
                self.last_incomplete = cause
            case _:
                assert_never(observation.result)

    def observe_store_entry(
        self, key: CheckKey, entry: Record | Dispute | None, *, source: Literal["pin", "commit"]
    ) -> None:
        match entry:
            case Dispute(first=first, second=second):
                self.dispute_detected = True
                hex_key = key.hex()
                _LOGGER.critical(
                    "CheckStore dispute detected during %s for key %s: first=%r second=%r",
                    source,
                    hex_key,
                    first,
                    second,
                    extra={"event": "check_store_dispute", "source": source, "check_key": hex_key},
                )
            case CheckedBundle() | Rejected() | None:
                return
            case _:
                assert_never(entry)


class _ObservingPin(AbstractContextManager[Record | Dispute | None]):
    """Context manager wrapper observing pinned records and P0 disputes on entry."""

    __slots__ = ("_inner", "_key", "_state")

    def __init__(
        self,
        inner: AbstractContextManager[Record | Dispute | None],
        key: CheckKey,
        state: _ObservationState,
    ) -> None:
        self._inner, self._key, self._state = inner, key, state

    def __enter__(self) -> Record | Dispute | None:
        entry = self._inner.__enter__()
        try:
            self._state.observe_store_entry(self._key, entry, source="pin")
        except BaseException:
            self._inner.__exit__(*sys.exc_info())
            raise
        return entry

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> bool | None:
        return self._inner.__exit__(exc_type, exc_val, exc_tb)


class ObservingArtifactChecker:
    """Zero-pollution ``ArtifactChecker`` wrapper counting compile and replay calls."""

    __slots__ = ("_inner", "_state")

    def __init__(self, inner: ArtifactChecker, state: _ObservationState) -> None:
        self._inner, self._state = inner, state

    @property
    def policy_fingerprint(self) -> bytes:
        return self._inner.policy_fingerprint

    def compile_and_check(self, request: CheckRequest, *, budget: Budget) -> CompileResult:
        self._state.compile_calls += 1
        return self._inner.compile_and_check(request, budget=budget)

    def replay(self, request: CheckRequest, bundle: Bundle, *, budget: Budget) -> ReplayResult:
        self._state.replay_calls += 1
        return self._inner.replay(request, bundle, budget=budget)


class ObservingCheckStore:
    """Zero-pollution ``CheckStore`` observer intercepting every ``Dispute``."""

    __slots__ = ("_inner", "_state")

    def __init__(self, inner: CheckStore, state: _ObservationState) -> None:
        self._inner, self._state = inner, state

    def pin(
        self, key: CheckKey, *, budget: Budget
    ) -> AbstractContextManager[Record | Dispute | None]:
        self._state.store_pins += 1
        return _ObservingPin(self._inner.pin(key, budget=budget), key, self._state)

    def commit(self, key: CheckKey, record: Record, *, budget: Budget) -> Record | Dispute:
        self._state.store_commits += 1
        result = self._inner.commit(key, record, budget=budget)
        self._state.observe_store_entry(key, result, source="commit")
        return result


def _failed_reason(state: _ObservationState) -> str:
    root_obs = state.root_observation
    if root_obs is None:
        return state.last_rejected or "failed"
    match root_obs.result:
        case Rejected(cause=cause):
            return cause
        case Blocked(cause="rejected_prerequisite"):
            return state.resolve_cause(root_obs)
        case Checked() | Incomplete() | Blocked():
            return "refuted"
        case _:
            assert_never(root_obs.result)


def _diagnostic_reason(status: AssessmentStatus, state: _ObservationState) -> str | None:
    if status is AssessmentStatus.FAILED:
        return _failed_reason(state)
    if status is not AssessmentStatus.UNVERIFIABLE:
        return None
    root_obs = state.root_observation
    if root_obs is not None and isinstance(root_obs.result, Incomplete | Blocked):
        return state.resolve_cause(root_obs)
    if state.last_incomplete is not None:
        return state.last_incomplete
    return "disputed" if state.dispute_detected else "incomplete"


def _log_conflicts(meta: RootMetadata, conflicts: tuple[Ref, ...]) -> None:
    if not conflicts:
        return
    _LOGGER.critical(
        "Conflicting grounded proof and refutation detected for %s: conflicts=%s",
        meta.artifact_ref,
        conflicts,
        extra={
            "event": "verification_conflicts",
            "artifact_ref": meta.artifact_ref,
            "conflicts": conflicts,
        },
    )
