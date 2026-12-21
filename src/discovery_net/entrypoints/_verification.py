"""Boundary observers, lifecycle wiring, and CLI runner for ``verification``.

Wraps ``ArtifactChecker`` and ``CheckStore`` with zero-pollution boundary
observers (including a P0 ``Dispute`` and conflict ``CRITICAL`` logger), runs
eager toolchain warm-up, and enforces deterministic drain-then-close teardown
under ``allow_unsandboxed=False``.
"""

from __future__ import annotations

import logging
import math
import sys
from contextlib import AbstractContextManager, ExitStack
from dataclasses import dataclass, field
from pathlib import Path
from time import monotonic
from types import TracebackType
from typing import Final, Literal, assert_never

from discovery_net.entrypoints._verification_slice import (
    RootMetadata,
    SliceReady,
    SliceRejected,
    slice_request,
)
from discovery_net.indexing import KnowledgeGraphIndex
from discovery_net.knowledge_graph import ArtifactRef, LeanRole
from discovery_net.verification import (
    AssessmentResult,
    AssessmentStatus,
    Blocked,
    Budget,
    BudgetExceeded,
    Checked,
    Incomplete,
    InvalidRequest,
    LimitExceeded,
    Limits,
    LocalEngine,
    Mode,
    Observation,
    Ref,
    Rejected,
    VerificationOutcome,
    VerificationRequest,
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
from discovery_net.verification.lean import LeanArtifactChecker, LeanCheckerConfig, SandboxConfig
from discovery_net.verification.storage import DiskCheckStore, MemoryCheckStore

_LOGGER: Final = logging.getLogger("discovery_net.entrypoints.verification")
_DEFAULT_CACHE_MAX_BYTES: Final[int] = 1024 * 1024 * 1024
_MIN_TRANSIENT_BYTES: Final[int] = 512 * 1024 * 1024
_TRANSIENT_HEADROOM_BYTES: Final[int] = 64 * 1024 * 1024
_DEFAULT_WORK_LIMIT: Final[int] = 10_000_000
_MIN_CACHE_BUNDLE_MULTIPLIER: Final[int] = 4
_OPERATIONAL_SLICE_REASONS: Final[frozenset[str]] = frozenset(
    {"context_too_large", "slice_timeout"}
)


@dataclass(frozen=True, slots=True)
class VerificationCliOptions:
    """Validated operational options for one CLI verification run."""

    lean_binary: str = "lean"
    mathlib_root: Path | None = None
    timeout_seconds: float = 60.0
    total_timeout_seconds: float = 300.0
    cache_dir: Path | None = None
    mode: Mode = "reuse"
    cache_max_bytes: int = _DEFAULT_CACHE_MAX_BYTES
    cgroup_root: Path | None = None

    def __post_init__(self) -> None:
        for name, value in (
            ("timeout_seconds", self.timeout_seconds),
            ("total_timeout_seconds", self.total_timeout_seconds),
        ):
            if isinstance(value, bool) or not math.isfinite(value) or value <= 0.0:
                raise ValueError(f"{name} must be a finite positive number")
        if isinstance(self.cache_max_bytes, bool) or self.cache_max_bytes <= 0:
            raise ValueError("cache_max_bytes must be a positive int")
        if self.mode == "replay" and self.cache_dir is None:
            raise ValueError("--mode replay requires --cache-dir")


@dataclass(frozen=True, slots=True)
class VerificationCliResult:
    """Structured CLI verification verdict emitted by ``discovery-net verify``."""

    artifact_ref: ArtifactRef
    status: AssessmentStatus
    role: LeanRole | None = None
    declaration: str | None = None
    target: ArtifactRef | None = None
    open_premises: tuple[ArtifactRef, ...] = ()
    conflicts: tuple[ArtifactRef, ...] = ()
    dispute_detected: bool = False
    reason: str | None = None


@dataclass(slots=True)
class _Timings:
    context_build_ms: float = 0.0
    warm_up_ms: float = 0.0
    verify_ms: float = 0.0


@dataclass(frozen=True, slots=True)
class _EngineRunConfig:
    options: VerificationCliOptions
    transient_bytes: int
    remaining_seconds: float
    timings: _Timings


@dataclass(slots=True)
class _ObservationState:
    """Per-run ``VerificationObserver``, counters, and P0 dispute state."""

    root_ref: Ref
    compile_calls: int = 0
    replay_calls: int = 0
    store_pins: int = 0
    store_commits: int = 0
    dispute_detected: bool = False
    root_observation: Observation | None = None
    observations: dict[Ref, Observation] = field(default_factory=dict)
    last_rejected: str | None = None
    last_incomplete: str | None = None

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
        if observation.ref == self.root_ref:
            self.root_observation = observation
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
                self.last_incomplete = "disputed"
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


def build_verification_request(
    root: ArtifactRef,
    index: KnowledgeGraphIndex,
    *,
    deadline_monotonic: float | None = None,
) -> tuple[VerificationRequest, RootMetadata] | VerificationCliResult:
    """Validates ``root`` and builds a deductively sliced ``VerificationRequest``."""
    sliced = slice_request(root, index, deadline_monotonic=deadline_monotonic)
    match sliced:
        case SliceReady(request=request, meta=meta):
            return request, meta
        case SliceRejected(reason=reason, meta=meta):
            status = (
                AssessmentStatus.UNVERIFIABLE
                if reason in _OPERATIONAL_SLICE_REASONS
                else AssessmentStatus.FAILED
            )
            if meta is None:
                return VerificationCliResult(root, status, reason=reason)
            return _error_result(meta, status, reason)
        case _:
            assert_never(sliced)


def _open_store(
    options: VerificationCliOptions, checker_config: LeanCheckerConfig
) -> tuple[CheckStore, DiskCheckStore | None]:
    min_bytes = _MIN_CACHE_BUNDLE_MULTIPLIER * checker_config.max_bundle_bytes
    if options.cache_max_bytes < min_bytes:
        raise ValueError(
            f"cache_max_bytes ({options.cache_max_bytes}) must be >= {min_bytes} "
            "(4x max_bundle_bytes)"
        )
    if options.cache_dir is None:
        return MemoryCheckStore(max_bytes=options.cache_max_bytes), None
    try:
        disk_store = DiskCheckStore(root=options.cache_dir, max_bytes=options.cache_max_bytes)
    except BlockingIOError as err:
        raise BlockingIOError(
            f"verification cache directory is locked by another process: {options.cache_dir}"
        ) from err
    return disk_store, disk_store


def _error_result(
    meta: RootMetadata, status: AssessmentStatus, reason: str, *, dispute: bool = False
) -> VerificationCliResult:
    return VerificationCliResult(
        meta.artifact_ref,
        status,
        meta.role,
        meta.declaration,
        meta.target,
        dispute_detected=dispute,
        reason=reason,
    )


def _warm_up_checker(
    checker: LeanArtifactChecker, startup_budget: Budget, meta: RootMetadata
) -> tuple[float, float] | VerificationCliResult:
    started = monotonic()
    try:
        warm_err = checker.warm_up(budget=startup_budget)
    except BudgetExceeded as exc:
        return _error_result(
            meta, AssessmentStatus.UNVERIFIABLE, f"warm_up:{exc.scope}:{exc.cause}"
        )
    warm_up_ms = (monotonic() - started) * 1000.0
    if warm_err is not None:
        return _error_result(meta, AssessmentStatus.UNVERIFIABLE, warm_err.cause)
    if (remaining := startup_budget.seconds_remaining) <= 0.0:
        return _error_result(meta, AssessmentStatus.UNVERIFIABLE, "warm_up:operation:deadline")
    return warm_up_ms, remaining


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


def _translate_outcome(
    outcome: VerificationOutcome, meta: RootMetadata, state: _ObservationState
) -> VerificationCliResult:
    match outcome:
        case InvalidRequest(cause=cause):
            return _error_result(
                meta, AssessmentStatus.FAILED, cause, dispute=state.dispute_detected
            )
        case LimitExceeded(stage=stage, scope=scope, cause=cause):
            return _error_result(
                meta,
                AssessmentStatus.UNVERIFIABLE,
                f"{stage}:{scope}:{cause}",
                dispute=state.dispute_detected,
            )
        case AssessmentResult(status=status, open_premises=open_premises, conflicts=conflicts):
            _log_conflicts(meta, conflicts)
            return VerificationCliResult(
                meta.artifact_ref,
                status,
                meta.role,
                meta.declaration,
                meta.target,
                tuple(ArtifactRef(ref) for ref in open_premises),
                tuple(ArtifactRef(ref) for ref in conflicts),
                state.dispute_detected,
                _diagnostic_reason(status, state),
            )
        case _:
            assert_never(outcome)


def _run_engine_verify(
    request: VerificationRequest,
    meta: RootMetadata,
    run_cfg: _EngineRunConfig,
    checker: ArtifactChecker,
    store: CheckStore,
) -> VerificationCliResult:
    state = _ObservationState(root_ref=request.root)
    op_limits = Limits(_DEFAULT_WORK_LIMIT, run_cfg.transient_bytes, run_cfg.remaining_seconds)
    attempt_sec = min(run_cfg.options.timeout_seconds, run_cfg.remaining_seconds)
    started = monotonic()
    engine = LocalEngine(
        checker=ObservingArtifactChecker(checker, state),
        store=ObservingCheckStore(store, state),
        limits=op_limits,
        attempt_limits=Limits(_DEFAULT_WORK_LIMIT, run_cfg.transient_bytes, attempt_sec),
        observer=state,
    )
    with engine, engine.operation() as verifier:
        outcome = verifier.verify(request, mode=run_cfg.options.mode)
    t = run_cfg.timings
    t.verify_ms = (monotonic() - started) * 1000.0
    result = _translate_outcome(outcome, meta, state)
    _LOGGER.info(
        "Verified %s -> %s (context_ms=%.1f warm_up_ms=%.1f verify_ms=%.1f "
        "compiles=%d replays=%d pins=%d commits=%d dispute=%s)",
        meta.artifact_ref,
        result.status.value,
        t.context_build_ms,
        t.warm_up_ms,
        t.verify_ms,
        state.compile_calls,
        state.replay_calls,
        state.store_pins,
        state.store_commits,
        result.dispute_detected,
    )
    return result


def verify_ledger_artifact(
    artifact_ref: ArtifactRef, index: KnowledgeGraphIndex, options: VerificationCliOptions
) -> VerificationCliResult:
    """Verifies a committed Lean contribution from ``index`` using ``verification``."""
    t0 = monotonic()
    deadline = t0 + options.total_timeout_seconds
    built = build_verification_request(artifact_ref, index, deadline_monotonic=deadline)
    if isinstance(built, VerificationCliResult):
        return built
    request, meta = built
    after_slice = monotonic()
    context_ms = (after_slice - t0) * 1000.0
    if deadline <= after_slice:
        return _error_result(meta, AssessmentStatus.UNVERIFIABLE, "slice_timeout")
    cfg = LeanCheckerConfig(
        lean_binary=options.lean_binary,
        allow_unsandboxed=False,
        timeout_seconds=options.timeout_seconds,
        mathlib_root=options.mathlib_root,
        sandbox=SandboxConfig(cgroup_root=options.cgroup_root),
    )
    transient = max(_MIN_TRANSIENT_BYTES, 2 * cfg.max_bundle_bytes + _TRANSIENT_HEADROOM_BYTES)
    store, disk_store = _open_store(options, cfg)
    with ExitStack() as stack:
        if disk_store is not None:
            stack.callback(disk_store.close)
        checker = LeanArtifactChecker(cfg)
        stack.callback(checker.close)
        remaining_startup = deadline - monotonic()
        if remaining_startup <= 0.0:
            return _error_result(meta, AssessmentStatus.UNVERIFIABLE, "startup:operation:deadline")
        startup = Budget(Limits(_DEFAULT_WORK_LIMIT, transient, remaining_startup))
        warm = _warm_up_checker(checker, startup, meta)
        if isinstance(warm, VerificationCliResult):
            return warm
        warm_ms, remaining = warm
        run_cfg = _EngineRunConfig(options, transient, remaining, _Timings(context_ms, warm_ms))
        return _run_engine_verify(request, meta, run_cfg, checker, store)
