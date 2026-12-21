"""Boundary observers, lifecycle wiring, and CLI runner for ``verification_v2``.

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
from dataclasses import dataclass
from pathlib import Path
from time import monotonic
from types import TracebackType
from typing import Final, Literal, assert_never

from discovery_net.entrypoints._verification_slice import RootMetadata, slice_request
from discovery_net.indexing import KnowledgeGraphIndex
from discovery_net.knowledge_graph import ArtifactRef, LeanRole
from discovery_net.verification_v2 import (
    AssessmentResult,
    AssessmentStatus,
    InvalidRequest,
    LimitExceeded,
    Limits,
    LocalEngine,
    Mode,
    Ref,
    VerificationOutcome,
    VerificationRequest,
)
from discovery_net.verification_v2.budget import Budget, BudgetExceeded
from discovery_net.verification_v2.checking.backends import (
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
from discovery_net.verification_v2.lean import LeanArtifactChecker, LeanCheckerConfig
from discovery_net.verification_v2.models import Checked, Incomplete, Rejected
from discovery_net.verification_v2.storage import DiskCheckStore, MemoryCheckStore

_LOGGER: Final = logging.getLogger("discovery_net.entrypoints.verification")
_DEFAULT_CACHE_MAX_BYTES: Final[int] = 1024 * 1024 * 1024
_MIN_TRANSIENT_BYTES: Final[int] = 512 * 1024 * 1024
_TRANSIENT_HEADROOM_BYTES: Final[int] = 64 * 1024 * 1024
_DEFAULT_WORK_LIMIT: Final[int] = 10_000_000
_MIN_CACHE_BUNDLE_MULTIPLIER: Final[int] = 4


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

    def __post_init__(self) -> None:
        for name, value in (
            ("timeout_seconds", self.timeout_seconds),
            ("total_timeout_seconds", self.total_timeout_seconds),
        ):
            if isinstance(value, bool) or not math.isfinite(value) or value <= 0.0:
                raise ValueError(f"{name} must be a finite positive number")
        if isinstance(self.cache_max_bytes, bool) or self.cache_max_bytes <= 0:
            raise ValueError("cache_max_bytes must be a positive int")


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
    """Per-run counters, sanitized diagnostic causes, and P0 dispute flag."""

    root_ref: Ref
    compile_calls: int = 0
    replay_calls: int = 0
    store_pins: int = 0
    store_commits: int = 0
    dispute_detected: bool = False
    root_checked: bool = False
    root_rejected: str | None = None
    last_rejected: str | None = None
    root_incomplete: str | None = None
    last_incomplete: str | None = None

    def observe_check(self, ref: Ref, result: CompileResult | ReplayResult) -> None:
        match result:
            case CheckedBundle() | Checked():
                if ref == self.root_ref:
                    self.root_checked = True
            case Rejected(cause=cause):
                self.last_rejected = cause
                if ref == self.root_ref:
                    self.root_rejected = cause
            case Incomplete(cause=cause):
                self.last_incomplete = cause
                if ref == self.root_ref:
                    self.root_incomplete = cause
            case _:
                assert_never(result)

    def observe_store_entry(
        self,
        key: CheckKey,
        entry: Record | Dispute | None,
        *,
        source: Literal["pin", "commit"],
    ) -> None:
        match entry:
            case Dispute(first=first, second=second):
                self.dispute_detected = True
                self.last_incomplete = "disputed"
                _LOGGER.critical(
                    "CheckStore dispute detected during %s for key %s: first=%r second=%r",
                    source,
                    key.hex(),
                    first,
                    second,
                    extra={
                        "event": "check_store_dispute",
                        "source": source,
                        "check_key": key.hex(),
                    },
                )
            case Rejected(cause=cause):
                self.last_rejected = cause
            case CheckedBundle() | None:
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
    """Zero-pollution ``ArtifactChecker`` observer tracking calls and sanitized causes."""

    __slots__ = ("_inner", "_state")

    def __init__(self, inner: ArtifactChecker, state: _ObservationState) -> None:
        self._inner, self._state = inner, state

    @property
    def policy_fingerprint(self) -> bytes:
        return self._inner.policy_fingerprint

    def compile_and_check(self, request: CheckRequest, *, budget: Budget) -> CompileResult:
        self._state.compile_calls += 1
        result = self._inner.compile_and_check(request, budget=budget)
        self._state.observe_check(request.artifact.ref, result)
        return result

    def replay(self, request: CheckRequest, bundle: Bundle, *, budget: Budget) -> ReplayResult:
        self._state.replay_calls += 1
        result = self._inner.replay(request, bundle, budget=budget)
        self._state.observe_check(request.artifact.ref, result)
        return result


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
    root: ArtifactRef, index: KnowledgeGraphIndex
) -> tuple[VerificationRequest, RootMetadata] | VerificationCliResult:
    """Validates ``root`` and builds a deductively sliced ``VerificationRequest``."""
    sliced = slice_request(root, index)
    if isinstance(sliced[0], VerificationRequest):
        assert sliced[1] is not None
        return sliced[0], sliced[1]
    reason, meta = sliced
    if meta is None:
        return VerificationCliResult(root, AssessmentStatus.FAILED, reason=reason)
    return VerificationCliResult(
        root, AssessmentStatus.FAILED, meta.role, meta.declaration, meta.target, reason=reason
    )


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


def _unverifiable(
    meta: RootMetadata, reason: str, *, dispute: bool = False
) -> VerificationCliResult:
    return VerificationCliResult(
        meta.artifact_ref,
        AssessmentStatus.UNVERIFIABLE,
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
        return _unverifiable(meta, f"warm_up:{exc.scope}:{exc.cause}")
    warm_up_ms = (monotonic() - started) * 1000.0
    if warm_err is not None:
        return _unverifiable(meta, warm_err.cause)
    remaining = startup_budget.seconds_remaining
    if remaining <= 0.0:
        return _unverifiable(meta, "warm_up:operation:deadline")
    return warm_up_ms, remaining


def _diagnostic_reason(status: AssessmentStatus, state: _ObservationState) -> str | None:
    if status is AssessmentStatus.FAILED:
        if state.root_rejected is not None:
            return state.root_rejected
        return "refuted" if state.root_checked else (state.last_rejected or "failed")
    if status is AssessmentStatus.UNVERIFIABLE:
        if state.root_incomplete is not None:
            return state.root_incomplete
        if state.last_incomplete is not None:
            return state.last_incomplete
        return "disputed" if state.dispute_detected else "incomplete"
    return None


def _log_conflicts(meta: RootMetadata, conflicts: tuple[Ref, ...]) -> None:
    if not conflicts:
        return
    extra = {
        "event": "verification_conflicts",
        "artifact_ref": meta.artifact_ref,
        "conflicts": conflicts,
    }
    _LOGGER.critical(
        "Conflicting grounded proof and refutation detected for %s: conflicts=%s",
        meta.artifact_ref,
        conflicts,
        extra=extra,
    )


def _translate_outcome(
    outcome: VerificationOutcome, meta: RootMetadata, state: _ObservationState
) -> VerificationCliResult:
    match outcome:
        case InvalidRequest(cause=cause):
            return VerificationCliResult(
                meta.artifact_ref,
                AssessmentStatus.FAILED,
                meta.role,
                meta.declaration,
                meta.target,
                dispute_detected=state.dispute_detected,
                reason=cause,
            )
        case LimitExceeded(stage=stage, scope=scope, cause=cause):
            return _unverifiable(meta, f"{stage}:{scope}:{cause}", dispute=state.dispute_detected)
        case AssessmentResult(status=status, open_premises=open_premises, conflicts=conflicts):
            _log_conflicts(meta, conflicts)
            return VerificationCliResult(
                meta.artifact_ref,
                status,
                meta.role,
                meta.declaration,
                meta.target,
                open_premises=tuple(ArtifactRef(ref) for ref in open_premises),
                conflicts=tuple(ArtifactRef(ref) for ref in conflicts),
                dispute_detected=state.dispute_detected,
                reason=_diagnostic_reason(status, state),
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
    attempt_limits = Limits(_DEFAULT_WORK_LIMIT, run_cfg.transient_bytes, attempt_sec)
    engine = LocalEngine(
        checker=ObservingArtifactChecker(checker, state),
        store=ObservingCheckStore(store, state),
        limits=op_limits,
        attempt_limits=attempt_limits,
    )
    started = monotonic()
    try:
        with engine.operation() as verifier:
            outcome = verifier.verify(request, mode=run_cfg.options.mode)
    finally:
        engine.close()
    run_cfg.timings.verify_ms = (monotonic() - started) * 1000.0
    result = _translate_outcome(outcome, meta, state)
    _LOGGER.info(
        "Verified %s -> %s (context_ms=%.1f warm_up_ms=%.1f verify_ms=%.1f "
        "compiles=%d replays=%d pins=%d commits=%d dispute=%s)",
        meta.artifact_ref,
        result.status.value,
        run_cfg.timings.context_build_ms,
        run_cfg.timings.warm_up_ms,
        run_cfg.timings.verify_ms,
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
    """Verifies a committed Lean contribution from ``index`` using ``verification_v2``."""
    t0 = monotonic()
    built = build_verification_request(artifact_ref, index)
    if isinstance(built, VerificationCliResult):
        return built
    request, meta = built
    context_ms = (monotonic() - t0) * 1000.0
    cfg = LeanCheckerConfig(
        lean_binary=options.lean_binary,
        allow_unsandboxed=False,
        timeout_seconds=options.timeout_seconds,
        mathlib_root=options.mathlib_root,
    )
    transient = max(_MIN_TRANSIENT_BYTES, 2 * cfg.max_bundle_bytes + _TRANSIENT_HEADROOM_BYTES)
    store, disk_store = _open_store(options, cfg)
    with ExitStack() as stack:
        if disk_store is not None:
            stack.callback(disk_store.close)
        checker = LeanArtifactChecker(cfg)
        stack.callback(checker.close)
        startup = Budget(Limits(_DEFAULT_WORK_LIMIT, transient, options.total_timeout_seconds))
        warm = _warm_up_checker(checker, startup, meta)
        if isinstance(warm, VerificationCliResult):
            return warm
        warm_ms, remaining = warm
        run_cfg = _EngineRunConfig(options, transient, remaining, _Timings(context_ms, warm_ms))
        return _run_engine_verify(request, meta, run_cfg, checker, store)
