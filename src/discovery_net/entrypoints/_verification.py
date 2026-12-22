"""Sandboxed Lean verification for committed artifacts and local drafts.

Pass a committed reference or an unsigned contribution to
``verify_ledger_artifact``. Both use the supplied index for referenced
contributions and leave it unchanged. A standalone proof can use an empty
index. Results use the same status and diagnostics for both commands.
"""

from __future__ import annotations

import logging
import math
import os
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path
from time import monotonic
from typing import Final, assert_never

from discovery_net.entrypoints._verification_observers import (
    ObservingArtifactChecker as ObservingArtifactChecker,
)
from discovery_net.entrypoints._verification_observers import (
    ObservingCheckStore as ObservingCheckStore,
)
from discovery_net.entrypoints._verification_observers import (
    _diagnostic_reason,
    _log_conflicts,
    _ObservationState,
)
from discovery_net.entrypoints._verification_slice import (
    RootMetadata,
    SliceReady,
    VerificationRoot,
    slice_request,
    verification_ref,
)
from discovery_net.indexing import KnowledgeGraphIndex
from discovery_net.knowledge_graph import ArtifactRef, LeanRole
from discovery_net.verification import (
    AssessmentResult,
    AssessmentStatus,
    Budget,
    BudgetExceeded,
    InvalidRequest,
    LimitExceeded,
    Limits,
    LocalEngine,
    Mode,
    VerificationOutcome,
    VerificationRequest,
)
from discovery_net.verification.checking.backends import ArtifactChecker, CheckStore
from discovery_net.verification.lean import LeanArtifactChecker, LeanCheckerConfig, SandboxConfig
from discovery_net.verification.storage import DiskCheckStore, MemoryCheckStore

_LOGGER: Final = logging.getLogger("discovery_net.entrypoints.verification")
_DEFAULT_CACHE_MAX_BYTES: Final[int] = 1024 * 1024 * 1024
_MIN_TRANSIENT_BYTES: Final[int] = Limits.default().transient_bytes
_TRANSIENT_HEADROOM_BYTES: Final[int] = 64 * 1024 * 1024
_MIN_CACHE_BUNDLE_MULTIPLIER: Final[int] = 4


def _checker_cache_dir() -> Path | None:
    """Returns the per-user checker location without creating any directories."""
    base = Path(os.environ.get("XDG_CACHE_HOME", ""))
    try:
        if not base.is_absolute():
            base = Path.home() / ".cache"
        # POSIX environment variables may contain bytes the checker config cannot encode.
        str(base).encode("utf-8")
    except (RuntimeError, KeyError, UnicodeEncodeError):
        return None
    return base / "discovery-net" / "checker" if base.is_absolute() else None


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
    use_checker_cache: bool = True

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
    """Structured CLI verdict for a committed contribution or local draft.

    Attributes:
        artifact_ref: The committed CID or the local label ``draft`` for an unsigned proof.
    """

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


def build_verification_request(
    root: VerificationRoot,
    index: KnowledgeGraphIndex,
    *,
    deadline_monotonic: float | None = None,
) -> tuple[VerificationRequest, RootMetadata] | VerificationCliResult:
    """Builds a verification request using only the relevant part of the graph.

    Raises:
        ValueError: A draft references a missing or incompatible contribution.
    """
    sliced = slice_request(root, index, deadline_monotonic=deadline_monotonic)
    if isinstance(sliced, SliceReady):
        return sliced.request, sliced.meta
    match sliced.kind:
        case "operational":
            status = AssessmentStatus.UNVERIFIABLE
        case "invalid":
            status = AssessmentStatus.FAILED
        case _:
            assert_never(sliced.kind)
    if sliced.meta is None:
        return VerificationCliResult(
            artifact_ref=verification_ref(root), status=status, reason=sliced.reason
        )
    return _error_result(sliced.meta, status, sliced.reason)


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
        artifact_ref=meta.artifact_ref,
        status=status,
        role=meta.role,
        declaration=meta.declaration,
        target=meta.target,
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
                artifact_ref=meta.artifact_ref,
                status=status,
                role=meta.role,
                declaration=meta.declaration,
                target=meta.target,
                open_premises=tuple(ArtifactRef(ref) for ref in open_premises),
                conflicts=tuple(ArtifactRef(ref) for ref in conflicts),
                dispute_detected=state.dispute_detected,
                reason=_diagnostic_reason(status, state),
            )
        case _:
            assert_never(outcome)


def _log_run_summary(
    meta: RootMetadata,
    result: VerificationCliResult,
    timings: _Timings,
    state: _ObservationState,
) -> None:
    _LOGGER.info(
        "Verified %s -> %s (context_ms=%.1f warm_up_ms=%.1f verify_ms=%.1f "
        "compiles=%d replays=%d pins=%d commits=%d dispute=%s)",
        meta.artifact_ref,
        result.status.value,
        timings.context_build_ms,
        timings.warm_up_ms,
        timings.verify_ms,
        state.compile_calls,
        state.replay_calls,
        state.store_pins,
        state.store_commits,
        result.dispute_detected,
    )


def _run_engine_verify(
    request: VerificationRequest,
    meta: RootMetadata,
    run_cfg: _EngineRunConfig,
    checker: ArtifactChecker,
    store: CheckStore,
) -> VerificationCliResult:
    state = _ObservationState(root_ref=request.root)
    op_limits = Limits.default(
        transient_bytes=run_cfg.transient_bytes, seconds=run_cfg.remaining_seconds
    )
    attempt_limits = Limits.default(
        transient_bytes=run_cfg.transient_bytes,
        seconds=min(run_cfg.options.timeout_seconds, run_cfg.remaining_seconds),
    )
    started = monotonic()
    engine = LocalEngine(
        checker=ObservingArtifactChecker(checker, state),
        store=ObservingCheckStore(store, state),
        limits=op_limits,
        attempt_limits=attempt_limits,
        observer=state,
    )
    with engine, engine.operation() as verifier:
        outcome = verifier.verify(request, mode=run_cfg.options.mode)
    timings = run_cfg.timings
    timings.verify_ms = (monotonic() - started) * 1000.0
    result = _translate_outcome(outcome, meta, state)
    _log_run_summary(meta, result, timings, state)
    return result


def verify_ledger_artifact(
    artifact_ref: VerificationRoot, index: KnowledgeGraphIndex, options: VerificationCliOptions
) -> VerificationCliResult:
    """Verifies a committed or unsigned Lean contribution against ``index``."""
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
        checker_cache_dir=_checker_cache_dir() if options.use_checker_cache else None,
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
        startup = Budget(Limits.default(transient_bytes=transient, seconds=remaining_startup))
        warm = _warm_up_checker(checker, startup, meta)
        if isinstance(warm, VerificationCliResult):
            return warm
        warm_ms, remaining = warm
        run_cfg = _EngineRunConfig(options, transient, remaining, _Timings(context_ms, warm_ms))
        return _run_engine_verify(request, meta, run_cfg, checker, store)
