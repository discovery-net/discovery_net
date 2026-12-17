# Supervised multiprocessing verification pool and strictly read-only cached query views.

from __future__ import annotations

import concurrent.futures
import contextlib
import multiprocessing
import threading
import time
from collections import defaultdict, deque
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from enum import IntEnum, StrEnum
from pathlib import Path
from typing import Final, final

from discovery_net.indexing import KnowledgeGraphIndex
from discovery_net.inspector.sqlite_ledger_reader import SQLiteArtifactLedgerReader
from discovery_net.knowledge_graph import ArtifactRef, Contribution, LeanRole
from discovery_net.node.store.artifact_ledger_store import ArtifactLedgerSnapshot
from discovery_net.verification._cache import (
    DEFAULT_MAX_BLOB_STORE_BYTES,
    PersistentVerificationCache,
)
from discovery_net.verification._certificates import (
    GraphEvaluationState,
    LocalArtifactCertificate,
    LocalStatus,
    compute_lfp_state,
)
from discovery_net.verification._process_limits import (
    DEFAULT_CHECKER_MAX_HEARTBEATS,
    DEFAULT_MAX_ARTIFACT_OLEAN_BYTES,
    DEFAULT_MAX_OLEAN_BYTES,
    DEFAULT_MAX_OUTPUT_BYTES,
    DEFAULT_MAX_PIDS,
    DEFAULT_MAX_TMPFS_BYTES,
    DEFAULT_MEMORY_MAX_BYTES,
    FailureKind,
)
from discovery_net.verification.lean4 import (
    LeanVerifier,
    VerificationResult,
    evaluate_certificates,
)

DEFAULT_FAST_PROBE_TIMEOUT_SECONDS: Final = 5.0
DEFAULT_FAST_PROBE_MEMORY_MAX_BYTES: Final = 1 * 1024 * 1024 * 1024


class VerificationPriority(IntEnum):
    """Scheduling lanes ordered from highest priority (0) to lowest (3)."""

    EXPLICIT = 0
    BUILDING_BLOCK = 1
    FAST_PROBE = 2
    SLOW_LANE = 3


class CachedVerificationStatus(StrEnum):
    """Read-only status served from the local certificate store without running Lean."""

    PENDING = "pending"
    VERIFIED = "verified"
    WELL_FORMED = "well_formed"
    CONDITIONAL = "conditional"
    FAILED = "failed"
    UNVERIFIABLE = "unverifiable"


@dataclass(frozen=True, slots=True, kw_only=True)
class CachedVerificationResult:
    """Non-blocking verification status computed strictly from cached certificates."""

    artifact_ref: ArtifactRef
    status: CachedVerificationStatus
    role: LeanRole | None = None
    declaration: str | None = None
    target: ArtifactRef | None = None
    axioms: tuple[str, ...] = ()
    undischarged_assumptions: tuple[ArtifactRef, ...] = ()
    discharged_assumptions: tuple[ArtifactRef, ...] = ()
    refuted_assumptions: tuple[ArtifactRef, ...] = ()
    inconclusive_candidates: tuple[ArtifactRef, ...] = ()
    reason: str | None = None
    failure_kind: FailureKind | None = None

    @staticmethod
    def from_verification_result(result: VerificationResult) -> CachedVerificationResult:
        return CachedVerificationResult(
            artifact_ref=result.artifact_ref,
            status=CachedVerificationStatus(str(result.status)),
            role=result.role,
            declaration=result.declaration,
            target=result.target,
            axioms=result.axioms,
            undischarged_assumptions=result.undischarged_assumptions,
            discharged_assumptions=result.discharged_assumptions,
            refuted_assumptions=result.refuted_assumptions,
            inconclusive_candidates=result.inconclusive_candidates,
            reason=result.reason,
            failure_kind=result.failure_kind,
        )


@final
class CachedVerificationView:
    """Read-only O(V + E) verification evaluator over SQLite WAL certificates.

    Never constructs `LeanVerifier` and never spawns `lean` subprocesses, making
    it safe to call directly from Inspector HTTP handlers, GraphQL resolvers,
    and `--cached-only` CLI queries.
    """

    __slots__ = ("_cache",)

    def __init__(self, cache: PersistentVerificationCache | Path) -> None:
        self._cache = (
            cache
            if isinstance(cache, PersistentVerificationCache)
            else PersistentVerificationCache(cache)
        )

    def snapshot_certificates(self) -> dict[ArtifactRef, LocalArtifactCertificate]:
        """Read the latest cached per-artifact certificates from SQLite WAL."""
        return self._cache.latest_certificates_by_artifact()

    def status_for(
        self,
        reference: ArtifactRef,
        *,
        certificates: Mapping[ArtifactRef, LocalArtifactCertificate] | None = None,
        state: GraphEvaluationState | None = None,
    ) -> CachedVerificationResult:
        """Resolve `reference` from cached certificates; returns `PENDING` if uncertified."""
        certs = self.snapshot_certificates() if certificates is None else certificates
        if reference not in certs:
            return CachedVerificationResult(
                artifact_ref=reference,
                status=CachedVerificationStatus.PENDING,
                reason="artifact has not been locally certified yet",
            )
        resolved = evaluate_certificates(reference, certs, state=state)
        return CachedVerificationResult.from_verification_result(resolved)

    def statuses_for(
        self,
        references: Sequence[ArtifactRef],
    ) -> dict[ArtifactRef, CachedVerificationResult]:
        """Batch-resolve many references against a single coherent LFP snapshot."""
        certs = self.snapshot_certificates()
        state = compute_lfp_state(certs)
        return {ref: self.status_for(ref, certificates=certs, state=state) for ref in references}


@dataclass(frozen=True, slots=True)
class ScheduledVerificationTask:
    """One unit of single-artifact local verification scheduled for a worker process."""

    artifact_ref: ArtifactRef
    priority: VerificationPriority
    signer_key: str = ""
    block_height: int = 0
    is_fast_probe: bool = False


@final
class FairPriorityScheduler:
    """Priority + per-height/per-signer fair-interleaving queue for background verification."""

    __slots__ = (
        "_buckets",
        "_completed_fast",
        "_completed_full",
        "_in_flight",
        "_lane_bucket_order",
        "_lock",
        "_queued",
    )

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._buckets: dict[
            VerificationPriority, defaultdict[tuple[int, str], deque[ScheduledVerificationTask]]
        ] = {priority: defaultdict(deque) for priority in VerificationPriority}
        self._lane_bucket_order: dict[VerificationPriority, deque[tuple[int, str]]] = {
            priority: deque() for priority in VerificationPriority
        }
        self._queued: dict[ArtifactRef, VerificationPriority] = {}
        self._in_flight: set[ArtifactRef] = set()
        self._completed_fast: set[ArtifactRef] = set()
        self._completed_full: set[ArtifactRef] = set()

    def enqueue(
        self,
        artifact_ref: ArtifactRef,
        *,
        priority: VerificationPriority,
        signer_key: str = "",
        block_height: int = 0,
    ) -> bool:
        """Queue `artifact_ref` if not already completed or queued at equal/higher priority."""
        with self._lock:
            if artifact_ref in self._completed_full:
                return False
            if priority is VerificationPriority.FAST_PROBE and artifact_ref in self._completed_fast:
                return False
            existing = self._queued.get(artifact_ref)
            if existing is not None and existing <= priority:
                return False
            if artifact_ref in self._in_flight and priority > VerificationPriority.EXPLICIT:
                return False

            task = ScheduledVerificationTask(
                artifact_ref=artifact_ref,
                priority=priority,
                signer_key=signer_key,
                block_height=block_height,
                is_fast_probe=(priority is VerificationPriority.FAST_PROBE),
            )
            bucket_key = (block_height, signer_key)
            lane_buckets = self._buckets[priority]
            if not lane_buckets[bucket_key]:
                self._lane_bucket_order[priority].append(bucket_key)
            lane_buckets[bucket_key].append(task)
            self._queued[artifact_ref] = priority
            return True

    def pop_next(self) -> ScheduledVerificationTask | None:
        """Pop the next fair task across priority lanes (P0 -> P1 -> P2a -> P2b)."""
        with self._lock:
            for priority in (
                VerificationPriority.EXPLICIT,
                VerificationPriority.BUILDING_BLOCK,
                VerificationPriority.FAST_PROBE,
                VerificationPriority.SLOW_LANE,
            ):
                order = self._lane_bucket_order[priority]
                buckets = self._buckets[priority]
                while order:
                    bucket_key = order.popleft()
                    bucket = buckets[bucket_key]
                    while bucket:
                        task = bucket.popleft()
                        if task.artifact_ref in self._completed_full:
                            continue
                        if task.is_fast_probe and task.artifact_ref in self._completed_fast:
                            continue
                        if task.artifact_ref in self._in_flight:
                            continue
                        current_prio = self._queued.get(task.artifact_ref)
                        if current_prio is not None and current_prio < priority:
                            # Stale lower-priority duplicate after P0 promotion.
                            continue
                        if bucket:
                            # Round-robin: rotate bucket to back so no signer/height starves others.
                            order.append(bucket_key)
                        else:
                            del buckets[bucket_key]
                        self._queued.pop(task.artifact_ref, None)
                        self._in_flight.add(task.artifact_ref)
                        return task
                    buckets.pop(bucket_key, None)
            return None

    def mark_finished(
        self,
        task: ScheduledVerificationTask,
        *,
        certificate: LocalArtifactCertificate,
    ) -> bool:
        """Mark `task` finished; returns True if demoted from FAST_PROBE to SLOW_LANE."""
        with self._lock:
            self._in_flight.discard(task.artifact_ref)
            if task.is_fast_probe and certificate.failure_kind is FailureKind.TIMEOUT:
                self._completed_fast.add(task.artifact_ref)
                demoted = ScheduledVerificationTask(
                    artifact_ref=task.artifact_ref,
                    priority=VerificationPriority.SLOW_LANE,
                    signer_key=task.signer_key,
                    block_height=task.block_height,
                    is_fast_probe=False,
                )
                bucket_key = (task.block_height, task.signer_key)
                lane_buckets = self._buckets[VerificationPriority.SLOW_LANE]
                if not lane_buckets[bucket_key]:
                    self._lane_bucket_order[VerificationPriority.SLOW_LANE].append(bucket_key)
                lane_buckets[bucket_key].append(demoted)
                self._queued[task.artifact_ref] = VerificationPriority.SLOW_LANE
                return True
            self._completed_full.add(task.artifact_ref)
            return False

    def pending_count(self) -> int:
        with self._lock:
            return len(self._queued) + len(self._in_flight)


@dataclass(frozen=True, slots=True, kw_only=True)
class VerificationWorkerConfig:
    """Picklable configuration passed to spawned worker processes."""

    cache_dir: Path
    ledger_path: Path | None = None
    lean_binary: str = "lean"
    mathlib_root: Path | None = None
    timeout_seconds: float = 60.0
    fast_probe_timeout_seconds: float = DEFAULT_FAST_PROBE_TIMEOUT_SECONDS
    memory_max_bytes: int = DEFAULT_MEMORY_MAX_BYTES
    fast_probe_memory_max_bytes: int = DEFAULT_FAST_PROBE_MEMORY_MAX_BYTES
    max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES
    max_olean_bytes: int = DEFAULT_MAX_OLEAN_BYTES
    max_artifact_olean_bytes: int = DEFAULT_MAX_ARTIFACT_OLEAN_BYTES
    max_tmpfs_bytes: int = DEFAULT_MAX_TMPFS_BYTES
    max_pids: int = DEFAULT_MAX_PIDS
    checker_max_heartbeats: int = DEFAULT_CHECKER_MAX_HEARTBEATS
    max_blob_store_bytes: int = DEFAULT_MAX_BLOB_STORE_BYTES
    cgroup_root: Path | None = None
    allow_unsandboxed: bool = False


def _worker_certify_one(
    config: VerificationWorkerConfig,
    artifact_ref: ArtifactRef,
    is_fast_probe: bool,
    contributions_override: Mapping[ArtifactRef, Contribution] | None,
) -> LocalArtifactCertificate:
    """Top-level picklable worker target executed inside a spawned child process."""
    source: KnowledgeGraphIndex | Mapping[ArtifactRef, Contribution]
    if contributions_override is not None:
        source = contributions_override
    else:
        if config.ledger_path is None:
            raise ValueError("VerificationWorkerConfig.ledger_path is required without override")
        update = SQLiteArtifactLedgerReader(path=config.ledger_path).updates_after(0)
        index = KnowledgeGraphIndex()
        if update.height > 0 or update.entries:
            index.refresh(ArtifactLedgerSnapshot(height=update.height, entries=update.entries))
        source = index

    effective_timeout = (
        min(config.fast_probe_timeout_seconds, config.timeout_seconds)
        if is_fast_probe
        else config.timeout_seconds
    )
    effective_memory = (
        min(config.fast_probe_memory_max_bytes, config.memory_max_bytes)
        if is_fast_probe
        else config.memory_max_bytes
    )

    with LeanVerifier(
        lean_binary=config.lean_binary,
        mathlib_root=config.mathlib_root,
        timeout_seconds=effective_timeout,
        total_timeout_seconds=effective_timeout,
        allow_unsandboxed=config.allow_unsandboxed,
        memory_max_bytes=effective_memory,
        max_output_bytes=config.max_output_bytes,
        max_olean_bytes=config.max_olean_bytes,
        max_artifact_olean_bytes=config.max_artifact_olean_bytes,
        max_tmpfs_bytes=config.max_tmpfs_bytes,
        max_pids=config.max_pids,
        checker_max_heartbeats=config.checker_max_heartbeats,
        cgroup_root=config.cgroup_root,
        cache_dir=config.cache_dir,
        max_blob_store_bytes=config.max_blob_store_bytes,
        fast_probe_timeout_seconds=None,
    ) as verifier:
        return verifier.verify_local(artifact_ref, source)


type WorkerRunner = Callable[
    [VerificationWorkerConfig, ArtifactRef, bool, Mapping[ArtifactRef, Contribution] | None],
    LocalArtifactCertificate,
]


@final
class VerificationWorkerPool:
    """Supervised `spawn` multiprocessing verification pool feeding a read-only cache."""

    __slots__ = (
        "_cache",
        "_config",
        "_contributions_override",
        "_dispatcher_thread",
        "_executor",
        "_in_flight_futures",
        "_max_workers",
        "_runner",
        "_scheduler",
        "_stop_event",
        "_wake_event",
    )

    def __init__(
        self,
        config: VerificationWorkerConfig,
        *,
        max_workers: int = 2,
        contributions_override: Mapping[ArtifactRef, Contribution] | None = None,
        runner: WorkerRunner | None = None,
    ) -> None:
        if isinstance(max_workers, bool) or not isinstance(max_workers, int) or max_workers <= 0:
            raise ValueError("max_workers must be a positive integer")
        self._config = config
        self._max_workers = max_workers
        self._contributions_override = contributions_override
        self._runner: WorkerRunner = _worker_certify_one if runner is None else runner
        self._cache = PersistentVerificationCache(
            config.cache_dir,
            max_blob_store_bytes=config.max_blob_store_bytes,
        )
        self._scheduler = FairPriorityScheduler()
        self._stop_event = threading.Event()
        self._wake_event = threading.Event()
        self._executor: concurrent.futures.Executor | None = None
        self._dispatcher_thread: threading.Thread | None = None
        self._in_flight_futures: dict[
            concurrent.futures.Future[LocalArtifactCertificate],
            ScheduledVerificationTask,
        ] = {}

    @property
    def scheduler(self) -> FairPriorityScheduler:
        return self._scheduler

    def read_view(self) -> CachedVerificationView:
        """Return a strictly read-only cached verification view backed by this pool's cache."""
        return CachedVerificationView(self._cache)

    def start(self) -> None:
        """Start the supervised `spawn` multiprocessing worker pool and dispatcher thread."""
        if self._dispatcher_thread is not None:
            return
        self._stop_event.clear()
        if self._runner is _worker_certify_one:
            mp_ctx = multiprocessing.get_context("spawn")
            self._executor = concurrent.futures.ProcessPoolExecutor(
                max_workers=self._max_workers,
                mp_context=mp_ctx,
            )
        else:
            # Custom injected runner (e.g., deterministic unit test stub).
            self._executor = concurrent.futures.ThreadPoolExecutor(max_workers=self._max_workers)
        self._dispatcher_thread = threading.Thread(
            target=self._dispatch_loop,
            name="discovery-net-verify-dispatcher",
            daemon=True,
        )
        self._dispatcher_thread.start()

    def stop(self, *, wait: bool = True) -> None:
        """Stop dispatching new tasks and shut down worker processes cleanly."""
        self._stop_event.set()
        self._wake_event.set()
        thread = self._dispatcher_thread
        self._dispatcher_thread = None
        if thread is not None and wait:
            thread.join(timeout=10.0)
        executor = self._executor
        self._executor = None
        if executor is not None:
            executor.shutdown(wait=wait, cancel_futures=True)

    def __enter__(self) -> VerificationWorkerPool:
        self.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.stop(wait=True)

    def enqueue_artifact(
        self,
        artifact_ref: ArtifactRef,
        *,
        priority: VerificationPriority,
        signer_key: str = "",
        block_height: int = 0,
    ) -> bool:
        """Enqueue one artifact for background local certification."""
        added = self._scheduler.enqueue(
            artifact_ref,
            priority=priority,
            signer_key=signer_key,
            block_height=block_height,
        )
        if added:
            self._wake_event.set()
        return added

    def request_priority(self, artifact_ref: ArtifactRef) -> bool:
        """Promote `artifact_ref` to P0 explicit priority (e.g., user-inspected node)."""
        return self.enqueue_artifact(
            artifact_ref,
            priority=VerificationPriority.EXPLICIT,
        )

    def enqueue_index(self, index: KnowledgeGraphIndex) -> int:
        """Enqueue Lean contributions in `index` into P1 (building blocks) or P2 (fast probe)."""
        count = 0
        for indexed in index.contributions():
            if not isinstance(indexed.artifact, Contribution) or indexed.artifact.lean is None:
                continue
            role = indexed.artifact.lean.role
            priority = (
                VerificationPriority.BUILDING_BLOCK
                if role in {LeanRole.CONTEXT, LeanRole.STATEMENT}
                else VerificationPriority.FAST_PROBE
            )
            signer = indexed.envelope.signer_public_key.hex()
            if self.enqueue_artifact(
                indexed.artifact_ref,
                priority=priority,
                signer_key=signer,
                block_height=indexed.ledger_entry.height,
            ):
                count += 1
        return count

    def wait_idle(self, *, timeout: float = 60.0) -> bool:
        """Wait until all queued and in-flight verification tasks finish (or timeout)."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self._scheduler.pending_count() == 0 and not self._in_flight_futures:
                return True
            time.sleep(0.02)
        return self._scheduler.pending_count() == 0 and not self._in_flight_futures

    def _dispatch_loop(self) -> None:
        assert self._executor is not None
        while not self._stop_event.is_set():
            self._reap_completed_futures()
            while (
                not self._stop_event.is_set() and len(self._in_flight_futures) < self._max_workers
            ):
                task = self._scheduler.pop_next()
                if task is None:
                    break
                future = self._executor.submit(
                    self._runner,
                    self._config,
                    task.artifact_ref,
                    task.is_fast_probe,
                    self._contributions_override,
                )
                self._in_flight_futures[future] = task

            if self._in_flight_futures:
                done, _ = concurrent.futures.wait(
                    tuple(self._in_flight_futures.keys()),
                    timeout=0.05,
                    return_when=concurrent.futures.FIRST_COMPLETED,
                )
                if done:
                    self._reap_completed_futures()
            else:
                self._wake_event.wait(timeout=0.05)
                self._wake_event.clear()

        self._reap_completed_futures()

    def _reap_completed_futures(self) -> None:
        completed = [fut for fut in self._in_flight_futures if fut.done()]
        for fut in completed:
            task = self._in_flight_futures.pop(fut)
            try:
                cert = fut.result()
            except Exception as error:
                cert = LocalArtifactCertificate(
                    artifact_ref=task.artifact_ref,
                    local_status=LocalStatus.UNVERIFIABLE,
                    reason=f"worker execution error: {error}",
                    failure_kind=FailureKind.OPERATIONAL_ERROR,
                )
            with contextlib.suppress(Exception):
                demoted = self._scheduler.mark_finished(task, certificate=cert)
                if demoted:
                    self._wake_event.set()
