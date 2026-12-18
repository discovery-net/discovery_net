"""The sole policy for local reuse, independent replay and fresh source reproduction."""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass, field

from discovery_net.knowledge_graph import ArtifactRef

from .artifacts import validate_integrity
from .compiler import compile_sources
from .execution import Run, remaining
from .model import Certificate, FailureKind, Incomplete, Rejected
from .plan import Job
from .replay import Accepted, imports_for, replay
from .toolchain import Toolchain


class Store:
    """One verifier's private immutable outputs, bounded between requests by bytes."""

    def __init__(self, capacity: int):
        self._capacity = capacity
        self._bytes = 0
        self._entries: OrderedDict[str, Accepted] = OrderedDict()

    def find(self, job: Job) -> Accepted | None:
        cached = self._entries.get(job.build)
        if cached:
            self._entries.move_to_end(job.build)
        return cached

    def remember(self, item: Accepted) -> None:
        key = item.bundle.build
        if previous := self._entries.pop(key, None):
            self._bytes -= previous.size
        self._bytes += item.size
        self._entries[key] = item
        while self._bytes > self._capacity:
            self._bytes -= self._entries.popitem(last=False)[1].size


@dataclass(slots=True)
class Resolver:
    """Current-call bindings are reconstructed from a validated, ordered plan."""

    toolchain: Toolchain
    run: Run
    store: Store
    _accepted: dict[ArtifactRef, Accepted] = field(default_factory=dict, init=False)

    _bytes: int = field(default=0, init=False)

    def __call__(self, job: Job) -> Certificate:
        remaining(self.run.deadline)
        cached = self.store.find(job)
        if cached and cached.certificate.identity == job.identity:
            self.run.counts.certificate_hits += 1
            accepted = cached
        else:
            self.toolchain.probe(self.run)
            accepted = self._restore_or_build(job, cached)
            self.store.remember(accepted)
        # The call retains outputs for later imports even after LRU eviction.
        if self._bytes + accepted.size > self.run.limits.memory_max_bytes:
            raise Incomplete("active bundles exceed memory budget", FailureKind.CLOSURE_LIMIT)
        self._bytes += accepted.size
        self._accepted[job.ref] = accepted
        return accepted.certificate

    def _restore_or_build(self, job: Job, cached: Accepted | None) -> Accepted:
        if cached:
            try:
                checked = validate_integrity(job, cached.bundle, self.run.limits, self.run.counts)
            except Rejected:
                pass  # Discard damaged cached bytes. Fresh failures propagate.
            else:
                return replay(checked, self._accepted, self.toolchain, self.run)
        return self.compile_and_verify(job)

    def compile_and_verify(self, job: Job) -> Accepted:
        """Explicit source reproduction always builds, validates and replays."""
        lean, _ = self.toolchain.pinned
        bundle = compile_sources(job, imports_for(job, self._accepted), lean, self.run)
        checked = validate_integrity(job, bundle, self.run.limits, self.run.counts)
        return replay(checked, self._accepted, self.toolchain, self.run)
