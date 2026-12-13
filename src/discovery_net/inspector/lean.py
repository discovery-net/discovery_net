"""Asynchronous, local Lean judgments over immutable inspector snapshots."""

from __future__ import annotations

import multiprocessing
import signal
from contextlib import suppress
from multiprocessing.connection import Connection
from pickle import PickleError
from threading import Lock, Thread

from discovery_net.indexing import KnowledgeGraphIndex
from discovery_net.inspector.models import InspectorLeanItem, InspectorLeanSnapshot
from discovery_net.knowledge_graph import ArtifactRef, Contribution
from discovery_net.verification import LeanVerifier, VerificationResult, VerificationStatus

type _Source = dict[ArtifactRef, Contribution]


def _reason(result: VerificationResult) -> str | None:
    # Compiler diagnostics can contain paths, source text and arbitrary user output.
    diagnostic = result.reason or ""
    if result.status is VerificationStatus.UNVERIFIABLE:
        if diagnostic.startswith("toolchain mismatch: artifact pins"):
            return "The local Lean version does not match the signed toolchain."
        if diagnostic.startswith("Lean binary '"):
            return "The local Lean executable is unavailable."
        if diagnostic.startswith("no OS sandbox available"):
            return "Local verification requires an OS sandbox."
        if diagnostic.startswith(("Lean process timed out", "overall verification time budget")):
            return "The local check exceeded its time limit."
        return "The local verifier could not complete this check."
    if result.status is VerificationStatus.FAILED:
        if result.artifact_ref in result.refuted_assumptions:
            return "A verified refutation contradicts this formal statement."
        if result.refuted_assumptions:
            return "A verified refutation contradicts a required assumption."
        if (
            diagnostic.startswith("proof '")
            and "type is not definitionally equal to target" in diagnostic
        ):
            return "The proof's type does not match its formal target."
        return "The submitted Lean artifact failed the formal checks."
    return None


def _item(
    reference: ArtifactRef, contribution: Contribution, result: VerificationResult | None = None
) -> InspectorLeanItem:
    spec = contribution.lean
    assert spec is not None
    return InspectorLeanItem(
        artifact_ref=reference,
        role=spec.role,
        toolchain=spec.toolchain,
        entrypoint=spec.entrypoint,
        declaration=spec.declaration,
        target=spec.target,
        dependencies=spec.dependencies,
        assumptions=spec.assumptions,
        status=result.status if result else None,
        axioms=result.axioms if result else (),
        discharged_assumptions=result.discharged_assumptions if result else (),
        undischarged_assumptions=result.undischarged_assumptions if result else (),
        refuted_assumptions=result.refuted_assumptions if result else (),
        reason=_reason(result) if result else None,
    )


def _stop_worker(_signal: int, _frame: object) -> None:
    # Unwind LeanVerifier's process-group and temporary-directory cleanup on SIGTERM.
    raise KeyboardInterrupt


def _verify(source: _Source, channel: Connection) -> None:
    # The verifier uses preexec_fn to set resource limits. Keep it out of the
    # multithreaded HTTP process, and reuse its checker across the whole batch.
    signal.signal(signal.SIGTERM, _stop_worker)
    with suppress(KeyboardInterrupt), channel, LeanVerifier() as verifier:
        for reference in source:
            channel.send(verifier.verify(reference, source))
            if not channel.recv():
                return


class LeanChecks:
    """One active check, with newer evidence superseding pending and stale results."""

    def __init__(self, *, enabled: bool) -> None:
        self._enabled = enabled
        self._lock = Lock()
        self._height = -1
        self._source: _Source = {}
        self._items: dict[ArtifactRef, InspectorLeanItem] = {}
        self._thread: Thread | None = None
        self._closed = False

    def snapshot(self, index: KnowledgeGraphIndex) -> InspectorLeanSnapshot:
        """Called under the service's index lock. The worker never touches the index."""
        with self._lock:
            if self._closed:
                raise ValueError("Lean checks are closed")
            if self._height != index.indexed_height:
                source = {
                    item.artifact_ref: item.artifact
                    for item in index.contributions()
                    if isinstance(item.artifact, Contribution) and item.artifact.lean is not None
                }
                # CIDs are immutable. A later proof or refutation can change even
                # transitive verdicts, but a prose-only block cannot change any.
                if source.keys() != self._source.keys():
                    self._source = source
                    self._items = {ref: _item(ref, artifact) for ref, artifact in source.items()}
                    if self._enabled and source and self._thread is None:
                        worker = Thread(target=self._run, daemon=True)
                        worker.start()
                        self._thread = worker
                self._height = index.indexed_height
            return InspectorLeanSnapshot(
                indexed_height=self._height,
                enabled=self._enabled,
                items=tuple(self._items.values()),
            )

    def close(self) -> None:
        """Cancel pending work and give the sandbox time to release resources."""
        with self._lock:
            self._closed = True
            worker = self._thread
        if worker is not None:
            worker.join(timeout=7)

    def _run(self) -> None:
        while True:
            with self._lock:
                source = self._source
                if self._closed:
                    return
            try:
                self._check_batch(source)
            except (AssertionError, EOFError, OSError, PickleError, RuntimeError, ValueError):
                # A missing or crashed worker must never look like a proof failure.
                with self._lock:
                    if source is self._source:
                        for ref, item in self._items.items():
                            if item.status is None:
                                result = VerificationResult(
                                    artifact_ref=ref, status=VerificationStatus.UNVERIFIABLE
                                )
                                self._items[ref] = _item(ref, source[ref], result)
            with self._lock:
                if source is self._source:
                    self._thread = None
                    return

    def _check_batch(self, source: _Source) -> None:
        context = multiprocessing.get_context("spawn")
        parent, child = context.Pipe()
        process = context.Process(target=_verify, args=(source, child), daemon=True)
        with parent, child:
            process.start()
            child.close()
            try:
                for ref in source:
                    while not parent.poll(0.25):
                        with self._lock:
                            if self._closed:
                                process.terminate()
                                return
                    result = parent.recv()
                    if not isinstance(result, VerificationResult) or result.artifact_ref != ref:
                        raise ValueError("unexpected verifier result")
                    with self._lock:
                        current = not self._closed and source is self._source
                        if current:
                            self._items[ref] = _item(ref, source[ref], result)
                    parent.send(current)
                    if not current:
                        break
            finally:
                parent.close()
                process.join(timeout=6)
                if process.is_alive():
                    process.kill()
                    process.join()
                process.close()
