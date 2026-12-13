"""Local verification stays optional, asynchronous and bound to the current signed ledger."""

import time
from multiprocessing.connection import Connection
from threading import Event

import pytest

from discovery_net.inspector import InspectorService, lean
from discovery_net.inspector.lean_seed import lean_demo_service, lean_demo_snapshot
from discovery_net.inspector.models import InspectorContribution, InspectorLeanSnapshot
from discovery_net.inspector.seed import SeedNodeObservationSource, _seed_node, seed_ledger_snapshot
from discovery_net.inspector.sources import ArtifactLedgerUpdate
from discovery_net.knowledge_graph import ArtifactRef, Contribution
from discovery_net.verification import VerificationResult, VerificationStatus


def test_signed_contract_and_files_have_no_implied_verdict() -> None:
    service = lean_demo_service()
    data = service.lean_snapshot()
    assert not data.enabled
    assert data.indexed_height == service.knowledge_graph().indexed_height
    assert all(item.status is None for item in data.items)
    rows = {item.declaration: item for item in data.items}
    assert rows["onePair"].target == rows["productEven"].artifact_ref
    assert rows["fiveSquared"].assumptions == (rows["squareEven"].artifact_ref,)
    assert set(rows["evenSum"].assumptions) == {
        rows["productEven"].artifact_ref,
        rows["doubleEven"].artifact_ref,
    }
    item = rows["onePair"]
    detail = service.contribution(ArtifactRef(item.artifact_ref))
    assert detail is not None and detail.files[0].path == item.entrypoint
    assert "theorem onePair" in detail.files[0].content
    assert InspectorContribution.model_validate_json(detail.model_dump_json()) == detail
    assert '"files"' not in service.feed_page().model_dump_json()
    assert "theorem onePair" not in data.model_dump_json()
    assert InspectorLeanSnapshot.model_validate_json(data.model_dump_json()) == data


def _completed(service: InspectorService) -> InspectorLeanSnapshot:
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        data = service.lean_snapshot()
        if data.items and all(item.status is not None for item in data.items):
            return data
        time.sleep(0.02)
    raise AssertionError("Lean worker never completed")


def test_missing_lean_is_unverifiable_and_diagnostics_are_private(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Exercise the real child process without requiring Lean or a local sandbox.
    monkeypatch.setenv("PATH", "")
    service = lean_demo_service(verify_lean=True)
    try:
        pending = service.lean_snapshot()
        assert pending.enabled and all(item.status is None for item in pending.items)
        checked = _completed(service)
        assert all(item.status is VerificationStatus.UNVERIFIABLE for item in checked.items)
        assert all(
            item.reason == "The local Lean executable is unavailable." for item in checked.items
        )
        assert service.lean_snapshot() == checked
    finally:
        service.close()


class _Reader:
    def __init__(self) -> None:
        self.ledger = lean_demo_snapshot()
        self.height = seed_ledger_snapshot().height + 1

    def updates_after(self, height: int) -> ArtifactLedgerUpdate:
        return ArtifactLedgerUpdate(
            height=self.height,
            entries=tuple(e for e in self.ledger.entries if height < e.height <= self.height),
        )


def _worker(source: dict[ArtifactRef, Contribution], channel: Connection) -> None:
    with channel:
        for ref in source:
            channel.send(
                VerificationResult(
                    artifact_ref=ref,
                    status=VerificationStatus.VERIFIED
                    if len(source) == 1
                    else VerificationStatus.FAILED,
                    reason="compiler message /home/private",
                )
            )
            if not channel.recv():
                return


def test_late_result_cannot_overwrite_newer_evidence(monkeypatch: pytest.MonkeyPatch) -> None:
    reader = _Reader()
    service = InspectorService(
        node_source=SeedNodeObservationSource(observation=_seed_node(reader.ledger.height)),
        ledger_reader=reader,
        verify_lean=True,
    )
    # Hold each worker separately so no timing assumption enters the stale-result assertions.
    first, release_first, second, release_second = Event(), Event(), Event(), Event()
    original = lean.LeanChecks._check_batch
    calls = []

    def gated(checks: lean.LeanChecks, source: dict[ArtifactRef, Contribution]) -> None:
        calls.append(len(source))
        entered, release = (first, release_first) if len(source) == 1 else (second, release_second)
        entered.set()
        if not release.wait(10):
            raise RuntimeError("test synchronization failure")
        original(checks, source)

    monkeypatch.setattr(lean, "_verify", _worker)
    monkeypatch.setattr(lean.LeanChecks, "_check_batch", gated)
    try:
        assert len(service.lean_snapshot().items) == 1
        assert first.wait(5)
        reader.height = reader.ledger.height
        pending = service.lean_snapshot()
        assert len(pending.items) > 1
        assert service.knowledge_graph().indexed_height == pending.indexed_height
        release_first.set()
        assert second.wait(10)
        assert service.lean_snapshot() == pending
        release_second.set()
        checked = _completed(service)
        assert all(item.status is VerificationStatus.FAILED for item in checked.items)
        assert "/home/private" not in checked.model_dump_json()
        reader.height += 1
        assert service.lean_snapshot().items == checked.items
        assert calls == [1, len(checked.items)]
    finally:
        release_first.set()
        release_second.set()
        service.close()


def test_unavailable_worker_fails_closed_and_does_not_retry_on_each_poll(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    attempts = 0

    def broken(checks: lean.LeanChecks, source: dict[ArtifactRef, Contribution]) -> None:
        nonlocal attempts
        attempts += 1
        raise OSError("user path /private/example")

    monkeypatch.setattr(lean.LeanChecks, "_check_batch", broken)
    service = lean_demo_service(verify_lean=True)
    try:
        checked = _completed(service)
        assert all(item.status is VerificationStatus.UNVERIFIABLE for item in checked.items)
        assert "/private/example" not in checked.model_dump_json()
        assert service.lean_snapshot() == checked
        assert attempts == 1
    finally:
        service.close()
