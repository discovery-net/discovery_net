"""Experimental composition, policy binding and admission diagnostics."""

from contextlib import AbstractContextManager, nullcontext
from dataclasses import replace
from unittest.mock import patch

import pytest

from discovery_net.verification_v2 import LimitExceeded
from discovery_net.verification_v2.api import Engine, Outcome, RunOptions, VerificationReport
from discovery_net.verification_v2.evidence import Accepted, Discrepancy, Rejected
from discovery_net.verification_v2.policy import Installation, Policy
from discovery_net.verification_v2.resources import (
    AdmissionBusy,
    AdmissionDomain,
    AdmissionUnavailable,
    Limits,
)
from discovery_net.verification_v2.storage import MemoryStore

from .v2_integration._synthetic import B, S, SyntheticExecution, request


class _DiscardStore:
    """Return every observation ephemerally."""

    def pin_baseline(self) -> AbstractContextManager[None]:
        return nullcontext()

    def lookup(self, key: bytes) -> None:
        assert len(key) == 32
        return None

    def quarantine(
        self, key: bytes, result: Accepted | Rejected
    ) -> Discrepancy[Accepted | Rejected]:
        raise AssertionError(f"no prior observation for {key.hex()} to compare with {result!r}")

    def insert(self, key: bytes, result: Accepted | Rejected) -> None:
        pass

    def clear(self) -> None:
        pass


def _report(outcome: Outcome) -> VerificationReport:
    assert isinstance(outcome, VerificationReport)
    return outcome


def test_two_store_implementations_preserve_graph_membership_and_results() -> None:
    graph = request(B, B, S)
    smaller = request(B, B)
    memory = Engine(SyntheticExecution(B, S), _store=MemoryStore[Accepted | Rejected](2))
    ephemeral = Engine(SyntheticExecution(B, S), _store=_DiscardStore())
    assert _report(memory.verify(graph)).assessment.status == "verified"
    assert _report(ephemeral.verify(graph)).assessment.status == "verified"

    for query, status in ((graph, "verified"), (smaller, "well_formed")):
        warm, fresh = _report(memory.verify(query)), _report(ephemeral.verify(query))
        assert warm.assessment.status == status
        assert warm.diagnostics.work_used <= fresh.diagnostics.work_used
        assert warm.local.reused and not fresh.local.reused
        assert (
            replace(
                warm,
                local=replace(warm.local, reused=False),
                observations=tuple(
                    (ref, replace(observation, reused=False))
                    for ref, observation in warm.observations
                ),
                diagnostics=fresh.diagnostics,
            )
            == fresh
        )
    assert tuple(ref for ref, _ in warm.observations) == (B.ref,)


def test_effective_limits_and_inference_are_bound_to_the_report() -> None:
    initial = Limits(work=10_000, transient_bytes=1024**2, seconds=120)
    policy = Policy(limits=initial, max_candidates=6)
    execution = SyntheticExecution(B)
    engine = Engine(execution, policy=policy)
    outer = RunOptions(limits=Limits(work=9_000, seconds=None), max_candidates=3)
    inner = RunOptions(limits=Limits(work=20_000, seconds=60), max_candidates=5)
    expected = Policy(limits=replace(initial, work=9_000, seconds=60), max_candidates=3)

    with engine.operation(run=outer) as op:
        op.charge(100)
        result = _report(op.verify(request(B, B), run=inner))
    assert result.assurance == "experimental"
    assert result.policy_digest == expected.digest != policy.digest
    assert result.diagnostics.effective_limits == expected.limits
    assert result.diagnostics.max_candidates == 3
    assert 0 < result.diagnostics.work_used < 100
    with pytest.raises(ValueError, match="assurance"):
        Policy(assurance="production")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="inference"):
        Policy(inference="unknown")  # type: ignore[arg-type]


def test_installation_selects_the_pin_and_binds_local_evidence() -> None:
    installation = Installation(toolchain="fixture")
    row = replace(B, artifact=replace(B.artifact, toolchain=installation.toolchain))
    execution = SyntheticExecution(row)
    engine = Engine(execution, policy=Policy(installation=installation))
    unavailable = _report(engine.verify(request(B, B)))
    assert unavailable.local.cause == "installation_unavailable"
    assert not execution.calls

    first = _report(engine.verify(request(row, row)))
    changed = replace(installation, fingerprint=b"\x01" * 32)
    other = Engine(execution, policy=Policy(installation=changed))
    second = _report(other.verify(request(row, row)))
    assert first.assessment == second.assessment
    assert first.local.instance and second.local.instance
    assert first.local.instance != second.local.instance
    assert first.policy_digest != second.policy_digest


def test_pre_check_admission_and_cancellation_have_distinct_outcomes() -> None:
    execution = SyntheticExecution(B)
    domain = AdmissionDomain()
    engine = Engine(execution, domain=domain)
    query = request(B, B)
    with domain.admit():
        assert engine.verify(query) == LimitExceeded("admission_busy", "work")
        with pytest.raises(AdmissionBusy), engine.operation():
            pytest.fail("busy operation yielded a scope")
    with patch.object(domain, "admit", side_effect=AdmissionUnavailable("domain quarantined")):
        assert engine.verify(query) == LimitExceeded("admission", "sandbox_unavailable")
        with pytest.raises(AdmissionUnavailable), engine.operation():
            pytest.fail("quarantined domain yielded a scope")
    cancelled = engine.verify(query, run=RunOptions(cancelled=lambda: True))
    assert isinstance(cancelled, LimitExceeded) and cancelled.cause == "cancelled"
    assert not execution.calls
