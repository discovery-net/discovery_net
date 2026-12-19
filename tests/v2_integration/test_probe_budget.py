"""End-to-end candidate budgets with an exact clock and no real sleeps."""

import pytest

from discovery_net.verification_v2 import Artifact, Ref, Route, resources
from discovery_net.verification_v2.api import Engine, RunOptions, VerificationReport
from discovery_net.verification_v2.evidence import Accepted, CheckedBinding, Incomplete, Rejected
from discovery_net.verification_v2.resources import Budget, Limits

from ._synthetic import B, Example, S, SyntheticExecution, import_proof, request, witness


class TimedExecution(SyntheticExecution):
    """Stop work at the earliest enclosing deadline, even inside a prerequisite."""

    def __init__(self, *rows: Example, durations: dict[Ref, int]) -> None:
        super().__init__(*rows)
        self.now = 0.0
        self.starts: list[tuple[Ref, float, float]] = []
        self.durations = durations

    def check(
        self,
        artifact: Artifact,
        inputs: tuple[CheckedBinding, ...],
        budget: Budget,
    ) -> Accepted | Rejected | Incomplete:
        self.starts.append((artifact.ref, self.now, budget.seconds_remaining))
        self.now += min(self.durations.get(artifact.ref, 0), budget.seconds_remaining)
        budget.check()
        return super().check(artifact, inputs, budget)


def test_slow_prerequisites_share_one_probe_and_a_later_witness_runs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    first = witness("First", None)
    second = import_proof(witness("Second", None), first)
    slow = import_proof(witness("Slow", B), second)
    rows = (B, first, second, slow, S)
    durations = {first.ref: 3, second.ref: 3, slow.ref: 3, S.ref: 1}
    execution = TimedExecution(*rows, durations=durations)
    monkeypatch.setattr(resources, "monotonic", lambda: execution.now)
    engine = Engine(execution, limits=Limits(seconds=9))
    options = RunOptions(hints=(slow.ref,), max_candidates=2)
    result = engine.verify(request(B, *rows), run=options)
    assert isinstance(result, VerificationReport)
    assert result.assessment.status == "verified" and result.within_context_complete
    assert execution.starts == [(B.ref, 0, 9), (first.ref, 0, 5), (second.ref, 3, 2), (S.ref, 5, 4)]
    assert result.diagnostics.limited_probes == (slow.ref,)
    assert set(dict(result.observations)) == {B.ref, first.ref, S.ref}


@pytest.mark.parametrize("reject", [False, True])
def test_still_relevant_probe_gets_one_full_attempt(
    monkeypatch: pytest.MonkeyPatch, reject: bool
) -> None:
    helper = witness("Helper", None)
    slow = import_proof(S, helper)
    rows = (B, helper, slow)
    execution = TimedExecution(*rows, durations={helper.ref: 2, slow.ref: 6})
    monkeypatch.setattr(resources, "monotonic", lambda: execution.now)
    if reject:
        execution.failures[slow.ref] = Rejected("type_mismatch")
    result = Engine(execution, limits=Limits(seconds=20)).verify(request(B, *rows))
    assert isinstance(result, VerificationReport)
    assert result.assessment.status == ("well_formed" if reject else "verified")
    assert result.within_context_complete
    assert execution.starts == [(B.ref, 0, 20), (helper.ref, 0, 5), (S.ref, 2, 3), (S.ref, 5, 15)]
    assert result.diagnostics.limited_probes == (S.ref,)


def test_expired_call_is_never_treated_as_a_retryable_probe(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    execution = TimedExecution(B, S, durations={S.ref: 6})
    monkeypatch.setattr(resources, "monotonic", lambda: execution.now)
    result = Engine(execution, limits=Limits(seconds=4)).verify(request(B, B, S))
    assert isinstance(result, VerificationReport)
    assert result.stop_reason == "deadline"
    assert not result.diagnostics.limited_probes
    assert not result.conclusion_settled
    assert execution.starts == [(B.ref, 0, 4), (S.ref, 0, 4)]


def test_limited_search_can_be_followed_by_explicit_route(monkeypatch: pytest.MonkeyPatch) -> None:
    execution = TimedExecution(B, S, durations={S.ref: 6})
    monkeypatch.setattr(resources, "monotonic", lambda: execution.now)
    engine = Engine(execution, limits=Limits(seconds=20))
    with engine.operation() as op:
        graph = request(B, B, S)
        limited = op.verify(graph, run=RunOptions(max_candidates=1))
        assert isinstance(limited, VerificationReport)
        assert limited.stop_reason == "candidate_limit"
        assert not limited.conclusion_settled and not limited.within_context_complete
        assert limited.diagnostics.limited_probes == (S.ref,)
        cited = op.verify_route(graph, Route(S.ref), run=RunOptions(max_candidates=0))
        assert isinstance(cited, VerificationReport)
        assert cited.route and cited.route.complete and cited.route.outcome == "closed"
        assert not cited.diagnostics.limited_probes
    assert execution.starts == [(B.ref, 0, 20), (S.ref, 0, 5), (S.ref, 5, 15)]


def test_shared_missing_input_does_not_consume_the_candidate_cap() -> None:
    absent = witness("Absent", None)
    broken = import_proof(witness("Broken", None), absent)
    blocked = tuple(
        import_proof(witness(f"Blocked{i}", B, negative=True), broken) for i in range(260)
    )
    valid = witness("Z", B, negative=True)
    rows = (B, S, broken, *blocked, valid)
    execution = SyntheticExecution(*rows)
    result = Engine(execution).verify_route(
        request(B, *rows), Route(S.ref), run=RunOptions(max_candidates=1)
    )
    assert isinstance(result, VerificationReport)
    assert result.assessment.status == "failed"
    assert result.conflicts and result.conflicts[0].negative == (valid.ref,)
    assert result.conclusion_settled
    assert execution.calls == [B.ref, S.ref, valid.ref]


def test_a_shared_timed_out_job_cannot_take_the_next_probe(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    helper = witness("Slow", None)
    first = import_proof(witness("First", B), helper)
    second = import_proof(witness("Second", B), helper)
    rows = (B, first, second, helper, S)
    execution = TimedExecution(*rows, durations={helper.ref: 6, S.ref: 1})
    monkeypatch.setattr(resources, "monotonic", lambda: execution.now)
    options = RunOptions(hints=(first.ref, second.ref), max_candidates=2)
    result = Engine(execution, limits=Limits(seconds=9)).verify(request(B, *rows), run=options)
    assert isinstance(result, VerificationReport)
    assert result.assessment.status == "verified" and result.within_context_complete
    assert result.diagnostics.limited_probes == (first.ref,)
    assert execution.starts == [(B.ref, 0, 9), (helper.ref, 0, 5), (S.ref, 5, 4)]
