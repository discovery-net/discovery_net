"""Check relevance separately from the order of bounded acquisition."""

from discovery_net.verification_v2 import Ref, Route
from discovery_net.verification_v2.api import Engine, RunOptions, VerificationReport
from discovery_net.verification_v2.assessment.model import Purpose, Question
from discovery_net.verification_v2.evaluation import Fact, evaluate
from discovery_net.verification_v2.evidence import Rejected
from discovery_net.verification_v2.resources import Budget, Limits
from discovery_net.verification_v2.scheduling import Scheduler

from .v2_integration._synthetic import (
    A,
    B,
    C,
    P,
    R,
    S,
    SyntheticExecution,
    import_proof,
    request,
    witness,
)


def test_one_slot_checks_the_witness_and_its_required_statement_together() -> None:
    both = witness("Both", B, A, C)
    rows = (A, B, both, R)  # C is missing.
    execution = SyntheticExecution(*rows)
    run = RunOptions(max_candidates=1, hints=(A.ref, B.ref))
    result = Engine(execution).verify(request(both, *rows), run=run)

    assert execution.calls == [A.ref, R.ref]
    assert isinstance(result, VerificationReport)
    assert result.assessment.refuted == (A.ref,)
    assert result.assessment.status == "failed" and result.conclusion_settled


def test_redundant_proof_is_still_a_required_input_of_the_challenge() -> None:
    duplicate = witness("Duplicate", B)
    blocked = import_proof(witness("Blocked", B, C, negative=True), duplicate)
    rows = (B, S, duplicate, blocked)
    execution = SyntheticExecution(*rows)
    execution.failures[duplicate.ref] = Rejected("wrong_target")
    result = Engine(execution).verify_route(
        request(B, *rows), Route(S.ref), run=RunOptions(max_candidates=2)
    )

    assert execution.calls == [B.ref, S.ref, duplicate.ref]
    assert isinstance(result, VerificationReport)
    assert result.assessment.status == "verified" and result.within_context_complete
    assert result.route and result.route.outcome == "closed"


def test_defeated_citation_finishes_checking_its_other_endpoint() -> None:
    deny = witness("DenyB", B, negative=True)
    rows = (A, B, P, R, deny)
    execution = SyntheticExecution(*rows)
    result = Engine(execution).verify_route(request(P, *rows), Route(P.ref))

    assert execution.calls[-2:] == [R.ref, deny.ref]
    assert isinstance(result, VerificationReport)
    assert result.route and result.route.outcome == "failed" and result.route.complete
    assert {row.statement for row in result.route.blockers} == {A.ref, B.ref}
    assert result.stop_reason == "settled"


def test_ordinary_and_selected_uses_survive_deduplication() -> None:
    deny = witness("Deny", B, negative=True)
    graph = {row.ref: row.artifact for row in (B, S, deny)}
    facts = {B.ref: Fact("accepted", instance=b"B")}
    result = evaluate(B.ref, graph, facts, route=Route(S.ref))

    assert len(result.outstanding) == 2
    uses = {q.witness: q.purposes for q in result.outstanding}
    assert uses[S.ref] & Purpose.SELECTED_ROOT
    assert uses[S.ref] & Purpose.UNRESOLVED_SUPPORT
    assert uses[deny.ref] & Purpose.DECISIVE_CHALLENGE
    assert uses[deny.ref] & Purpose.EXPLANATION


def test_hints_only_break_ties_within_the_next_goal_at_equal_priority() -> None:
    a1, a2, b1, b2 = map(Ref, ("a1", "a2", "b1", "b2"))
    support = Purpose.UNRESOLVED_SUPPORT
    challenge = Question(a1, A.ref, Purpose.DECISIVE_CHALLENGE | Purpose.EXPLANATION)
    other = Question(a2, A.ref, support)
    right = (Question(b1, B.ref, support), Question(b2, B.ref, support))
    budget = Budget(Limits(), stage="search")
    scheduler = Scheduler(hints=(a2, b2), max_candidates=3, meter=budget)

    assert scheduler.select((other, *right, challenge)) == (a1,)
    assert scheduler.select((other, *right)) == (b2,)
    assert scheduler.select((right[0], other)) == (a2,)
    assert scheduler.select((right[0],)) is None
