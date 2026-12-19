"""Check relevance separately from the order of bounded acquisition."""

from discovery_net.verification_v2 import Ref, Route
from discovery_net.verification_v2.api import Engine, RunOptions, VerificationReport
from discovery_net.verification_v2.assessment.model import Purpose, Question
from discovery_net.verification_v2.evaluation import Fact, evaluate
from discovery_net.verification_v2.evidence import Rejected
from discovery_net.verification_v2.resources import Budget, Limits
from discovery_net.verification_v2.scheduling import Batch, Scheduler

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

    assert scheduler.select((other, *right, challenge)) == Batch((a1,), "probe")
    assert scheduler.select((other, *right)) == Batch((b2,), "probe")
    assert scheduler.select((right[0], other)) == Batch((a2,), "probe")
    assert scheduler.select((right[0],)) == "candidate_limit"


def test_later_hint_after_repeated_hints_still_precedes_unhinted_witness() -> None:
    earlier = Ref("earlier")
    hints = (earlier, earlier, earlier, S.ref)
    scheduler = Scheduler(hints=hints, max_candidates=1, meter=Budget(Limits(), stage="search"))
    rows = tuple(Question(ref, B.ref, Purpose.UNRESOLVED_SUPPORT) for ref in (P.ref, S.ref))
    assert scheduler.select(rows) == Batch((S.ref,), "probe")


def test_new_challenge_chain_cannot_overtake_an_existing_alternative() -> None:
    scheduler = Scheduler(hints=(), max_candidates=3, meter=Budget(Limits(), stage="search"))
    first = Question(P.ref, B.ref, Purpose.UNRESOLVED_SUPPORT)
    other = Question(S.ref, B.ref, Purpose.UNRESOLVED_SUPPORT)
    challenge = Question(R.ref, A.ref, Purpose.DECISIVE_CHALLENGE)
    assert scheduler.select((other, first)) == Batch((P.ref,), "probe")
    assert scheduler.select((challenge, other)) == Batch((S.ref,), "probe")
    assert scheduler.select((challenge,)) == Batch((R.ref,), "probe")


def test_probe_window_reserves_one_full_attempt_for_a_still_live_candidate() -> None:
    scheduler = Scheduler(hints=(), max_candidates=32, meter=Budget(Limits(), stage="search"))
    rows = tuple(Question(Ref(f"p{i:02}"), A.ref, Purpose.UNRESOLVED_SUPPORT) for i in range(24))
    limited = rows[0]
    assert scheduler.select(rows) == Batch((limited.witness,), "probe")
    scheduler.defer(limited.witness)
    for i in range(1, 16):
        assert scheduler.select((limited, *rows[i:])) == Batch((rows[i].witness,), "probe")
    assert scheduler.select((limited, *rows[16:])) == Batch((limited.witness,), "full")
    assert scheduler.select((limited,)) == "incomplete"
    assert scheduler.select(()) == "settled"


def test_deferred_work_must_still_be_live_and_cannot_starve_a_second_probe() -> None:
    first = Question(P.ref, B.ref, Purpose.UNRESOLVED_SUPPORT)
    other = Question(S.ref, B.ref, Purpose.UNRESOLVED_SUPPORT)
    scheduler = Scheduler(hints=(), max_candidates=2, meter=Budget(Limits(), stage="search"))
    assert scheduler.select((first, other)) == Batch((P.ref,), "probe")
    scheduler.defer(P.ref)
    assert scheduler.select((first, other)) == Batch((S.ref,), "probe")
    assert scheduler.select(()) == "settled"
    assert scheduler.select((first,)) == "candidate_limit"


def test_earlier_rejections_do_not_force_an_immediate_retry_of_the_first_slow_probe() -> None:
    scheduler = Scheduler(hints=(), max_candidates=3, meter=Budget(Limits(), stage="search"))
    rejected, slow, fast = (
        Question(ref, B.ref, Purpose.UNRESOLVED_SUPPORT) for ref in (Ref("Bad"), P.ref, S.ref)
    )
    assert scheduler.select((rejected, slow, fast)) == Batch((rejected.witness,), "probe")
    assert scheduler.select((slow, fast)) == Batch((P.ref,), "probe")
    scheduler.defer(P.ref)
    assert scheduler.select((slow, fast)) == Batch((S.ref,), "probe")


def test_metadata_yields_to_runnable_jobs_and_shares_one_turn_when_all_blocked() -> None:
    scheduler = Scheduler(hints=(), max_candidates=2, meter=Budget(Limits(), stage="search"))
    named = Question(R.ref, A.ref, Purpose.SELECTED_ROOT)
    rows = tuple(Question(ref, B.ref, Purpose.UNRESOLVED_SUPPORT) for ref in (S.ref, P.ref))
    blocked = frozenset((R.ref, P.ref))
    assert scheduler.select((*rows, named), blocked=blocked) == Batch((R.ref,), "named")
    assert scheduler.select(rows, blocked=blocked) == Batch((S.ref,), "probe")
    extra = Question(R.ref, A.ref, Purpose.EXPLANATION)
    assert scheduler.select((extra, rows[1]), blocked=blocked) == Batch((P.ref, R.ref), "metadata")
    assert scheduler.select(rows[:1]) == "candidate_limit"
