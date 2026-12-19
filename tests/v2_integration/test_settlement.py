"""Regressions for evidence order, independent settlement and explanation coverage."""

import pytest

from discovery_net.verification_v2 import Kind, Route
from discovery_net.verification_v2.api import Engine, Outcome, RunOptions, VerificationReport
from discovery_net.verification_v2.evidence import Incomplete, Rejected

from ._synthetic import (
    A,
    B,
    C,
    P,
    Q,
    R,
    S,
    SyntheticExecution,
    example,
    import_proof,
    request,
    witness,
)


def _report(result: Outcome) -> VerificationReport:
    assert isinstance(result, VerificationReport), result
    return result


@pytest.mark.parametrize("indirect", [False, True], ids=["direct", "through-import"])
def test_rejected_input_supersedes_missing_input_in_either_hint_order(indirect: bool) -> None:
    # Both attacks need Bad. Only Blocked also needs the absent C.
    bad = witness("Bad", None)
    helper = import_proof(witness("Helper", None), bad)
    blocked = import_proof(witness("Blocked", B, C, negative=True), helper if indirect else bad)
    other = import_proof(witness("Other", B, negative=True), bad)
    rows = (B, S, bad, helper, blocked, other)
    query = request(B, *rows)
    results = []
    for first in (blocked, other):
        execution = SyntheticExecution(*rows)
        execution.failures[bad.ref] = Rejected("broken")
        run = RunOptions(hints=(first.ref,))
        results.append(_report(Engine(execution).verify_route(query, Route(S.ref), run=run)))
        assert execution.calls == [B.ref, S.ref, bad.ref]

    assert results[0].assessment == results[1].assessment
    assert results[0].route == results[1].route
    for result in results:
        assert result.assessment.status == "verified"
        assert result.route and result.route.outcome == "closed" and result.route.complete
        assert result.within_context_complete and not result.obligations
        assert dict(result.rejected_inputs)[blocked.ref] == bad.ref


@pytest.mark.parametrize("cite", [False, True], ids=["ordinary", "citation"])
def test_missing_premise_cannot_hide_an_independent_defeat(cite: bool) -> None:
    both = witness("Both", B, A, C)
    rows = (A, B, both, R)
    execution = SyntheticExecution(*rows)
    engine = Engine(execution)
    query = request(both, *rows)
    result = _report(engine.verify_route(query, Route(both.ref)) if cite else engine.verify(query))

    assert result.local.cause == "missing_input" and result.local.culprit == C.ref
    assert both.ref not in execution.calls and R.ref in execution.calls
    assert result.assessment.status == "failed" and result.conclusion_settled
    assert result.assessment.refuted == (A.ref,)
    assert not result.within_context_complete
    if cite:
        assert result.route and result.route.outcome == "failed"
        assert result.route.completeness.outcome_settled
        assert not result.route.complete and result.route.unexamined == (both.ref,)


def test_missing_premise_cannot_hide_an_internal_module_cycle() -> None:
    loop = example(
        "Loop",
        Kind.REFUTATION,
        "Loop.lean",
        "loop",
        "import Loop\n",
        B.proposition,
        assumptions=(C.ref,),
        target=B.ref,
    )
    execution = SyntheticExecution(B, S, loop)
    result = _report(Engine(execution).verify(request(B, B, S, loop)))

    assert result.assessment.status == "verified" and result.within_context_complete
    assert loop.ref not in execution.calls
    failure = dict(result.observations)[loop.ref]
    assert failure.status == "rejected" and failure.cause == "cycle"


def test_cancelling_an_alternative_preserves_a_settled_citation_failure() -> None:
    rows = (A, B, P, S)
    execution = SyntheticExecution(*rows)
    execution.failures[P.ref] = Rejected("type_mismatch")
    run = RunOptions(cancelled=lambda: S.ref in execution.calls)
    result = _report(Engine(execution).verify_route(request(B, *rows), Route(P.ref), run=run))

    assert result.stop_reason == "cancelled" and not result.conclusion_settled
    assert result.route and result.route.outcome == "failed" and result.route.complete
    assert any(row.kind == "rejected_check" for row in result.route.blockers)
    assert S.ref not in dict(result.observations)


def test_cancelling_a_citation_challenge_preserves_the_verified_proof() -> None:
    # A denial of B can veto the citation of S without changing S's own status.
    challenge = witness("denyB", B, negative=True)
    rows = (B, S, challenge)
    execution = SyntheticExecution(*rows)
    run = RunOptions(cancelled=lambda: challenge.ref in execution.calls)
    result = _report(Engine(execution).verify_route(request(S, *rows), Route(S.ref), run=run))

    assert result.stop_reason == "cancelled"
    assert result.conclusion_settled and result.assessment.status == "verified"
    assert result.route and result.route.outcome == "incomplete"
    assert result.route.grounded and not result.route.complete
    assert tuple(row.witness for row in result.supports) == (S.ref,)
    assert challenge.ref not in dict(result.observations)


def test_cancelled_reproduction_quarantines_contradicted_evidence() -> None:
    execution = SyntheticExecution(B, S)
    engine = Engine(execution)
    query = request(S, B, S)
    assert _report(engine.verify(query)).assessment.status == "verified"

    execution.calls.clear()
    execution.failures[S.ref] = Rejected("type_mismatch")
    run = RunOptions(mode="rebuild", cancelled=lambda: S.ref in execution.calls)
    assert _report(engine.verify(query, run=run)).stop_reason == "cancelled"

    reused = _report(engine.verify(query))
    assert execution.calls == [S.ref]
    assert reused.local.cause == "discrepancy"
    assert reused.assessment.status == "unverifiable" and not reused.conclusion_settled


def test_defeat_does_not_certify_a_sibling_with_a_pending_challenge() -> None:
    # Import S so B has observed support even if A is defeated first.
    both = import_proof(witness("Both", C, A, B), S)
    deny_b = witness("denyB", B, negative=True)
    rows = (A, B, C, both, S, R, deny_b)
    execution = SyntheticExecution(*rows)
    execution.failures[deny_b.ref] = Incomplete("timeout")
    engine = Engine(execution)
    query = request(both, *rows)
    pending = _report(engine.verify(query))

    assert pending.assessment.status == "failed" and pending.conclusion_settled
    assert not pending.within_context_complete
    assert pending.assessment.refuted == (A.ref,)
    assert not pending.assessment.grounded and pending.assessment.remaining == (B.ref,)

    del execution.failures[deny_b.ref]
    resolved = _report(engine.verify(query))
    assert resolved.within_context_complete
    assert resolved.assessment.refuted == (A.ref, B.ref)


def test_complete_explanation_covers_both_conflicts_in_either_hint_order() -> None:
    both = witness("Both", C, A, B)
    prove_a = witness("proveA", A)
    deny_b = witness("denyB", B, negative=True)
    rows = (A, B, C, both, prove_a, S, R, deny_b)
    for hints in ((prove_a.ref, deny_b.ref), (R.ref, S.ref)):
        engine = Engine(SyntheticExecution(*rows))
        result = _report(engine.verify(request(both, *rows), run=RunOptions(hints=hints)))

        assert result.assessment.status == "failed" and result.within_context_complete
        assert result.assessment.refuted == (A.ref, B.ref)
        assert {row.target for row in result.conflicts} == {A.ref, B.ref}


def test_conditional_citation_explains_an_unresolved_challenge_in_full() -> None:
    # Q leaves B open. An attack on C through A depends on mutual attacks between A and D.
    d = example("D", Kind.CLAIM, "D.lean", "d", "-- D", "d")
    rows = (
        B,
        C,
        Q,
        A,
        d,
        witness("denyC", C, A, negative=True),
        witness("assertA", A),
        witness("assertD", d),
        witness("denyA", A, d, negative=True),
        witness("denyD", d, A, negative=True),
    )
    engine = Engine(SyntheticExecution(*rows))
    result = _report(engine.verify_route(request(Q, *rows), Route(Q.ref)))

    route = result.route
    assert route and route.outcome == "conditional" and route.complete
    assert {(row.kind, row.statement) for row in route.blockers} == {
        ("open_assumption", B.ref),
        ("unresolved_challenge", C.ref),
    }
    assert route.open_leaves == (B.ref, C.ref)


def test_decisive_challenge_gets_the_last_slot_before_redundant_proofs() -> None:
    extra = witness("Another", B)
    challenge = witness("Z", B, negative=True)
    rows = (B, S, extra, challenge)
    execution = SyntheticExecution(*rows)
    run = RunOptions(max_candidates=1, hints=(extra.ref,))
    result = _report(Engine(execution).verify_route(request(B, *rows), Route(S.ref), run=run))

    assert execution.calls == [B.ref, S.ref, challenge.ref]
    assert result.assessment.status == "failed" and result.conclusion_settled
    assert result.route and result.route.outcome == "failed"
