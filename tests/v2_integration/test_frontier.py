"""Exercise the live assessment frontier under tight optional attempt limits."""

from dataclasses import replace

import pytest

from discovery_net.verification_v2 import Discharge, Kind, Route
from discovery_net.verification_v2.api import Engine, RunOptions, VerificationReport
from discovery_net.verification_v2.evaluation import Fact, evaluate
from discovery_net.verification_v2.evidence import Incomplete, Rejected
from discovery_net.verification_v2.resources import Limits

from ._synthetic import (
    A,
    B,
    C,
    Example,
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


def _claim(name: str) -> Example:
    return example(name, Kind.CLAIM, f"{name}.lean", name, f"-- claim {name}", name)


def test_ineligible_positive_axiom_rule_never_takes_a_turn_from_a_challenge() -> None:
    axiom = replace(A, artifact=replace(A.artifact, kind=Kind.AXIOM))
    invalid = witness("Invalid", axiom)
    rows = (axiom, invalid, R)
    execution = SyntheticExecution(*rows)
    run = RunOptions(max_candidates=1, hints=(invalid.ref,))
    result = Engine(execution).verify(request(axiom, *rows), run=run)

    assert isinstance(result, VerificationReport)
    assert result.assessment.status == "failed" and result.within_context_complete
    assert execution.calls == [axiom.ref, R.ref]


def test_a_blocked_challenge_leaves_no_impossible_obligations() -> None:
    challenge = witness("DenyB", B, A, negative=True)
    graph = {row.ref: row.artifact for row in (A, B, S, challenge)}
    facts = {
        A.ref: Fact("accepted", instance=b"A"),
        B.ref: Fact("accepted", instance=b"B"),
        S.ref: Fact("accepted", instance=b"S"),
        challenge.ref: Fact("incomplete", (A.ref,), cause="timeout"),
    }
    result = evaluate(B.ref, graph, facts)
    assert result.assessment.status == "verified" and result.within_context_complete
    assert not result.obligations and not result.outstanding


@pytest.mark.parametrize("inherited", [False, True], ids=["direct", "imported"])
def test_known_defeat_spares_the_last_attempt_for_a_live_witness(inherited: bool) -> None:
    root = witness("Root", C, A, B)
    helper = witness("Helper", None, A)
    indirect = import_proof(witness("Indirect", B), helper)
    blocked = indirect if inherited else P
    rows = (A, B, C, R, S, blocked, helper, root)
    execution = SyntheticExecution(*rows)
    run = RunOptions(max_candidates=2, hints=(blocked.ref,))
    result = Engine(execution).verify(request(root, *rows), run=run)

    assert isinstance(result, VerificationReport)
    assert result.stop_reason == "settled" and result.within_context_complete
    assert result.assessment.refuted == (A.ref,)
    assert result.assessment.grounded == (B.ref,)
    assert execution.calls[-2:] == [R.ref, S.ref]
    assert blocked.ref not in execution.calls and helper.ref not in execution.calls


def test_defeated_optional_witness_stops_work_on_its_other_premise() -> None:
    branch = witness("Branch", C, A, B)
    rows = (C, branch, A, B, R, S)
    execution = SyntheticExecution(*rows)
    result = Engine(execution).verify(request(C, *rows))

    assert isinstance(result, VerificationReport)
    assert result.assessment.status == "well_formed" and result.within_context_complete
    assert R.ref in execution.calls and S.ref not in execution.calls
    assert result.supports[-1].witness == branch.ref
    assert result.supports[-1].premises == (A.ref, B.ref)


def test_independent_support_clears_only_the_redundant_timeout() -> None:
    slow = witness("Slow", A)
    graph = {row.ref: row.artifact for row in (A, B, P, S, slow)}
    facts = {
        A.ref: Fact("accepted", instance=b"A"),
        B.ref: Fact("accepted", instance=b"B"),
        P.ref: Fact("accepted", (A.ref,), b"P"),
        S.ref: Fact("accepted", instance=b"S"),
        slow.ref: Fact("incomplete", cause="timeout"),
    }
    result = evaluate(B.ref, graph, facts)
    assert result.within_context_complete and result.assessment.status == "verified"
    assert not result.obligations and not result.outstanding
    assert tuple(row.witness for row in result.supports) == (S.ref, P.ref)
    assert result.supports[-1].direct_premises == (A.ref,)

    # The same timeout still matters to a direct request for the conditional proof.
    direct = evaluate(P.ref, graph, facts)
    assert not direct.conclusion_settled and not direct.within_context_complete
    assert any(row.ref == slow.ref and row.cause == "timeout" for row in direct.obligations)


def test_deep_goals_wait_behind_a_live_direct_alternative() -> None:
    claims = tuple(_claim(f"A{i}") for i in range(24))
    steps = tuple(witness(f"Step{i}", claim, claims[i + 1]) for i, claim in enumerate(claims[:-1]))
    start = witness("First", B, claims[0])
    rows = (B, start, S, *claims, *steps)
    execution = SyntheticExecution(*rows)
    result = Engine(execution).verify(request(B, *rows), run=RunOptions(max_candidates=2))

    assert isinstance(result, VerificationReport)
    assert result.assessment.status == "verified" and result.within_context_complete
    assert execution.calls == [B.ref, claims[0].ref, start.ref, S.ref]


def test_wide_search_reaches_the_last_witness_under_a_work_cap() -> None:
    rejected = tuple(witness(f"P{i:03}", B) for i in range(255))
    rows = (S, B, *reversed(rejected))
    execution = SyntheticExecution(*rows)
    execution.failures.update({row.ref: Rejected("wrong_target") for row in rejected})
    result = Engine(execution, limits=Limits(work=150_000)).verify(request(B, *rows))

    assert isinstance(result, VerificationReport)
    assert result.assessment.status == "verified" and result.within_context_complete
    assert execution.calls == [B.ref, *(row.ref for row in rejected), S.ref]


def test_nested_extraneous_discharge_never_runs_its_witness_or_opponents() -> None:
    # S proves B without assumptions. Only its checked body can rule out
    # the extra A slot. The child's name sorts before the parent's.
    child = witness("AChild", A)
    route = Route(Q.ref, (Discharge(Q.ref, B.ref, S.ref), Discharge(S.ref, A.ref, child.ref)))
    rows = (A, B, C, Q, S, child, R)
    execution = SyntheticExecution(*rows)
    result = Engine(execution).verify_route(request(C, *rows), route)

    assert isinstance(result, VerificationReport)
    assert result.route and result.route.outcome == "failed"
    assert result.route.unexamined == (child.ref,)
    assert S.ref in execution.calls
    assert child.ref not in execution.calls and R.ref not in execution.calls


def test_pending_parent_never_authorizes_a_child_or_its_opposition() -> None:
    child = witness("AChild", A)
    route = Route(Q.ref, (Discharge(Q.ref, B.ref, S.ref), Discharge(S.ref, A.ref, child.ref)))
    rows = (A, B, C, Q, S, child, R)
    execution = SyntheticExecution(*rows)
    execution.failures[S.ref] = Incomplete("timeout")
    result = Engine(execution).verify_route(request(C, *rows), route)

    assert isinstance(result, VerificationReport)
    assert result.route and result.route.outcome == "incomplete"
    assert result.route.unexamined == (child.ref, S.ref)
    assert child.ref not in execution.calls and R.ref not in execution.calls
