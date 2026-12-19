"""Check citation and ordinary verdicts together through the public engine."""

from dataclasses import replace

import pytest

from discovery_net.verification_v2 import InvalidRequest, Kind
from discovery_net.verification_v2.api import Engine, Outcome, RunOptions, VerificationReport
from discovery_net.verification_v2.contracts import Discharge, Route
from discovery_net.verification_v2.evidence import Incomplete, Rejected

from ._synthetic import (
    A,
    B,
    C,
    Example,
    P,
    R,
    S,
    SyntheticExecution,
    import_proof,
    request,
    witness,
)


def _report(result: Outcome) -> VerificationReport:
    assert isinstance(result, VerificationReport), result
    return result


def _opposition(state: str, negative: bool) -> tuple[Example, ...]:
    if state == "absent":
        return ()
    if state != "undefined":
        return (witness("opposite", A, negative=negative),)
    # B and C attack each other. Both have proofs, neither is usable or defeated.
    return (
        witness("opposite", A, B, negative=negative),
        B,
        C,
        S,
        witness("proveC", C),
        witness("denyB", B, C, negative=True),
        witness("denyC", C, B, negative=True),
    )


@pytest.mark.parametrize("negative", [False, True], ids=["proof", "refutation"])
@pytest.mark.parametrize("claim_root", [False, True], ids=["witness", "claim"])
@pytest.mark.parametrize(
    ("state", "citation", "positive_status"),
    [
        ("absent", ("closed", None), "verified"),
        ("unattempted", ("incomplete", "pending_check"), "unverifiable"),
        ("timeout", ("incomplete", "pending_check"), "unverifiable"),
        ("rejected", ("closed", None), "verified"),
        ("accepted", ("failed", "opposite_grounded"), "failed"),
        ("undefined", ("conditional", "unresolved_challenge"), "well_formed"),
    ],
)
def test_zero_premise_citation_requires_an_uncontested_endpoint(
    negative: bool,
    claim_root: bool,
    state: str,
    citation: tuple[str, str | None],
    positive_status: str,
) -> None:
    selected = witness("selected", A, negative=negative)
    opposite = _opposition(state, negative=not negative)
    graph = (A, selected, *opposite)
    execution = SyntheticExecution(*graph)
    if state == "timeout":
        execution.failures[opposite[0].ref] = Incomplete("timeout")
    elif state == "rejected":
        execution.failures[opposite[0].ref] = Rejected("type_mismatch")
    run = RunOptions(max_candidates=0) if state == "unattempted" else RunOptions()
    query = request(A if claim_root else selected, *graph)
    result = _report(Engine(execution).verify_route(query, Route(selected.ref), run=run))

    if opposite:
        assert (opposite[0].ref in execution.calls) == (state != "unattempted")
    route = result.route
    assert route and route.grounded is True
    outcome, blocker = citation
    sign = "negative" if negative else "positive"
    assert (route.sign, route.outcome, route.complete) == (sign, outcome, outcome != "incomplete")
    assert {row.kind for row in route.blockers} == ({blocker} if blocker else set())
    assert tuple(row.target for row in result.conflicts) == (
        (A.ref,) if state == "accepted" else ()
    )

    ordinary = result.assessment
    expected = ("failed" if negative else positive_status) if claim_root else "verified"
    assert ordinary.status == expected
    assert ordinary.observed_status == ("verified" if expected == "unverifiable" else expected)
    assert ordinary.certified_sign == (sign if claim_root and outcome == "closed" else None)
    assert result.conclusion_settled == (expected != "unverifiable")
    if claim_root:
        assert result.within_context_complete == (outcome != "incomplete")


@pytest.mark.parametrize("selected", [S, R], ids=["proof", "refutation"])
def test_missing_target_cannot_be_reported_as_a_rejected_witness(selected: Example) -> None:
    execution = SyntheticExecution(selected)
    query = request(selected, selected)
    result = _report(Engine(execution).verify_route(query, Route(selected.ref)))

    assert not execution.calls
    assert result.local.cause == "missing_input"
    assert result.assessment.status == "unverifiable"
    assert result.route and result.route.outcome == "incomplete" and not result.route.complete
    assert result.route.grounded is None
    assert {row.kind for row in result.route.blockers} == {"pending_check"}


@pytest.mark.parametrize("timeout", [True, False], ids=["defeated-premise", "defeated-target"])
def test_independent_defeat_can_settle_an_unchecked_citation(timeout: bool) -> None:
    # P needs A to prove B. A denial of B can be checked even when A is missing.
    opponent = R if timeout else witness("denyB", B, negative=True)
    graph = (A, B, P, opponent) if timeout else (B, P, opponent)
    execution = SyntheticExecution(*graph)
    if timeout:
        execution.failures[P.ref] = Incomplete("timeout")
    result = _report(Engine(execution).verify_route(request(P, *graph), Route(P.ref)))

    assert result.local.status == "incomplete"
    assert opponent.ref in execution.calls
    assert result.route and result.route.outcome == "failed"
    assert result.route.completeness.outcome_settled and not result.route.complete
    assert P.ref in result.route.unexamined
    blockers = {(row.kind, row.statement) for row in result.route.blockers}
    assert ("opposite_grounded", opponent.artifact.target) in blockers
    assert ("pending_check", B.ref) in blockers


def test_revisiting_a_claim_requires_an_explicit_finite_derivation() -> None:
    via_b = witness("viaB", A, B)
    seed = witness("proveA", A)
    graph = (A, B, via_b, P, seed)
    execution = SyntheticExecution(*graph)
    engine = Engine(execution)
    query = request(A, *graph)
    first = Discharge(via_b.ref, B.ref, P.ref)
    cycle = Route(via_b.ref, (first, Discharge(P.ref, A.ref, via_b.ref)))
    assert engine.verify_route(query, cycle) == InvalidRequest("malformed_envelope")
    assert not execution.calls

    finite = Route(via_b.ref, (first, Discharge(P.ref, A.ref, seed.ref)))
    closed = _report(engine.verify_route(query, finite))
    omitted = _report(engine.verify_route(query, Route(via_b.ref, (first,))))
    assert closed.assessment.certified_sign == omitted.assessment.certified_sign == "positive"
    assert closed.route and closed.route.outcome == "closed" and closed.route.grounded
    assert omitted.route and omitted.route.outcome == "conditional" and omitted.route.complete
    assert omitted.route.grounded is False
    assert omitted.route.open_leaves == (A.ref,)
    assert {row.kind for row in omitted.route.blockers} == {"open_assumption"}


@pytest.mark.parametrize("negative", [False, True])
def test_unconditional_opposite_defeats_an_open_citation_without_conflict(negative: bool) -> None:
    selected = witness("selected", A, B, negative=negative)
    opposite = witness("opposite", A, negative=not negative)
    graph = (A, B, selected, opposite)
    engine = Engine(SyntheticExecution(*graph))
    result = _report(engine.verify_route(request(selected, *graph), Route(selected.ref)))

    assert result.assessment.status == "conditional"
    assert result.route and result.route.outcome == "failed" and result.route.complete
    assert result.route.grounded is False
    assert "opposite_grounded" in {row.kind for row in result.route.blockers}
    assert not result.conflicts


@pytest.mark.parametrize("accepted", [False, True])
def test_ordinary_verdict_waits_for_a_challenge_that_can_restore_an_attack(accepted: bool) -> None:
    # C defeats B and so protects A. Denying C can make B usable again.
    challenge = witness("denyC", C, negative=True)
    graph = (
        A,
        B,
        C,
        witness("proveA", A),
        S,
        witness("proveC", C),
        witness("denyA", A, B, negative=True),
        witness("denyB", B, C, negative=True),
        challenge,
    )
    execution = SyntheticExecution(*graph)
    engine = Engine(execution)
    query = request(A, *graph)
    execution.failures[challenge.ref] = Incomplete("timeout")
    pending = _report(engine.verify(query))
    assert pending.assessment.observed_status == "verified"
    assert pending.assessment.status == "unverifiable"
    assert pending.assessment.certified_sign is None
    assert not pending.conclusion_settled and not pending.within_context_complete

    if accepted:
        del execution.failures[challenge.ref]
    else:
        execution.failures[challenge.ref] = Rejected("type_mismatch")
    resolved = _report(engine.verify(query))
    assert execution.calls.count(challenge.ref) == 2
    assert resolved.conclusion_settled and resolved.within_context_complete
    assert resolved.assessment.status == ("failed" if accepted else "verified")
    assert resolved.assessment.certified_sign == (None if accepted else "positive")
    assert any(row.target == A.ref for row in resolved.conflicts) == accepted


@pytest.mark.parametrize("negative", [False, True])
def test_citation_retains_imported_custom_axiom_until_defeat(negative: bool) -> None:
    axiom = replace(A, artifact=replace(A.artifact, kind=Kind.AXIOM))
    consumer = import_proof(witness("consumer", C, negative=negative), P)
    graph = (axiom, B, C, P, consumer)
    engine = Engine(SyntheticExecution(*graph, R))
    selection = Route(consumer.ref)

    conditional = _report(engine.verify_route(request(C, *graph), selection))
    defeated = _report(engine.verify_route(request(C, *graph, R), selection))
    assert conditional.route and conditional.route.outcome == "conditional"
    assert conditional.route.open_leaves == (axiom.ref,)
    assert {row.kind for row in conditional.route.blockers} == {"open_assumption"}
    assert defeated.route and defeated.route.outcome == "failed"
    assert defeated.route.defeated == (axiom.ref,)
    assert conditional.assessment.status == defeated.assessment.status == "well_formed"
    assert conditional.assessment.certified_sign is defeated.assessment.certified_sign is None
