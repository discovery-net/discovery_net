"""Regression tests for the boundary between scopes, scheduling and exact bindings."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace

import pytest

from discovery_net.verification_v2 import (
    Discharge,
    InvalidRequest,
    Kind,
    LimitExceeded,
    Ref,
    Route,
    VerificationRequest,
    Verifier,
    resources,
)
from discovery_net.verification_v2.api import Engine, RunOptions, VerificationReport
from discovery_net.verification_v2.context import ContextIndex, build_index
from discovery_net.verification_v2.evidence import Rejected
from discovery_net.verification_v2.identity import context_digest, selection_digest
from discovery_net.verification_v2.resources import (
    AdmissionBusy,
    AdmissionDomain,
    BudgetExceeded,
    Limits,
)

from ._synthetic import (
    A,
    B,
    C,
    Example,
    P,
    Q,
    S,
    SyntheticExecution,
    example,
    import_proof,
    request,
    witness,
)

_ROUTE = Route(Q.ref, (Discharge(Q.ref, B.ref, S.ref),))


def test_scoped_and_implicit_admission_and_retirement() -> None:
    domain = AdmissionDomain()
    execution = SyntheticExecution(B)
    first = Engine(execution, domain=domain)
    second = Engine(execution, domain=domain)
    graph = request(B, B)
    verifier: Verifier = second
    with first.operation() as op:
        with pytest.raises(AdmissionBusy), second.operation():
            pytest.fail("caller began preparation while domain was occupied")
        assert verifier.verify(graph) == LimitExceeded("admission_busy", "work")
        with pytest.raises(AdmissionBusy):
            first.close()
        assert not execution.calls
        assert isinstance(op.verify_local(graph), VerificationReport)
    with pytest.raises(RuntimeError, match="ended"):
        op.verify(graph)
    assert isinstance(second.verify(graph), VerificationReport)
    second.close()
    with pytest.raises(RuntimeError, match="closed"):
        second.verify(graph)


def test_expanded_context_cannot_reset_the_operation_budget() -> None:
    execution = SyntheticExecution(B, S)
    engine = Engine(execution)
    with engine.operation(run=RunOptions(limits=Limits(work=100))) as op:
        op.charge(10)
        op.charge(60)
        with pytest.raises(BudgetExceeded):
            op.charge(31)
        op.charge(30)
        # Attempting to enlarge the ceiling from inside the operation cannot buy a retry.
        result = op.verify(request(B, B, S), run=RunOptions(limits=Limits(work=1000)))
        assert isinstance(result, LimitExceeded) and result.cause == "work"
    assert not execution.calls


def test_failed_admission_releases_only_transient_capacity() -> None:
    execution = SyntheticExecution(B)
    engine = Engine(execution, limits=Limits(transient_bytes=128 * 1024))
    graph = request(B, B)
    with engine.operation() as op:
        with op.reserve(128 * 1024):
            miss = op.verify(graph)
        assert isinstance(miss, LimitExceeded) and miss.cause == "memory"
        assert not execution.calls
        assert isinstance(op.verify(graph), VerificationReport)
    assert execution.calls == [B.ref]


def test_closed_citation_forces_only_named_rechecks_and_can_rebuild_the_union() -> None:
    execution = SyntheticExecution(B, C, Q, S)
    engine = Engine(execution)
    graph = request(C, B, C, Q, S)
    result = engine.verify_route(graph, _ROUTE, run=RunOptions(max_candidates=0))
    assert isinstance(result, VerificationReport)
    assert result.route and result.route.outcome == "closed"
    assert result.assurance == "experimental"
    assert result.route.selection_digest == selection_digest(_ROUTE)
    assert result.context_digest == context_digest(graph.context)
    assert set(execution.calls) == {B.ref, C.ref, S.ref, Q.ref}

    execution.calls.clear()
    warm = engine.verify_route(graph, _ROUTE)
    assert isinstance(warm, VerificationReport)
    assert warm.policy_digest == result.policy_digest
    assert warm.assessment == result.assessment and warm.route == result.route
    assert not execution.calls
    engine.verify_route(graph, _ROUTE, run=RunOptions(mode="rebuild"))
    assert sorted(execution.calls) == [C.ref, Q.ref, S.ref]
    execution.calls.clear()
    engine.verify_route(graph, _ROUTE, run=RunOptions(mode="rebuild_closure"))
    assert sorted(execution.calls) == [B.ref, C.ref, Q.ref, S.ref]

    execution.calls.clear()
    replay = engine.verify_route(graph, _ROUTE, run=RunOptions(mode="replay"))
    assert isinstance(replay, VerificationReport)
    assert replay.local.cause == "missing_bundle"
    assert replay.route and replay.route.outcome == "incomplete"
    assert not execution.calls


def test_hints_affect_bounded_search_but_never_override_a_selection() -> None:
    execution = SyntheticExecution(A, B, P, S)
    engine = Engine(execution)
    graph = request(B, A, B, P, S)
    limited = engine.verify(graph, run=RunOptions(max_candidates=0))
    assert isinstance(limited, VerificationReport)
    assert limited.assessment.status == "unverifiable"
    assert limited.stop_reason == "candidate_limit"

    guided = RunOptions(hints=(Ref("absent"), S.ref), max_candidates=1)
    result = engine.verify(graph, run=guided)
    assert isinstance(result, VerificationReport)
    assert result.assessment.status == "verified" and P.ref not in execution.calls
    exact = engine.verify_route(graph, Route(P.ref), run=guided)
    assert isinstance(exact, VerificationReport)
    assert exact.route and exact.route.outcome == "conditional"
    assert exact.route.open_leaves == (A.ref,)


def test_invalid_selection_has_no_effect_on_execution_or_cache() -> None:
    execution = SyntheticExecution(B, C, Q, S)
    engine = Engine(execution)
    graph = request(C, B, C, Q, S)
    missing = Route(Ref("unknown"))
    duplicate = replace(_ROUTE, discharges=_ROUTE.discharges * 2)
    cycle = Route(Q.ref, (*_ROUTE.discharges, Discharge(S.ref, C.ref, Q.ref)))
    malformed = Route(Q.ref, (object.__new__(Discharge),))
    for route in (missing, duplicate, cycle, malformed, object.__new__(Route)):
        assert isinstance(engine.verify_route(graph, route), InvalidRequest)
    assert not execution.calls
    assert isinstance(engine.verify_route(graph, _ROUTE), VerificationReport)
    assert len(execution.calls) == 4


def test_missing_binding_preserves_actual_failed_reference() -> None:
    engine = Engine(SyntheticExecution(C, Q))
    graph: VerificationRequest = request(Q, C, Q)
    result = engine.verify(graph)
    assert isinstance(result, VerificationReport)
    assert any(o.kind == "missing_input" and o.ref == B.ref for o in result.obligations)
    assert B.ref not in result.assessment.remaining


def test_call_options_cannot_enable_execution_in_a_replay_scope() -> None:
    execution = SyntheticExecution(B)
    with Engine(execution).operation(run=RunOptions(mode="replay")) as op:
        for options in (RunOptions(max_candidates=0), RunOptions(mode="rebuild_closure")):
            replay = op.verify(request(B, B), run=options)
            assert isinstance(replay, VerificationReport)
            assert replay.local.cause == "missing_bundle"
    assert not execution.calls


def test_reentry_refused_before_the_nested_call_can_acquire_evidence() -> None:
    execution = SyntheticExecution(B)
    graph = request(B, B)
    with Engine(execution).operation() as op:

        def probe() -> bool:
            assert op.verify(graph) == LimitExceeded("admission_busy", "work")
            return False

        assert isinstance(op.verify(graph, run=RunOptions(cancelled=probe)), VerificationReport)
    assert execution.calls == [B.ref]


def test_scope_cannot_outlive_its_owner_on_another_thread() -> None:
    execution = SyntheticExecution(B)
    with Engine(execution).operation() as op, ThreadPoolExecutor(max_workers=1) as worker:
        call = worker.submit(op.verify, request(B, B))
        with pytest.raises(RuntimeError, match="another thread"):
            call.result(timeout=5)
    assert not execution.calls


def test_expired_implicit_entry_is_a_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    execution = SyntheticExecution(B)
    clock = iter((0.0, 2.0))
    monkeypatch.setattr(resources, "monotonic", lambda: next(clock))
    engine = Engine(execution, limits=Limits(seconds=1))
    assert engine.verify(request(B, B)) == LimitExceeded("operation", "deadline")
    assert not execution.calls


def test_rejected_input_ends_only_the_affected_walk() -> None:
    execution = SyntheticExecution(B, C, Q)
    execution.failures[B.ref] = Rejected("type_mismatch")
    result = Engine(execution).verify_local(request(Q, B, C, Q))
    assert isinstance(result, VerificationReport)
    assert result.assessment.status == "failed" and result.conclusion_settled
    assert execution.calls == [B.ref]
    assert result.local.cause == "rejected_input"
    assert result.local.culprit == B.ref

    # A rejects before S runs in P's mandatory closure. The still unobserved
    # S can later be tried independently as a witness for B.
    candidate = import_proof(P, S)
    execution = SyntheticExecution(A, B, candidate, S)
    execution.failures[A.ref] = Rejected("type_mismatch")
    result = Engine(execution).verify(
        request(B, A, B, candidate, S), run=RunOptions(hints=(P.ref,))
    )
    assert isinstance(result, VerificationReport)
    assert result.assessment.status == "verified"
    assert execution.calls == [B.ref, A.ref, S.ref]


@pytest.mark.parametrize("indirect", [False, True], ids=["direct", "through-import"])
@pytest.mark.parametrize("expensive", [False, True], ids=["count-checks", "limited-work"])
def test_known_rejection_blocks_only_its_branch_before_any_sibling_work(
    indirect: bool, expensive: bool
) -> None:
    # First discovers B is invalid. A sorts before B and the imported helper.
    # Neither A nor the helper can rescue Blocked, so leave work for Independent.
    first = witness("First", C, B)
    independent = witness("Independent", C)
    rows: tuple[Example, ...]
    if indirect:
        helper = witness("Helper", None, B)
        blocked = import_proof(witness("Blocked", C, A), helper)
        rows = (A, B, C, first, blocked, independent, helper)
    else:
        blocked = witness("Blocked", C, A, B)
        rows = (A, B, C, first, blocked, independent)

    execution = SyntheticExecution(*rows)
    execution.failures[B.ref] = Rejected("invalid_declaration")
    limits = Limits(work=1000)
    if expensive:
        execution.work[A.ref] = limits.work
    run = RunOptions(hints=(first.ref, blocked.ref, independent.ref))
    result = Engine(execution, limits=limits).verify(request(C, *rows), run=run)

    assert isinstance(result, VerificationReport)
    assert result.assessment.status == "verified"
    assert execution.calls.count(B.ref) == 1
    assert A.ref not in execution.calls
    assert independent.ref in execution.calls
    rejection = dict(result.observations)[blocked.ref]
    assert rejection.cause == "rejected_input" and rejection.culprit == B.ref


def _chain(length: int) -> list[Example]:
    rows: list[Example] = []
    for i in range(length):
        claim = example(
            f"B{i}", Kind.CLAIM, f"B{i}.lean", f"b{i}", f"theorem b{i} : True := by sorry", "True"
        )
        proof = example(
            f"P{i}",
            Kind.PROOF,
            f"P{i}.lean",
            f"p{i}",
            f"theorem p{i} : True := True.intro",
            "True",
            assumptions=(claim.ref,),
        )
        if rows:
            proof = import_proof(proof, rows[-1])
        rows.extend((claim, proof))
    return rows


def test_budget_holds_expanded_premises_until_the_assessment_finishes() -> None:
    rows = _chain(100)
    graph = request(rows[-1], *rows)
    index = build_index(graph)
    assert isinstance(index, ContextIndex)
    limits = Limits(transient_bytes=index.retained_bytes + 128 * 1024)
    execution = SyntheticExecution(*rows)
    engine = Engine(execution)
    limited = engine.verify_local(graph, run=RunOptions(limits=limits))
    assert isinstance(limited, VerificationReport)
    assert limited.stop_reason == "transient_bytes"
    assert limited.assessment.status == "unverifiable"
    assert not limited.conclusion_settled
    full = engine.verify_local(graph)
    assert isinstance(full, VerificationReport)
    assert full.assessment.status == "conditional"
    assert set(full.assessment.remaining) == {claim.ref for claim in rows[::2]}
