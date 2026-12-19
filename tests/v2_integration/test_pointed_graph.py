"""Acceptance cases spanning request admission, resolution, and assessment."""

import shutil
import subprocess
import sys
from dataclasses import replace
from itertools import compress, product
from pathlib import Path
from typing import Literal

import pytest

from discovery_net.verification_v2 import InvalidRequest, Kind, LimitExceeded, Source
from discovery_net.verification_v2.api import Engine, RunOptions, VerificationReport
from discovery_net.verification_v2.contracts import Discharge, Route
from discovery_net.verification_v2.evaluation import Fact, evaluate
from discovery_net.verification_v2.evidence import Incomplete, Rejected

from ._synthetic import (
    WORKED_EXAMPLE,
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


def _report(result: VerificationReport | InvalidRequest | LimitExceeded) -> VerificationReport:
    assert isinstance(result, VerificationReport), result
    return result


def test_same_context_answers_claim_and_proof_then_omits_warm_witness() -> None:
    execution = SyntheticExecution(B, S)
    engine = Engine(execution, capacity=256)
    about_claim = request(B, B, S)

    claim = _report(engine.verify(about_claim))
    proof = _report(engine.verify(replace(about_claim, root=S.ref)))
    open_claim = _report(engine.verify(request(B, B)))

    assert claim.assessment.kind == Kind.CLAIM
    assert proof.assessment.kind == Kind.PROOF
    assert claim.assessment.status == proof.assessment.status == "verified"
    assert claim.context_digest == proof.context_digest != open_claim.context_digest
    assert claim.policy_digest == proof.policy_digest == open_claim.policy_digest
    assert claim.assurance == proof.assurance == open_claim.assurance == "experimental"
    assert open_claim.assessment.status == "well_formed"
    assert open_claim.supports == ()
    assert all(result.within_context_complete for result in (claim, proof, open_claim))
    assert execution.calls == [B.ref, S.ref]


def test_same_label_with_changed_source_rechecks_cached_comparison() -> None:
    updated_source = Source(
        B.artifact.entrypoint,
        b"theorem succ_nonzero (n : Nat) : Nat.succ n = 0 := by sorry\n",
    )
    updated_b = Example(replace(B.artifact, sources=(updated_source,)), "succ-equals-zero")
    execution = SyntheticExecution(B, S, updated_b)
    engine = Engine(execution, capacity=256)
    original = _report(engine.verify(request(B, B, S)))

    changed = _report(engine.verify(request(updated_b, updated_b, S)))
    proof = _report(engine.verify(request(S, updated_b, S)))
    restored = _report(engine.verify(request(B, B, S)))

    assert changed.root == original.root
    assert changed.context_digest != original.context_digest
    assert changed.assessment.status == "well_formed"
    assert proof.assessment.status == "failed"
    assert proof.local.status == "rejected"
    assert restored.assessment.status == original.assessment.status == "verified"
    assert restored.supports == original.supports
    assert execution.calls == [B.ref, S.ref, B.ref, S.ref]


def test_permutation_and_disconnected_addition_keep_the_same_root_evidence() -> None:
    left = SyntheticExecution(*WORKED_EXAMPLE)
    right = SyntheticExecution(*WORKED_EXAMPLE)
    original = _report(Engine(left, capacity=256).verify(request(C, B, C, Q, S)))
    engine = Engine(right, capacity=256)
    permuted = _report(engine.verify(request(C, S, Q, C, B)))
    expanded = _report(engine.verify(request(C, S, A, Q, C, B)))

    assert original.context_digest == permuted.context_digest != expanded.context_digest
    assert original.assessment == permuted.assessment == expanded.assessment
    assert original.supports == permuted.supports == expanded.supports
    assert right.calls == left.calls
    assert A.ref not in right.calls


def test_duplicate_label_fails_before_execution() -> None:
    execution = SyntheticExecution(B, S)
    duplicate = request(B, B, S, B)

    result = Engine(execution, capacity=256).verify(duplicate)

    assert result == InvalidRequest("duplicate_ref")
    assert execution.calls == []


def test_worked_example_defeat_and_independent_repair() -> None:
    execution = SyntheticExecution(*WORKED_EXAMPLE)
    engine = Engine(execution, capacity=256)
    initial = _report(engine.verify(request(Q, A, B, C, P, Q)))
    challenged = (A, B, C, P, Q, R)

    refuted = _report(engine.verify(request(A, *challenged)))
    refutation = _report(engine.verify(request(R, *challenged)))
    defeated = _report(engine.verify(request(P, *challenged)))
    open_b = _report(engine.verify(request(B, *challenged)))
    conditional_q = _report(engine.verify(request(Q, *challenged)))
    repaired = _report(engine.verify(request(C, *WORKED_EXAMPLE)))
    grounded_q = _report(engine.verify(request(Q, *WORKED_EXAMPLE)))
    reduced = _report(engine.verify(request(C, B, C, Q, S)))
    withdrawn = _report(engine.verify(request(C, B, C, Q)))

    assert initial.assessment.status == conditional_q.assessment.status == "conditional"
    assert initial.assessment.remaining == conditional_q.assessment.remaining == (B.ref,)
    assert refuted.assessment.status == defeated.assessment.status == "failed"
    assert refutation.assessment.status == "verified"
    assert defeated.local.status == "accepted"
    assert defeated.assessment.refuted == (A.ref,)
    assert open_b.assessment.status == withdrawn.assessment.status == "well_formed"
    assert repaired.assessment.status == reduced.assessment.status == "verified"
    assert grounded_q.assessment.grounded == (B.ref,)
    assert execution.calls.count(Q.ref) == 1


def test_local_checks_only_required_inputs_and_distinguishes_absent_premise() -> None:
    execution = SyntheticExecution(*WORKED_EXAMPLE)
    engine = Engine(execution, capacity=256)
    local = _report(engine.verify_local(request(Q, B, C, Q, S)))

    assert local.purpose == "local"
    assert local.local.status == "accepted"
    assert local.assessment.status == "conditional"
    assert local.assessment.remaining == (B.ref,)
    assert any(row.ref == B.ref and row.kind == "open_claim" for row in local.obligations)
    assert not local.within_context_complete
    assert set(execution.calls) == {B.ref, C.ref, Q.ref}

    absent = _report(engine.verify(request(Q, C, Q)))
    assert absent.assessment.status == "unverifiable"
    assert absent.local.status == "incomplete"
    assert absent.local.cause == "missing_input"
    assert all(row.kind != "open_claim" for row in absent.obligations)
    assert execution.calls.count(Q.ref) == 1


def test_imported_proof_carries_its_axiom_premise_into_the_consumer() -> None:
    axiom = replace(A, artifact=replace(A.artifact, kind=Kind.AXIOM))
    consumer = example(
        "Q",
        Kind.PROOF,
        "Proofs/Cara.lean",
        "via_ben",
        "theorem via_ben : (42 : Nat) ≠ 0 := via_all 41\n",
        C.proposition,
        target=C.ref,
    )
    consumer = import_proof(consumer, P)
    execution = SyntheticExecution(axiom, B, C, P, consumer, R)
    engine = Engine(execution, capacity=256)
    graph = (axiom, B, C, P, consumer)

    conditional = _report(engine.verify(request(consumer, *graph)))
    defeated = _report(engine.verify(request(consumer, *graph, R)))

    assert conditional.assessment.status == "conditional"
    assert conditional.assessment.remaining == (axiom.ref,)
    assert any(
        row.ref == axiom.ref and row.kind == "custom_axiom" for row in conditional.obligations
    )
    assert defeated.local.status == "accepted"
    assert defeated.assessment.status == "failed"
    assert defeated.assessment.refuted == (axiom.ref,)
    assert execution.calls.count(consumer.ref) == 1


@pytest.mark.parametrize("retry_succeeds", [False, True])
def test_relevant_timeout_changes_status_until_a_conclusive_retry(retry_succeeds: bool) -> None:
    execution = SyntheticExecution(*WORKED_EXAMPLE)
    engine = Engine(execution, capacity=256)
    execution.failures[S.ref] = Incomplete("timeout")
    graph = request(Q, B, C, Q, S)
    timed_out = _report(engine.verify(graph))

    assert timed_out.local.status == "accepted"
    assert timed_out.assessment.status == "unverifiable"
    assert not timed_out.within_context_complete
    if retry_succeeds:
        del execution.failures[S.ref]
    else:
        execution.failures[S.ref] = Rejected("type_mismatch")

    retried = _report(engine.verify(graph))
    assert retried.assessment.status == ("verified" if retry_succeeds else "conditional")
    assert retried.within_context_complete
    assert execution.calls.count(Q.ref) == 1
    assert execution.calls.count(S.ref) == 2


@pytest.mark.parametrize("expected", ["closed", "conditional", "failed", "incomplete"])
def test_named_route_distinguishes_selected_proof_from_available_alternative(
    expected: Literal["closed", "conditional", "failed", "incomplete"],
) -> None:
    consumer = import_proof(Q, S)
    selected = _selected_proof(expected)
    execution = SyntheticExecution(A, B, C, consumer, selected, S)
    if expected == "incomplete":
        execution.failures[P.ref] = Incomplete("timeout")
    engine = Engine(execution, capacity=256)
    cited = Route(Q.ref, (Discharge(Q.ref, B.ref, P.ref),))
    result = _report(engine.verify_route(request(C, A, B, C, selected, consumer, S), cited))

    assert result.purpose == "route"
    assert result.assessment.status == "verified"
    assert result.route is not None
    assert result.route.outcome == expected
    assert result.route.grounded is (None if expected == "incomplete" else expected == "closed")
    if expected == "failed":
        assert any(reason.kind == "rejected_check" for reason in result.route.blockers)
    if expected == "conditional":
        assert result.route.open_leaves == (A.ref,)


def _selected_proof(outcome: str) -> Example:
    if outcome == "conditional":
        return P
    return example(
        "P",
        Kind.PROOF,
        P.artifact.entrypoint,
        "via_all",
        "theorem via_all : True := True.intro\n"
        if outcome == "failed"
        else "theorem via_all (n : Nat) : Nat.succ n ≠ 0 := Nat.succ_ne_zero n\n",
        "true" if outcome == "failed" else B.proposition,
        target=B.ref,
    )


def test_refutation_route_can_close_while_its_target_fails() -> None:
    execution = SyntheticExecution(A, R)
    engine = Engine(execution, capacity=256)

    result = _report(engine.verify_route(request(A, A, R), Route(R.ref)))

    assert result.assessment.status == "failed"
    assert result.route is not None and result.route.outcome == "closed"


def _synthetic_proof_of_a() -> Example:
    return example(
        "F",
        Kind.PROOF,
        "Proofs/Synthetic.lean",
        "synthetic_proof",
        "-- Deliberately simulate an accepted witness of A at the execution boundary.\n",
        A.proposition,
        target=A.ref,
    )


def test_conflict_retains_both_witnesses_and_cannot_discharge_premises() -> None:
    fact = _synthetic_proof_of_a()
    execution = SyntheticExecution(A, B, P, R, fact)
    execution.failures[fact.ref] = Incomplete("timeout")
    engine = Engine(execution, capacity=256)
    graph = request(A, A, B, P, R, fact)

    partial = _report(engine.verify(graph))
    assert partial.assessment.status == "failed"
    assert partial.conflicts == ()
    assert not partial.within_context_complete

    del execution.failures[fact.ref]
    conflict = _report(engine.verify(graph))
    blocked = _report(engine.verify(replace(graph, root=B.ref)))

    assert conflict.assessment.status == "failed"
    assert conflict.within_context_complete
    (found,) = conflict.conflicts
    assert found.target == A.ref
    assert found.positive == (fact.ref,)
    assert found.negative == (R.ref,)
    assert blocked.assessment.status == "well_formed"


def test_interrupted_conflict_discovery_retains_settled_refutation() -> None:
    fact = _synthetic_proof_of_a()
    execution = SyntheticExecution(A, R, fact)
    engine = Engine(execution, capacity=256)
    options = RunOptions(hints=(R.ref,), cancelled=lambda: fact.ref in execution.calls)

    result = _report(engine.verify(request(A, A, R, fact), run=options))

    assert execution.calls == [A.ref, R.ref, fact.ref]
    assert result.assessment.status == "failed"
    assert result.conclusion_settled
    assert result.conflicts == ()
    assert not result.within_context_complete
    assert any(rule.witness == R.ref for rule in result.supports)


def test_named_route_keeps_unresolved_negative_dependence_as_a_leaf() -> None:
    fact = _synthetic_proof_of_a()
    conditional_r = example(
        "R",
        Kind.REFUTATION,
        R.artifact.entrypoint,
        "zero_refutes",
        "import Claims.B\n" + R.artifact.sources[0].content.decode(),
        A.proposition,
        assumptions=(B.ref,),
        target=A.ref,
    )
    execution = SyntheticExecution(A, B, C, P, Q, conditional_r, fact)
    engine = Engine(execution, capacity=256)
    cited = Route(Q.ref, (Discharge(Q.ref, B.ref, P.ref), Discharge(P.ref, A.ref, fact.ref)))
    result = _report(engine.verify_route(request(C, A, B, C, P, Q, conditional_r, fact), cited))

    assert result.assessment.status == "well_formed"
    assert result.route is not None and result.route.outcome == "conditional"
    assert A.ref in result.route.open_leaves
    assert any(row.ref == A.ref and row.kind == "unresolved_negative" for row in result.obligations)


# Both graphs cite the proof of D through A. Only the unselected challenge to C varies.
_D = example("D", Kind.CLAIM, "D.lean", "d", "-- synthetic claim D", "d")
_VIA_A = witness("viaA", _D, A)
_PROOF_A = witness("proveA", A)
_CHALLENGE_C = witness("denyC", C, negative=True)
_SHARED = (A, C, _D, _PROOF_A, witness("proveC", C), _VIA_A, _CHALLENGE_C)
_CHAIN = (*_SHARED, witness("denyA", A, C, negative=True))
_CYCLE = (
    *_SHARED,
    B,
    S,
    witness("denyA", A, B, negative=True),
    witness("denyB", B, A, C, negative=True),
)


@pytest.mark.parametrize(
    ("graph", "challenge", "expected"),
    [
        pytest.param(_CHAIN, "accepted", "closed", id="challenge-restores-A"),
        pytest.param(_CHAIN, "rejected", "failed", id="A-remains-defeated"),
        pytest.param(_CHAIN, "timeout", "incomplete", id="provisional-defeat"),
        pytest.param(_CYCLE, "accepted", "failed", id="challenge-restores-B-defeats-A"),
        pytest.param(_CYCLE, "rejected", "conditional", id="cycle-remains-unresolved"),
        pytest.param(_CYCLE, "timeout", "incomplete", id="cycle-may-break"),
        pytest.param((*_CHAIN, R), "timeout", "failed", id="independent-defeat-of-A"),
        pytest.param(
            (*_CYCLE, witness("otherDenial", B, A, negative=True)),
            "timeout",
            "conditional",
            id="cycle-independent-of-C",
        ),
    ],
)
def test_route_coverage_tracks_only_challenges_that_can_change_the_discharge(
    graph: tuple[Example, ...],
    challenge: Literal["accepted", "rejected", "timeout"],
    expected: str,
) -> None:
    execution = SyntheticExecution(*graph)
    if challenge == "timeout":
        execution.failures[_CHALLENGE_C.ref] = Incomplete("timeout")
    elif challenge == "rejected":
        execution.failures[_CHALLENGE_C.ref] = Rejected("type_mismatch")

    citation = Route(_VIA_A.ref, (Discharge(_VIA_A.ref, A.ref, _PROOF_A.ref),))
    result = _report(Engine(execution).verify_route(request(_D, *graph), citation))

    assert _CHALLENGE_C.ref in execution.calls
    route = result.route
    assert route and not route.unexamined
    assert {ref for ref, _ in route.instances} == {_VIA_A.ref, _PROOF_A.ref}
    assert (route.outcome, route.complete) == (expected, expected != "incomplete")
    if expected == "failed":
        assert route.defeated == (A.ref,)
    if expected == "conditional":
        assert route.open_leaves == (A.ref,)


def test_worked_requests_run_with_only_copied_package_and_standard_library(tmp_path: Path) -> None:
    src = Path(__file__).parents[2] / "src" / "discovery_net" / "verification_v2"
    shutil.copytree(src, tmp_path / "discovery_net" / "verification_v2")
    shutil.copy2(Path(__file__).with_name("_synthetic.py"), tmp_path)
    script = """
import sys
from dataclasses import replace

sys.path.insert(0, sys.argv[1])
from _synthetic import B, S, SyntheticExecution, request
from discovery_net.verification_v2.api import Engine

engine = Engine(SyntheticExecution(B, S), capacity=256)
claim = request(B, B, S)
assert engine.verify(claim).assessment.status == 'verified'
assert engine.verify(replace(claim, root=S.ref)).assessment.status == 'verified'
assert engine.verify(request(B, B)).assessment.status == 'well_formed'
"""
    subprocess.run([sys.executable, "-I", "-S", "-c", script, str(tmp_path)], check=True)


def _two_claim_witnesses() -> tuple[Example, ...]:
    """Each sign can be unconditional or depend on the other claim."""
    witnesses: list[Example] = []
    for target, other in ((A, B), (B, A)):
        for kind, conditional in product((Kind.PROOF, Kind.REFUTATION), (False, True)):
            name = f"Rule{len(witnesses)}"
            row = example(
                name,
                kind,
                f"{name}.lean",
                name,
                f"-- {name} (synthetic local outcome)",
                target.proposition,
                target=target.ref,
                assumptions=(other.ref,) if conditional else (),
            )
            witnesses.append(row)
    return tuple(witnesses)


def test_warm_search_agrees_with_full_evidence_after_every_subset_change() -> None:
    """Compare discovery against complete information with the same evaluator."""
    witnesses = _two_claim_witnesses()
    engine = Engine(SyntheticExecution(A, B, *witnesses))
    for switches in product((False, True), repeat=len(witnesses)):
        rows = (A, B, *compress(witnesses, switches))
        graph = {row.ref: row.artifact for row in rows}
        facts = {r.ref: Fact("accepted", r.artifact.assumptions, r.ref.encode()) for r in rows}
        for root in (A, B):
            full = evaluate(root.ref, graph, facts)
            result = _report(engine.verify(request(root, *rows)))
            assert result.within_context_complete
            assert result.assessment == full.assessment
            # A disconnected conflict in the other head need never be sought.
            expected = tuple(c for c in full.conflicts if c.target == root.ref)
            assert tuple(c for c in result.conflicts if c.target == root.ref) == expected


@pytest.mark.parametrize("denied_first", [True, False])
def test_coverage_of_decisive_defeat_is_independent_of_sibling_order(denied_first: bool) -> None:
    denied, other = (A, B) if denied_first else (B, A)
    both = witness("both", C, A, B)
    blocker = witness("blocker", denied, negative=True)
    sibling = witness("sibling", other)
    graph = A, B, C, both, blocker, sibling
    run = SyntheticExecution(*graph)
    result = _report(Engine(run).verify(request(both, *graph)))

    # The verdict can settle early. A complete premise partition still needs
    # the sibling's support regardless of which side was checked first.
    assert sibling.ref in run.calls
    assert result.assessment.status == "failed"
    assert result.assessment.refuted == (denied.ref,)
    assert result.assessment.grounded == (other.ref,)
    assert result.conclusion_settled and result.within_context_complete
    assert result.stop_reason == "settled"
    assert not result.obligations


def test_pending_attack_can_break_an_indirect_negative_cycle() -> None:
    # While A holds, B supports C which defeats B. Denying A breaks this loop.
    attack = witness("denyA", A, negative=True)
    graph = (
        A,
        B,
        C,
        S,
        attack,
        witness("proveA", A),
        witness("viaBoth", C, A, B),
        witness("denyB", B, C, negative=True),
    )
    execution = SyntheticExecution(*graph)
    execution.failures[attack.ref] = Incomplete("timeout")
    engine = Engine(execution)
    query = request(B, *graph)
    pending = _report(engine.verify(query))
    assert pending.assessment.observed_status == "well_formed"
    assert pending.assessment.status == "unverifiable"
    assert not pending.conclusion_settled and not pending.within_context_complete

    del execution.failures[attack.ref]
    restored = _report(engine.verify(query))
    assert restored.assessment.certified_sign == "positive"
    assert restored.assessment.status == "verified"
    assert restored.conclusion_settled and restored.within_context_complete
