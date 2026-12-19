"""Check the fixed point, ordinary assessment and exact citations without Lean."""

from collections.abc import Iterator
from dataclasses import replace
from itertools import product

import pytest

from discovery_net.verification_v2.assessment import compiler
from discovery_net.verification_v2.assessment.model import Snapshot
from discovery_net.verification_v2.contracts import Artifact, Discharge, Kind, Ref, Route, Source
from discovery_net.verification_v2.evaluation import (
    Conflict,
    EvaluationOptions,
    Fact,
    Obligation,
    Support,
    evaluate,
    interrupted,
)
from discovery_net.verification_v2.inference import bounds
from discovery_net.verification_v2.inference.model import Truth

A, B, C, P, Q, R, S, X = map(Ref, "ABCPQRSX")


def _statement(name: Ref, kind: Kind = Kind.CLAIM) -> Artifact:
    return Artifact(
        ref=name,
        kind=kind,
        declaration=name,
        toolchain="pin",
        entrypoint="Test.lean",
        sources=(Source("Test.lean", b"test"),),
    )


def _rule(name: Ref, target: Ref, *body: Ref, negative: bool = False) -> Artifact:
    kind = Kind.REFUTATION if negative else Kind.PROOF
    return replace(_statement(name, kind), assumptions=body, target=target)


def _example() -> dict[Ref, Artifact]:
    return {
        A: _statement(A),
        B: _statement(B),
        C: _statement(C),
        P: _rule(P, B, A),
        Q: _rule(Q, C, B),
        R: _rule(R, A, negative=True),
        S: _rule(S, B),
    }


def _accepted(graph: dict[Ref, Artifact]) -> dict[Ref, Fact]:
    return {ref: Fact("accepted", item.assumptions, ref.encode()) for ref, item in graph.items()}


def test_worked_example_preserves_alternatives_and_scopes() -> None:
    graph = _example()
    facts = _accepted(graph)
    result = evaluate(C, graph, facts)
    assert result.assessment.status == "verified"
    assert result.within_context_complete and result.conclusion_settled
    assert [(row.witness, row.grounding_round) for row in result.supports] == [
        (R, 1),
        (S, 1),
        (Q, 2),
        (P, None),
    ]
    assert evaluate(P, graph, facts).assessment.refuted == (A,)
    assert evaluate(P, graph, facts).assessment.status == "failed"
    assert evaluate(Q, graph, facts).assessment.grounded == (B,)
    assert evaluate(A, graph, facts).assessment.status == "failed"
    assert evaluate(R, graph, facts).assessment.status == "verified"
    del graph[S], facts[S]
    assert evaluate(B, graph, facts).assessment.status == "well_formed"
    assert evaluate(Q, graph, facts).assessment.status == "conditional"
    assert evaluate(Q, graph, facts).assessment.remaining == (B,)
    del graph[R], facts[R]
    assert evaluate(P, graph, facts).assessment.status == "conditional"
    assert evaluate(C, graph, facts).assessment.status == "well_formed"


def test_custom_axiom_is_never_a_seed() -> None:
    graph = {X: _statement(X, Kind.AXIOM), B: _statement(B), P: _rule(P, B, X)}
    facts = _accepted(graph)
    assert evaluate(P, graph, facts).assessment.status == "conditional"
    assert evaluate(P, graph, facts).obligations == (Obligation(X, "custom_axiom"),)
    assert evaluate(B, graph, facts).assessment.status == "well_formed"
    graph[R] = _rule(R, X, negative=True)
    graph[S] = _rule(S, B)
    facts = _accepted(graph)
    assert evaluate(P, graph, facts).assessment.status == "failed"
    assert evaluate(B, graph, facts).assessment.status == "verified"
    result = evaluate(X, graph, facts, route=Route(R))
    assert result.assessment.status == "failed"
    assert result.route and result.route.sign == "negative" and result.route.outcome == "closed"
    graph[S] = _rule(S, X)
    with pytest.raises(ValueError, match="custom axioms"):
        evaluate(X, graph, _accepted(graph))


def test_cycle_needs_an_external_seed_then_loses_it_on_removal() -> None:
    graph = {A: _statement(A), B: _statement(B), P: _rule(P, B, A), Q: _rule(Q, A, B)}
    initial = evaluate(B, graph, _accepted(graph))
    assert initial.assessment.status == "well_formed"
    assert all(rule.grounding_round is None for rule in initial.supports)
    assert initial.obligations == (
        Obligation(A, "circular_dependence"),
        Obligation(B, "circular_dependence"),
    )
    graph[S] = _rule(S, A)
    result = evaluate(B, graph, _accepted(graph))
    assert result.assessment.status == "verified"
    assert [row.witness for row in result.supports] == [S, P, Q]
    del graph[S]
    assert evaluate(B, graph, _accepted(graph)) == initial


def test_uncertain_negative_prevents_an_otherwise_closed_route() -> None:
    graph = {
        A: _statement(A),
        B: _statement(B),
        C: _statement(C),
        S: _rule(S, A),
        P: _rule(P, B, A),
        R: _rule(R, A, B, negative=True),
        Q: _rule(Q, C, A),
    }
    route = Route(Q, (Discharge(Q, A, S),))
    result = evaluate(C, graph, _accepted(graph), route=route)
    assert result.assessment.status == "well_formed"
    assert result.route and result.route.complete and result.route.outcome == "conditional"
    assert result.route.open_leaves == (A,)
    assert Obligation(A, "unresolved_negative") in result.obligations
    assert not result.conflicts
    graph[X] = _rule(X, A, negative=True)
    facts = _accepted(graph)
    del facts[X]
    pending = evaluate(C, graph, facts, route=route)
    assert pending.route and pending.route.outcome == "incomplete"
    conflict = evaluate(C, graph, _accepted(graph), route=route)
    assert conflict.route and conflict.route.outcome == "failed"
    assert conflict.route.defeated == (A,)
    assert conflict.conflicts == (Conflict(A, (S,), (X,)),)


def test_nested_challenges_can_restore_a_defeated_opponent() -> None:
    graph = {
        A: _statement(A),
        B: _statement(B),
        C: _statement(C),
        P: _rule(P, A),
        Q: _rule(Q, B),
        S: _rule(S, C),
        R: _rule(R, A, B, negative=True),
        X: _rule(X, B, C, negative=True),
    }
    facts = _accepted(graph)
    assert evaluate(A, graph, facts).assessment.status == "verified"
    assert evaluate(B, graph, facts).assessment.status == "failed"
    challenger = Ref("negC")
    graph[challenger] = _rule(challenger, C, negative=True)
    pending = evaluate(A, graph, facts)
    assert not pending.conclusion_settled and pending.questions == (challenger,)
    facts = _accepted(graph)
    assert evaluate(A, graph, facts).assessment.status == "failed"
    assert evaluate(B, graph, facts).assessment.status == "verified"
    assert evaluate(C, graph, facts).assessment.status == "failed"


def test_relevance_and_conclusive_retries() -> None:
    graph = _example()
    del graph[P]
    facts = _accepted(graph)
    del facts[S]
    local = evaluate(Q, graph, facts, options=EvaluationOptions(local=True))
    assert local.assessment.status == "conditional"
    assert not local.within_context_complete and not local.questions
    assert evaluate(C, graph, facts).questions == (S,)
    assert evaluate(C, graph, facts).assessment.status == "unverifiable"
    facts[S] = Fact("incomplete", cause="timeout")
    assert evaluate(B, graph, facts).assessment.status == "unverifiable"
    assert evaluate(Q, graph, facts).assessment.status == "unverifiable"
    assert evaluate(A, graph, facts).within_context_complete
    facts[S] = Fact("rejected", cause="wrong_target")
    assert evaluate(B, graph, facts).assessment.status == "well_formed"
    assert evaluate(Q, graph, facts).assessment.status == "conditional"
    facts[S] = Fact("accepted", instance=b"S")
    assert evaluate(Q, graph, facts).assessment.status == "verified"
    del graph[B], facts[B], facts[S]
    facts[Q] = Fact("incomplete", cause="missing_input")
    assert evaluate(Q, graph, facts).assessment.status == "unverifiable"


def test_failure_settles_before_opposing_witness_finishes() -> None:
    graph = _example()
    graph[P] = _rule(P, A)
    graph[Q] = _rule(Q, C, A, B)
    facts = _accepted(graph)
    del facts[P], facts[S]
    result = evaluate(Q, graph, facts)
    assert result.assessment.status == "failed"
    assert result.conclusion_settled and not result.within_context_complete
    # P could reveal a conflict. S can still settle the other direct premise.
    assert not result.conflicts and set(result.questions) == {P, S}
    facts = _accepted(graph)
    complete = evaluate(A, graph, facts)
    assert complete.conflicts == (Conflict(A, (P,), (R,)),)
    assert complete == evaluate(A, dict(reversed(graph.items())), dict(reversed(facts.items())))
    assert complete.within_context_complete


def test_provisional_conflict_does_not_certify_premise_defeat() -> None:
    # The attack on A uses B. Checking X can defeat B and remove that attack.
    graph = _example()
    graph[P] = _rule(P, A)
    graph[Q] = _rule(Q, C, A)
    graph[R] = _rule(R, A, B, negative=True)
    graph[X] = _rule(X, B, negative=True)
    facts = _accepted(graph)
    route = Route(Q, (Discharge(Q, A, P),))

    pending = evaluate(Q, graph, {**facts, X: Fact("incomplete")}, route=route)
    assert pending.conflicts == (Conflict(A, (P,), (R,), established=False),)
    assert pending.assessment.observed_status == "failed"
    assert pending.assessment.remaining == (A,) and not pending.assessment.refuted
    assert pending.route and not pending.route.defeated and not pending.route.complete

    sustained = evaluate(Q, graph, {**facts, X: Fact("rejected")}, route=route)
    assert sustained.conflicts == (Conflict(A, (P,), (R,)),)
    assert sustained.route and sustained.route.defeated == sustained.assessment.refuted == (A,)
    restored = evaluate(Q, graph, facts, route=route)
    assert restored.conflicts == (Conflict(B, (S,), (X,)),)
    assert restored.assessment.grounded == (A,)
    assert restored.route and restored.route.outcome == "closed"


def test_citation_cannot_substitute_independent_imported_proof() -> None:
    graph = _example()
    del graph[R]
    graph[Q] = replace(graph[Q], dependencies=(S,))
    route = Route(Q, (Discharge(Q, B, P),))
    facts = _accepted(graph)
    result = evaluate(C, graph, facts, route=route)
    assert result.assessment.status == "verified"
    assert result.route and result.route.outcome == "conditional"
    assert result.route.open_leaves == (A,)
    unselected = evaluate(C, graph, facts, route=Route(Q))
    assert unselected.route and unselected.route.open_leaves == (B,)
    graph[P] = _rule(P, B)
    facts = _accepted(graph)
    result = evaluate(C, graph, facts, route=route)
    assert result.route and result.route.complete and result.route.outcome == "closed"
    facts[P] = Fact("incomplete", cause="timeout")
    result = evaluate(C, graph, facts, route=route)
    assert result.assessment.status == "verified" and result.conclusion_settled
    assert result.route and result.route.outcome == "incomplete" and result.route.unexamined == (P,)
    facts[P] = Fact("rejected")
    result = evaluate(C, graph, facts, route=route)
    assert result.assessment.status == "verified"
    assert result.route and result.route.outcome == "failed"
    graph[P] = _rule(P, A)
    result = evaluate(C, graph, _accepted(graph), route=route)
    assert result.assessment.status == "verified"
    assert result.route and result.route.outcome == "failed"


def test_selected_inherited_discharge_and_unfinished_challenge() -> None:
    graph = _example()
    graph[Q] = replace(graph[Q], assumptions=(), dependencies=(P,))
    graph[S] = _rule(S, A)
    route = Route(Q, (Discharge(Q, A, S),))
    facts = _accepted(graph)
    facts[Q] = Fact("accepted", (A,), b"Q")
    del facts[R]
    result = evaluate(C, graph, facts, route=route)
    assert result.assessment.observed_status == "verified"
    assert result.assessment.status == "unverifiable" and not result.conclusion_settled
    assert result.assessment.certified_sign is None
    assert result.route and result.route.outcome == "incomplete"
    assert result.questions == (R,)
    inherited = next(rule for rule in result.supports if rule.witness == Q)
    assert inherited.premises == (A,) and inherited.direct_premises == ()
    facts[R] = Fact("rejected")
    result = evaluate(C, graph, facts, route=route)
    assert result.route and result.route.outcome == "closed"
    extra = Route(Q, (*route.discharges, Discharge(Q, B, P)))
    result = evaluate(C, graph, facts, route=extra)
    assert result.route and result.route.outcome == "failed"


def test_unfinished_alternative_does_not_invalidate_selected_support() -> None:
    graph = _example()
    facts = _accepted(graph)
    del facts[P]
    result = evaluate(C, graph, facts, route=Route(Q, (Discharge(Q, B, S),)))
    assert result.route and result.route.complete and result.route.outcome == "closed"
    # The independent witness S establishes B. Discovering P cannot affect
    # this answer or expose a conflict, and P was never selected.
    assert result.conclusion_settled and result.within_context_complete
    assert not result.questions and not result.obligations


def _partial_challenge_graphs(root: Ref) -> Iterator[dict[Ref, Artifact]]:
    """Vary the proofs of B and C and one possible negative rule per head."""
    heads = (A, B, C)

    def challenges(head: Ref) -> tuple[Artifact | None, ...]:
        left, right = (ref for ref in heads if ref != head)
        bodies = ((), (left,), (right,), (left, right))
        rules = (_rule(Ref(f"deny{head}"), head, *body, negative=True) for body in bodies)
        return None, *rules

    base = {ref: _statement(ref) for ref in (*heads, root)}
    base[Q] = _rule(Q, root, A)
    base[S] = _rule(S, A)
    proofs = ((None, _rule(P, B)), (None, _rule(R, C)))
    for rules in product(*proofs, *map(challenges, heads)):
        graph = base | {rule.ref: rule for rule in rules if rule is not None}
        for target, negative in product(heads, (False, True)):
            yield {**graph, X: _rule(X, target, negative=negative)}


@pytest.mark.parametrize(
    "citation",
    [Route(Q), Route(Q, (Discharge(Q, A, S),))],
    ids=["omitted", "discharged"],
)
def test_complete_citation_survives_both_resolutions_of_pending_evidence(citation: Route) -> None:
    """For each selection on 3,000 graphs compare a timeout with both resolutions of X."""
    root = Ref("D")
    for graph in _partial_challenge_graphs(root):
        facts = _accepted(graph)
        pending = {**facts, X: Fact("incomplete", cause="timeout")}
        partial = evaluate(root, graph, pending, route=citation).route
        assert partial is not None
        if not partial.completeness.outcome_settled:
            continue
        for resolution in (facts[X], Fact("rejected")):
            full = evaluate(root, graph, {**facts, X: resolution}, route=citation).route
            assert full is not None and full.complete
            assert partial.outcome == full.outcome, graph
            assert not partial.complete or partial == full, graph


def test_interruption_cannot_publish_partial_success() -> None:
    graph = _example()
    facts = _accepted(graph)
    route = Route(Q, (Discharge(Q, B, S),))
    result = interrupted(C, graph, facts, route=route, cause="deadline")
    assert result.route and result.route.outcome == "incomplete"
    assert result.assessment.status == "unverifiable"
    assert not result.within_context_complete and not result.conclusion_settled
    assert not result.supports


type _Truth = tuple[set[Ref], set[Ref], set[Ref]]
_HEADS = (A, B)
_BODIES = ((), (A,), (B,), (A, B))


def _head_cases(head: Ref) -> list[tuple[bool, tuple[Support, ...]]]:
    """Each head has 16 optional negative subsets and 16 positive subsets or axiom status."""
    rules: list[Support] = []
    for body in _BODIES:
        rules.append(Support(Ref(f"{head}+{body}"), b"+", "positive", head, body))
    for body in _BODIES:
        rules.append(Support(Ref(f"{head}-{body}"), b"-", "negative", head, body))
    cases = []
    for mask in range(256):
        selected = tuple(rule for bit, rule in enumerate(rules) if mask & (1 << bit))
        cases.append((False, selected))
        if mask % 16 == 0:
            cases.append((True, selected))
    return cases


def _reference(rules: tuple[Support, ...], axioms: set[Ref]) -> _Truth:
    """Direct set-scanning reference algorithm from RFC 0004 section 3."""
    positive = [(rule.target, set(rule.premises)) for rule in rules if rule.sign == "positive"]
    negative = [(rule.target, set(rule.premises)) for rule in rules if rule.sign == "negative"]

    def ground(blocked: set[Ref]) -> set[Ref]:
        proved: set[Ref] = set()
        while True:
            heads = {head for head, body in positive if body <= proved}
            updated = proved | (heads - blocked - axioms)
            if updated == proved:
                return proved
            proved = updated

    def refuted(blocked: set[Ref]) -> set[Ref]:
        proved = ground(blocked)
        return {head for head, body in negative if body <= proved}

    low: set[Ref] = set()
    high = set(_HEADS)
    while True:
        newer = refuted(high), refuted(low)
        if newer == (low, high):
            return ground(high), low, high - low
        low, high = newer


def _three_valued(rules: tuple[Support, ...]) -> _Truth:
    """Evaluate disjunction by max, conjunction by min and negation by complement.

    The truth values are false (0), unknown (1) and true (2). Positive recursion
    starts from false. Challenges start unknown and refine until unchanged.
    """

    def disjoin(sign: str, values: dict[Ref, int]) -> dict[Ref, int]:
        results = dict.fromkeys(_HEADS, 0)
        for rule in rules:
            if rule.sign == sign:
                body = min((values[ref] for ref in rule.premises), default=2)
                results[rule.target] = max(results[rule.target], body)
        return results

    denials = dict.fromkeys(_HEADS, 1)
    while True:
        values = dict.fromkeys(_HEADS, 0)
        for _ in _HEADS:
            positives = disjoin("positive", values)
            values = {ref: min(positives[ref], 2 - denials[ref]) for ref in _HEADS}
        updates = disjoin("negative", values)
        if updates == denials:
            return (
                {ref for ref in _HEADS if values[ref] == 2},
                {ref for ref in _HEADS if denials[ref] == 2},
                {ref for ref in _HEADS if denials[ref] == 1},
            )
        denials = updates


def _compiled_model(rules: tuple[Support, ...], axioms: set[Ref]) -> _Truth:
    graph = {h: _statement(h, Kind.AXIOM if h in axioms else Kind.CLAIM) for h in _HEADS}
    for rule in rules:
        graph[rule.witness] = _rule(
            rule.witness, rule.target, *rule.premises, negative=rule.sign == "negative"
        )
    facts = _accepted(graph)
    meter = EvaluationOptions().meter
    bodies = compiler.normalize(graph, facts, meter)
    snapshot = Snapshot(graph[A], graph, facts, {}, bodies, False, None, None, meter)
    state, _ = compiler.infer(snapshot, bounds.solve)
    return (
        {h for h in _HEADS if state.usable(h).observed == Truth.TRUE},
        {h for h in _HEADS if state.negative(h).observed == Truth.TRUE},
        {h for h in _HEADS if state.negative(h).observed == Truth.UNDEFINED},
    )


def test_all_two_head_graphs_match_two_independent_models() -> None:
    count = 0
    for (axiom_a, rules_a), (axiom_b, rules_b) in product(_head_cases(A), _head_cases(B)):
        axioms = {ref for ref, axiom in ((A, axiom_a), (B, axiom_b)) if axiom}
        rules = rules_a + rules_b
        actual = _compiled_model(rules, axioms)
        assert actual == _reference(rules, axioms) == _three_valued(rules)
        count += 1
    assert count == 73_984


def test_failure_keeps_indirect_support_needed_for_conflict_discovery() -> None:
    graph = _example()
    graph[P] = _rule(P, A, B)
    facts = _accepted(graph)
    del facts[S]
    partial = evaluate(A, graph, facts)
    assert partial.conclusion_settled and not partial.within_context_complete
    assert partial.questions == (S,)
    assert not partial.conflicts
    assert evaluate(A, graph, _accepted(graph)).conflicts == (Conflict(A, (P,), (R,)),)


def test_missing_bindings_are_not_open_statements() -> None:
    graph = {Q: _rule(Q, C, B), C: _statement(C)}
    facts = {Q: Fact("incomplete", cause="missing_input", culprit=B)}
    result = evaluate(Q, graph, facts)
    assert result.assessment.status == "unverifiable"
    assert not result.assessment.remaining
    assert Obligation(B, "missing_input", "missing_input") in result.obligations
    assert all(row.kind != "open_claim" for row in result.obligations)


def test_shared_subderivation_is_checked_once_in_canonical_order() -> None:
    graph = _example()
    graph[Q] = _rule(Q, C, A, B)
    graph[S] = _rule(S, A)
    del graph[R]
    edges = (Discharge(Q, A, S), Discharge(Q, B, P), Discharge(P, A, S))
    facts = _accepted(graph)
    left = evaluate(C, graph, facts, route=Route(Q, edges))
    right = evaluate(C, graph, facts, route=Route(Q, tuple(reversed(edges))))
    assert left == right
    assert left.route and left.route.outcome == "closed"
    assert left.route.instances == ((P, b"P"), (Q, b"Q"), (S, b"S"))
    disconnected = evaluate(C, graph, facts, route=Route(Q, (Discharge(P, A, S),)))
    assert disconnected.route and disconnected.route.outcome == "failed"


def test_checked_rule_must_bind_all_endpoints_and_preserve_declared_footprint() -> None:
    graph = _example()
    facts = _accepted(graph)
    with pytest.raises(ValueError, match="missing checked instance"):
        evaluate(C, graph, {**facts, P: Fact("accepted", (A,))})
    with pytest.raises(ValueError, match="missing declared premise"):
        evaluate(C, graph, {**facts, P: Fact("accepted", instance=b"P")})
    with pytest.raises(ValueError, match="unbound premise"):
        evaluate(C, graph, {**facts, A: Fact("incomplete")})
    with pytest.raises(ValueError, match="unbound witness or target"):
        evaluate(C, graph, {**facts, C: Fact("incomplete")})


def test_standalone_proof_and_local_definition_have_no_statement_rules() -> None:
    graph = {
        A: replace(_statement(A, Kind.DEFINITION), declaration=None),
        P: replace(_statement(P, Kind.PROOF), dependencies=(A,)),
    }
    facts = _accepted(graph)
    definition = evaluate(A, graph, facts, route=Route(A))
    assert definition.assessment.status == "well_formed"
    assert definition.route and definition.route.outcome == "failed"
    proof = evaluate(P, graph, facts, route=Route(P))
    assert not proof.supports
    assert proof.assessment.status == "verified"
    assert proof.route and proof.route.outcome == "closed"


def test_checked_witness_cannot_drop_assumptions_inherited_from_imports() -> None:
    graph = _example()
    graph[Q] = replace(graph[Q], dependencies=(P,))
    facts = _accepted(graph)
    with pytest.raises(ValueError, match="missing inherited premise"):
        evaluate(C, graph, facts)

    facts[Q] = replace(facts[Q], premises=(A, B))
    result = evaluate(C, graph, facts)
    assert result.assessment.status == "well_formed"
    row = next(rule for rule in result.supports if rule.witness == Q)
    assert row.direct_premises == (B,) and row.premises == (A, B)
    assert row.grounding_round is None


def test_256_alternating_refutations_settle_with_the_complete_conflict_set() -> None:
    # Xi has a direct proof. For i > 0 its only refutation requires usable X(i-1).
    graph: dict[Ref, Artifact] = {}
    for i in range(256):
        claim = Ref(f"X{i}")
        proof = Ref(f"P{i}")
        graph[claim] = _statement(claim)
        graph[proof] = _rule(proof, claim)
        if i:
            denial = Ref(f"N{i}")
            graph[denial] = _rule(denial, claim, Ref(f"X{i - 1}"), negative=True)
    result = evaluate(Ref("X255"), graph, _accepted(graph))
    assert result.within_context_complete and result.conclusion_settled
    assert result.assessment.status == "failed"
    assert {c.target for c in result.conflicts} == {Ref(f"X{i}") for i in range(1, 256, 2)}
