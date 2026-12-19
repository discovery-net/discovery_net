"""Measure the distinction between admitting a graph and reassessing its selected slice."""

from dataclasses import replace

from discovery_net.verification_v2 import Kind, LimitExceeded, VerificationRequest
from discovery_net.verification_v2.api import Engine, RunOptions, VerificationReport
from discovery_net.verification_v2.context import ContextIndex, build_index
from discovery_net.verification_v2.evidence import Rejected
from discovery_net.verification_v2.resources import Budget, Limits

from ._synthetic import B, S, SyntheticExecution, example, import_proof, request, witness


def test_disconnected_edges_are_admitted_once_but_do_not_fill_evaluation_scratch() -> None:
    parents = tuple(
        example(f"Input{i}", Kind.DEFINITION, f"Input{i}.lean", "input", "", "") for i in range(64)
    )
    edges = tuple(parent.ref for parent in parents)
    branches = tuple(
        example(f"Branch{i}", Kind.DEFINITION, f"Branch{i}.lean", "branch", "", "")
        for i in range(256)
    )
    branches = tuple(
        replace(branch, artifact=replace(branch.artifact, dependencies=edges))
        for branch in branches
    )
    wrong = witness("Wrong", B)
    blocked = import_proof(witness("Blocked", B), wrong)
    small = request(B, B, S, wrong, blocked)
    large = request(B, B, S, wrong, blocked, *parents, *branches)
    index = build_index(large)
    assert isinstance(index, ContextIndex)
    assert index.direct_edge_count == len(branches) * len(parents) + 4
    assert index.consumers_by_input[parents[0].ref] == tuple(row.ref for row in branches)

    def check(graph: VerificationRequest, admitted: ContextIndex) -> VerificationReport:
        execution = SyntheticExecution(B, S, wrong)
        execution.failures[wrong.ref] = Rejected("wrong_target")
        limits = Limits(transient_bytes=admitted.retained_bytes + 2 * 1024 * 1024)
        result = Engine(execution, limits=limits).verify(graph, run=RunOptions(hints=(wrong.ref,)))
        assert isinstance(result, VerificationReport)
        return result

    small_index = build_index(small)
    assert isinstance(small_index, ContextIndex)
    expected = check(small, small_index)
    actual = check(large, index)
    assert actual.context_digest != expected.context_digest
    assert actual.assessment == expected.assessment
    assert actual.assessment.status == "verified"
    assert actual.observations == expected.observations
    assert set(dict(actual.observations)) == {B.ref, S.ref, wrong.ref}
    assert actual.rejected_inputs == expected.rejected_inputs == ((blocked.ref, wrong.ref),)


def test_cancelled_admission_keeps_its_operational_cause() -> None:
    budget = Budget(Limits(), stage="operation", cancelled=lambda: True)
    assert build_index(request(B, B), budget=budget) == LimitExceeded("context", "cancelled")
