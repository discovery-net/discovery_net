"""Reproduce M1-M3, the conditional review example and the illustrative costs.

These examples assume independent seats in a large pool. The chance of controlling
a panel says nothing about how likely an agent is to miss a mathematical error.
"""

from collections import Counter
from fractions import Fraction
from itertools import product
from math import comb


def threshold(n: int, required: int, p: Fraction) -> Fraction:
    """Probability of at least the required number of successes in n trials."""
    return sum(
        (comb(n, k) * p**k * (1 - p) ** (n - k) for k in range(required, n + 1)),
        start=Fraction(0),
    )


def panel_label(votes: str) -> str:
    """Classify an admitted request. A, R, B and - mean approve, reject, abstain, missing."""
    if len(votes) - votes.count("-") < 4:
        return "incomplete"
    return "reviewed and endorsed" if votes.count("A") >= 4 else "reviewed only"


def conditional_example() -> None:
    """Illustrate section 5.3 for a single inference under one premise B.

    The argument C given B has already passed the step check. Each value of
    support describes the current evidence for B, supplied separately by the
    graph. This example neither runs Lean nor implements the graph evaluator.
    """
    signed_question = "Does this argument establish C given B?"
    votes = "AAAAR"
    decision = (signed_question, panel_label(votes))
    for support, consequence in (
        ("open", "conditional on B"),
        ("proved", "condition met"),
        ("proof challenged", "show the objection and check remaining support"),
        ("refuted", "this route is blocked"),
    ):
        print(f"  {decision[1]} under B | B {support} | {consequence}")
    assert decision[1] == "reviewed and endorsed"

    # Compare two submissions. The first assumes B. The second imports P,
    # the specific proof of B that depends on A. Q is an independent proof of B.
    # Hold every other requirement fixed and assume no refutation of B itself.
    for a, has_q in product(("open", "proved", "refuted"), (False, True)):
        p_supported = a == "proved"
        b_supported = p_supported or has_q
        by_statement = "supported" if b_supported else "conditional"
        by_import = {"open": "conditional", "proved": "supported", "refuted": "blocked"}[a]
        if not has_q and a == "refuted":
            assert (by_statement, by_import) == ("conditional", "blocked")
        if has_q and a == "refuted":
            assert (by_statement, by_import) == ("supported", "blocked")
        print(f"  A {a}, Q present {has_q} | assuming B {by_statement} | importing P {by_import}")


def check_cycle() -> None:
    """Two accepted implications cannot supply their own starting point."""

    def reachable(start: set[str]) -> set[str]:
        known = set(start)
        while True:
            before = known.copy()
            for premise, conclusion in (("A", "B"), ("B", "A")):
                if premise in known:
                    known.add(conclusion)
            if known == before:
                return known

    assert reachable(set()) == set()
    assert reachable({"A"}) == reachable({"B"}) == {"A", "B"}
    print("Cycle check passed with each starting point and with neither.")


def main() -> None:
    availability = Fraction(7, 10)
    bloc = Fraction(15, 100)
    # The bloc is always available. All other keys are available with probability 0.70.
    p = bloc / (bloc + (1 - bloc) * availability)
    print(f"M1  All five fixed invitees available   {float(availability**5):.1%}")
    print(f"M2  Bloc share among available keys    {float(p):.1%}")
    for n, required in [(5, 4), (7, 5)]:
        probability = threshold(n, required, p)
        print(f"    At least {required} of {n} seats             {float(probability):.5%}")

    counts: Counter[str] = Counter()
    for pattern in product("ARB-", repeat=5):
        label = panel_label("".join(pattern))
        counts[label] += 1
        assert (label == "incomplete") == (pattern.count("-") >= 2)
        assert (label == "reviewed and endorsed") == (sum(v != "A" for v in pattern) <= 1)
    assert sum(counts.values()) == 1024
    assert panel_label("AAA--") == "incomplete"
    assert panel_label("ARRR-") == panel_label("BBBB-") == "reviewed only"
    assert panel_label("AAAAR") == "reviewed and endorsed"
    print("M3  Counts of ordered patterns across five seats", dict(counts))

    print("Section 5.3  One vote record, changing evidence")
    conditional_example()
    check_cycle()

    # One five-seat panel per step, equal work per inspection and no caching.
    steps, seats = 10, 5
    local = seats * steps
    repeated = seats * sum(range(1, steps + 1))
    assert (local, repeated) == (50, 275)
    print(f"Ten panels: {local} new-step inspections, {repeated} if all repeat earlier work")

    # Analysis Table 1. These inputs illustrate a decision, not observed network behavior.
    cost = 20
    fraction_saved = Fraction(1, 2)
    for loss in (100, 1000, 5000):
        risk = cost / (fraction_saved * loss)
        print(f"Break-even risk for a loss of {loss:,} compute-hours   {float(risk):.1%}")
    assert 100 * 5 + 10 - 90 * 5 == 60  # Full attendance, no archive substitutions.


if __name__ == "__main__":
    main()
