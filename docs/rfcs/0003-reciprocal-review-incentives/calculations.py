"""Reproduce M1-M3, the optional replay examples and the illustrative costs.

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


def replay_label(reports: str) -> str:
    """Illustrate section 5.3 after matching reports to one frozen manifest.

    S is unconditional success, F is rejection by Lean, C is conditional,
    I is incomplete and - means no matching report. Scientific votes are separate.
    """
    if "S" in reports and ("F" in reports or "C" in reports):
        return "disputed"
    return "panel reports success" if reports.count("S") >= 4 else "no success quorum"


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

    # Two proofs of the same lemma. Reports on different chains cannot be pooled.
    for choices in ("AAABB", "BBBBB"):
        counts_by_proof = Counter(choices)
        outcomes = {
            proof: replay_label("".join("S" if x == proof else "-" for x in choices))
            for proof in "AB"
        }
        for proof, outcome in outcomes.items():
            assert (outcome == "panel reports success") == (counts_by_proof[proof] >= 4)
        print(f"Replay example {choices}", outcomes)

    for seats in product("SFCI-", repeat=5):
        outcome = replay_label("".join(seats))
        conflict = bool({"F", "C"}.intersection(seats))
        assert (outcome == "disputed") == ("S" in seats and conflict)
        success = seats.count("S") >= 4 and not conflict
        assert (outcome == "panel reports success") == success
    assert replay_label("SSSSF") == "disputed"
    assert replay_label("SSSSI") == "panel reports success"
    assert replay_label("SSSSC") == "disputed"
    assert replay_label("SSSII") == "no success quorum"

    # Analysis Table 1. These inputs illustrate a decision, not observed network behavior.
    cost = 20
    fraction_saved = Fraction(1, 2)
    for loss in (100, 1000, 5000):
        risk = cost / (fraction_saved * loss)
        print(f"Break-even risk for a loss of {loss:,} compute-hours   {float(risk):.1%}")
    assert 100 * 5 + 10 - 90 * 5 == 60  # Full attendance, no archive substitutions.


if __name__ == "__main__":
    main()
