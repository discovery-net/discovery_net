"""Extended check of all ternary labelings of the two-claim signed rule family.

Run with DN_WFS_SWEEP=1 pytest -s tests/test_v2_inference_sweep.py.
"""

import os
from collections import Counter, defaultdict
from itertools import product
from math import prod

import pytest

from discovery_net.verification_v2.inference.bounds import solve
from discovery_net.verification_v2.inference.model import Envelope, Program, Rule
from tests.test_v2_inference import F, Model, RecordingMeter, T, U, oracle, subsets

type Alternatives = frozenset[frozenset[int]]
type Endpoints = tuple[Alternatives, Alternatives]
type Completions = frozenset[Alternatives]

# Heads 0..3 are positive A, positive B, negative A and negative B.
# Premise eligibility for A and B is always computed by the same two rules.
_ELIGIBILITY = (Rule(4, (0,), 2), Rule(5, (1,), 3))
_BODIES = tuple(frozenset(body) for body in subsets((4, 5)))


def _program(heads: tuple[Alternatives, ...]) -> Program:
    rules = tuple(Rule(h, tuple(sorted(body))) for h, group in enumerate(heads) for body in group)
    return Program(6, _ELIGIBILITY + rules)


def _minimal(group: Alternatives) -> Alternatives:
    # A larger conjunction cannot fire unless the smaller one does too.
    return frozenset(body for body in group if not any(other < body for other in group))


def _profiles() -> dict[Endpoints, Counter[Completions]]:
    """Group a head's 81 labelings by solver input, then by exact completion set."""
    profiles: dict[Endpoints, Counter[Completions]] = defaultdict(Counter)
    for possible in subsets(_BODIES):
        for required in subsets(possible):
            fixed = frozenset(required)
            pending = tuple(body for body in possible if body not in fixed)
            # Keep every intermediate resolution. An optional shorter body
            # can subsume another alternative only after it succeeds.
            resolutions = frozenset(_minimal(fixed.union(extra)) for extra in subsets(pending))
            endpoints = _minimal(fixed), _minimal(frozenset(possible))
            profiles[endpoints][resolutions] += 1
    assert len(profiles) == 20 and sum(map(len, profiles.values())) == 35
    return profiles


def _pack(model: Model) -> int:
    # Code each trit with two threshold bits, non-false and true.
    # Bitwise AND and OR then compute pointwise minimum and maximum.
    assert len(model) == 6
    code = {F: 0b00, U: 0b01, T: 0b11}
    return sum(code[value] << (2 * i) for i, value in enumerate(model))


def _missed(
    exact: dict[tuple[Alternatives, ...], int],
    domains: tuple[Completions, ...],
    lower: int,
    upper: int,
) -> bool:
    least, greatest = (1 << 12) - 1, 0
    for resolution in product(*domains):
        value = exact[resolution]
        least &= value
        greatest |= value
    assert not (lower & ~least or greatest & ~upper), (domains, lower, least, greatest, upper)
    # Count once per labeling if either eligibility trit is invariant but uncertified.
    return any(
        (lower ^ upper) & mask and not (least ^ greatest) & mask for mask in (0b11 << 8, 0b11 << 10)
    )


@pytest.mark.skipif(os.environ.get("DN_WFS_SWEEP") != "1", reason="extended ternary sweep")
def test_ternary_signed_rule_sweep() -> None:
    profiles = _profiles()
    complete = {lo for lo, _ in profiles}
    exact = {case: _pack(oracle(_program(case))) for case in product(complete, repeat=4)}
    labels = misses = representatives = 0
    for shape in product(profiles, repeat=4):
        required = tuple(lo for lo, _ in shape)
        possible = tuple(lo | hi for lo, hi in shape)  # keep required clauses in both
        result = solve(Envelope(_program(required), _program(possible)), RecordingMeter())
        assert _pack(result.observed) == exact[required]
        lower, upper = _pack(result.lower), _pack(result.upper)
        representatives += 1
        for cases in product(*(profiles[pair].items() for pair in shape)):
            multiplicity = prod(weight for _, weight in cases)
            labels += multiplicity
            domains = tuple(domain for domain, _ in cases)
            misses += multiplicity * _missed(exact, domains, lower, upper)
    print(f"{representatives:,} solver inputs, {labels:,} labelings, {misses:,} precision misses")
    assert (representatives, labels, misses) == (20**4, 3**16, 320_760)
