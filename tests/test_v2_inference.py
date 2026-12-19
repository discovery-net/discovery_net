"""Black-box checks of finite inference against a greatest-unfounded-set oracle."""

import shutil
import subprocess
import sys
from collections.abc import Generator, Iterator
from contextlib import contextmanager
from itertools import combinations, product
from pathlib import Path
from random import Random

import pytest

from discovery_net.verification_v2.inference.bounds import solve
from discovery_net.verification_v2.inference.model import Analysis, Envelope, Program, Rule, Truth

F, U, T = Truth.FALSE, Truth.UNDEFINED, Truth.TRUE
type Model = tuple[Truth, ...]


def subsets[Item](items: tuple[Item, ...]) -> Iterator[tuple[Item, ...]]:
    for size in range(len(items) + 1):
        yield from combinations(items, size)


def _unfounded(size: int, live: list[Rule]) -> set[int]:
    # A candidate is unfounded if every rule for one of its heads either
    # already has a false literal (excluded from live) or needs a member.
    result: set[int] = set()
    for subset in subsets(tuple(range(size))):
        if all(
            rule.head not in subset or any(atom in subset for atom in rule.requires)
            for rule in live
        ):
            result.update(subset)
    return result


def oracle(program: Program) -> Model:
    """Iterate immediate consequences and the union of all unfounded sets."""
    known: set[int] = set()
    false: set[int] = set()
    while True:
        live = [
            rule
            for rule in program.rules
            if rule.unless not in known and false.isdisjoint(rule.requires)
        ]
        consequences = {
            rule.head
            for rule in live
            if known.issuperset(rule.requires) and (rule.unless is None or rule.unless in false)
        }
        unfounded = _unfounded(program.atom_count, live)
        assert consequences.isdisjoint(unfounded)
        if (known, false) == (consequences, unfounded):
            return tuple(
                T if i in known else F if i in false else U for i in range(program.atom_count)
            )
        known, false = consequences, unfounded


class _Stopped(Exception):
    pass


class RecordingMeter:
    def __init__(self, stop: int | None = None) -> None:
        self.calls = self.work = self.live = self.peak = 0
        self.stop = stop

    def _checkpoint(self) -> None:
        self.calls += 1
        if self.calls == self.stop:
            raise _Stopped

    def charge(self, work: int) -> None:
        assert work >= 0
        self._checkpoint()
        self.work += work

    @contextmanager
    def reserve(self, size: int) -> Generator[None, None, None]:
        assert size >= 0
        self._checkpoint()
        self.live += size
        self.peak = max(self.peak, self.live)
        try:
            yield
        finally:
            self.live -= size


def _contains(result: Analysis, model: Model) -> bool:
    return all(
        lo <= value <= hi for lo, value, hi in zip(result.lower, model, result.upper, strict=True)
    )


@pytest.mark.parametrize("requires", [(-1,), (2, 1), (1, 1)])
def test_rule_body_requires_canonical_ids(requires: tuple[int, ...]) -> None:
    with pytest.raises(ValueError):
        Rule(0, requires)


@pytest.mark.parametrize("rule", [Rule(1, ()), Rule(0, (1,)), Rule(0, (), 1)])
def test_program_rejects_out_of_range_atoms(rule: Rule) -> None:
    with pytest.raises(ValueError):
        Program(1, (rule,))


def test_envelopes_preserve_the_universe_and_required_clauses() -> None:
    required = Program(1, (Rule(0, ()),))
    with pytest.raises(ValueError):
        Envelope(required, Program(2, required.rules))
    with pytest.raises(ValueError):
        Envelope(required, Program(1, (Rule(0, (), 0),)))
    empty = Program(0, ())
    result = solve(Envelope(empty, empty), RecordingMeter())
    assert result.observed == result.lower == result.upper == ()


def test_certifies_all_six_interval_shapes() -> None:
    # Atom 1 has an intrinsic negative cycle. An optional use of that
    # cycle gives atom 3 an upper bound of undefined, even with a pending check.
    base = (Rule(1, (), 1), Rule(2, ()), Rule(4, (1,)))
    added = (Rule(3, (1,)), Rule(4, ()), Rule(5, ()))
    result = solve(Envelope(Program(6, base), Program(6, base + added)), RecordingMeter())
    assert result.observed == result.lower == (F, U, T, F, U, F)
    assert result.upper == (F, U, T, U, T, T)


def test_every_envelope_of_eight_two_atom_rules() -> None:
    # Every assignment of absent, required and optional to eight rules.
    rules = tuple(
        rule
        for h in (0, 1)
        for rule in (Rule(h, ()), Rule(h, (1 - h,)), Rule(h, (), h), Rule(h, (), 1 - h))
    )
    models = {fixed: oracle(Program(2, fixed)) for fixed in subsets(rules)}
    checked = 0
    envelopes = ((r, p) for p in subsets(rules) for r in subsets(p))
    for required, possible in envelopes:
        data = Envelope(Program(2, required), Program(2, possible))
        result = solve(data, RecordingMeter())
        assert result.observed == models[required], data
        if required == possible:
            assert result.lower == result.upper == result.observed
        for completion in _completions(required, possible):
            assert _contains(result, models[completion]), (data, completion)
            checked += 1
    assert checked == 4**8


def _completions(
    required: tuple[Rule, ...], possible: tuple[Rule, ...]
) -> Iterator[tuple[Rule, ...]]:
    pending = tuple(rule for rule in possible if rule not in required)
    for extra in subsets(pending):
        yield tuple(rule for rule in possible if rule in required or rule in extra)


def test_prefixes_with_unknown_inherited_premises() -> None:
    random = Random(137)
    eligibility = (Rule(4, (0,), 2), Rule(5, (1,), 3))
    signed = tuple(Rule(head, body) for head in range(4) for body in subsets((4, 5)))
    for _ in range(100):
        fixed = eligibility + tuple(random.sample(signed, 4))
        pending = tuple(random.sample(signed, 3))
        # Success may reveal extra inherited premises. Failure contributes no rule.
        choices = [
            (None, *(r for r in signed if r.head == p.head and set(r.requires) >= set(p.requires)))
            for p in pending
        ]
        before = solve(Envelope(Program(6, fixed), Program(6, fixed + pending)), RecordingMeter())
        assert before.observed == oracle(Program(6, fixed))
        permuted = Envelope(Program(6, fixed[::-1]), Program(6, pending[::-1] + fixed))
        assert solve(permuted, RecordingMeter()) == before
        for resolved in product(*choices):
            exact = fixed + tuple(rule for rule in resolved if rule is not None)
            assert _contains(before, oracle(Program(6, exact))), (fixed, pending, resolved)
        for i, options in enumerate(choices, start=1):
            accepted = random.choice(options)
            fixed += (accepted,) if accepted is not None else ()
            after = solve(
                Envelope(Program(6, fixed), Program(6, fixed + pending[i:])), RecordingMeter()
            )
            assert _contains(before, after.lower) and _contains(before, after.upper)
            assert _contains(after, after.observed)
            assert after.observed == oracle(Program(6, fixed))
            before = after
        assert before.lower == before.upper == before.observed


def test_correlated_challenges_can_leave_a_stable_conclusion_uncertified() -> None:
    # Issue 137. A, B and C have support. B and C jointly deny A, C denies B.
    # Atoms 0..3 are supports, 4..7 denials, 8..11 eligible premises A..D.
    base = (
        Rule(0, ()),
        Rule(1, ()),
        Rule(2, ()),
        Rule(3, (8,)),
        Rule(4, (9, 10)),
        Rule(5, (10,)),
        *(Rule(8 + i, (i,), 4 + i) for i in range(4)),
    )
    required = Program(12, base)
    possible = Program(12, (*base, Rule(6, ())))
    result = solve(Envelope(required, possible), RecordingMeter())
    assert result.observed[11] == oracle(required)[11] == oracle(possible)[11] == T
    assert (result.lower[11], result.upper[11]) == (F, T)
    # An unknown body has the same empty guaranteed subset. Requiring A
    # on success would create an unresolved cycle and change the exact answer.
    inherited = oracle(Program(12, (*base, Rule(6, (8,)))))
    assert inherited[11] == U
    assert _contains(result, inherited)


def test_meter_interruption_releases_every_reservation() -> None:
    base = Program(3, (Rule(1, (), 0), Rule(2, (1,))))
    data = Envelope(base, Program(3, (*base.rules, Rule(0, ()))))
    complete = RecordingMeter()
    answer = solve(data, complete)
    assert complete.live == 0 and complete.work > 0 and complete.peak > 0
    for stop in range(1, complete.calls + 1):
        cut = RecordingMeter(stop)
        with pytest.raises(_Stopped):
            solve(data, cut)
        assert cut.live == 0
    assert solve(data, RecordingMeter()) == answer


def test_doubled_solver_runs_without_any_discovery_net_modules(tmp_path: Path) -> None:
    src = Path(__file__).parents[1] / "src" / "discovery_net" / "verification_v2" / "inference"
    shutil.copytree(src, tmp_path / "standalone_rules")
    script = """
import sys
from contextlib import nullcontext
sys.path.insert(0, sys.argv[1])
from standalone_rules.model import Program, Rule, Envelope, Truth
from standalone_rules.bounds import solve

class Meter:
    def charge(self, work):
        assert work >= 0

    def reserve(self, size):
        assert size >= 0
        return nullcontext()

fixed = (Rule(0, (), unless=1),)
result = solve(Envelope(Program(2, fixed), Program(2, (*fixed, Rule(1, ())))), Meter())
assert result.observed == (Truth.TRUE, Truth.FALSE)
assert result.lower == (Truth.FALSE, Truth.FALSE)
assert result.upper == (Truth.TRUE, Truth.TRUE)
assert "discovery_net" not in sys.modules
"""
    subprocess.run([sys.executable, "-I", "-S", "-c", script, str(tmp_path)], check=True)
