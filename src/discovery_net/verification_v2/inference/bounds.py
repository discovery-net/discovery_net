"""Bound truth across completions by crossing default negation between two copies."""

from .model import Analysis, Envelope, Meter, Program, Rule, Work
from .well_founded import solve as exact


def _copy(rule: Rule, same: int, opposite: int, work: Work) -> Rule:
    work.spend()
    unless = None if rule.unless is None else rule.unless + opposite
    body = rule.requires
    if same:
        shifted = []
        for atom in body:
            work.spend()
            shifted.append(atom + same)
        work.spend(len(body))
        body = tuple(shifted)
    work.spend(len(body))  # Check the canonical body in Rule.
    return Rule(rule.head + same, body, unless)


def _doubled(data: Envelope, work: Work) -> Program:
    n = data.required.atom_count
    rules = [_copy(rule, 0, n, work) for rule in data.required.rules]
    rules.extend(_copy(rule, n, 0, work) for rule in data.possible.rules)
    work.spend(2 * len(rules))  # Materialize the tuple and validate the program.
    return Program(2 * n, tuple(rules))


def solve(data: Envelope, meter: Meter) -> Analysis:
    """The lower reduct sees upper blockers, and the upper sees lower blockers."""
    observed = exact(data.required, meter)
    if not data.has_optional_rules:
        return Analysis(observed, observed, observed)

    n = data.required.atom_count
    copies = len(data.required.rules) + len(data.possible.rules)
    # The lower bodies are shared. Reserve shifted upper bodies and both
    # copies of the rules, plus the model and both projections.
    scratch = 1024 + 192 * copies + 48 * data.possible.premise_count + 40 * n
    with meter.reserve(scratch):
        work = Work(meter)
        model = exact(_doubled(data, work), meter)
        work.spend(2 * n)
        return Analysis(observed, model[:n], model[n:])
