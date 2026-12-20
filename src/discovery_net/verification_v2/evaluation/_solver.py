"""Dense-integer well-founded and completion-interval logic program solver.

Computes the exact three-valued well-founded model of a finite propositional
normal logic program where each rule has at most one negative literal, together
with sound lower/upper completion bounds for a pair ``required <= possible``.

This module imports only the Python standard library and ``..budget``. All
transient solver workspaces are reserved against the caller's ``Budget`` and
released on exit.
"""

from dataclasses import dataclass, field
from enum import IntEnum
from typing import Final

from ..budget import Budget

_WORK_BATCH: Final[int] = 32
_ATOM_BYTES: Final[int] = 64
_RULE_BYTES: Final[int] = 64
_PREMISE_BYTES: Final[int] = 16
_MARKED: Final[int] = 1


class Truth(IntEnum):
    """Three-valued well-founded truth level ordered as ``FALSE < UNDEFINED < TRUE``."""

    FALSE = 0
    UNDEFINED = 1
    TRUE = 2


class WorkTracker:
    """Batched cooperative work-unit meter backed by a shared ``Budget``."""

    __slots__ = ("_budget", "_pending")

    def __init__(self, budget: Budget) -> None:
        self._budget: Budget = budget
        self._pending: int = 0

    @property
    def budget(self) -> Budget:
        """Underlying budget receiving debited work units."""
        return self._budget

    def tick(self, units: int = 1) -> None:
        """Accumulates ``units`` of work and flushes once a full batch is ready."""
        self._pending += units
        if self._pending >= _WORK_BATCH:
            self.flush()

    def flush(self) -> None:
        """Charges all accumulated work units to the underlying budget immediately."""
        pending = self._pending
        if pending > 0:
            self._pending = 0
            self._budget.charge(pending)


@dataclass(frozen=True, slots=True)
class Rule:
    """Propositional normal rule ``head <- requires, not unless`` over dense atoms."""

    head: int
    requires: tuple[int, ...] = ()
    unless: int | None = None

    def __post_init__(self) -> None:
        if type(self.head) is not int or self.head < 0:
            raise ValueError("rule head must be a non-negative int")
        if type(self.requires) is not tuple:
            raise TypeError("rule requires must be a tuple of ints")
        prev = -1
        for atom in self.requires:
            if type(atom) is not int or atom <= prev:
                raise ValueError("rule requires must be strictly increasing non-negative ints")
            prev = atom
        if self.unless is not None and (type(self.unless) is not int or self.unless < 0):
            raise ValueError("rule unless must be None or a non-negative int")


def _validate_rule_bounds(rule: Rule, atom_count: int) -> int:
    if type(rule) is not Rule:
        raise TypeError("program rules must be Rule instances")
    if rule.head >= atom_count:
        raise ValueError("rule head out of range")
    if rule.requires and rule.requires[-1] >= atom_count:
        raise ValueError("rule premise out of range")
    if rule.unless is not None and rule.unless >= atom_count:
        raise ValueError("rule blocker out of range")
    return len(rule.requires)


@dataclass(frozen=True, slots=True)
class Program:
    """Finite normal logic program indexed over dense atom IDs ``0 .. atom_count - 1``."""

    atom_count: int
    rules: tuple[Rule, ...]
    premise_count: int = field(init=False)

    def __post_init__(self) -> None:
        if type(self.atom_count) is not int or self.atom_count < 0:
            raise ValueError("atom_count must be a non-negative int")
        if type(self.rules) is not tuple:
            raise TypeError("rules must be a tuple of Rule instances")
        total = 0
        for rule in self.rules:
            total += _validate_rule_bounds(rule, self.atom_count)
        object.__setattr__(self, "premise_count", total)


@dataclass(frozen=True, slots=True)
class Analysis:
    """Observed well-founded truth values and sound completion interval bounds."""

    observed: tuple[Truth, ...]
    lower: tuple[Truth, ...]
    upper: tuple[Truth, ...]


@dataclass(slots=True)
class _PassBuffers:
    remaining: list[int]
    derived: bytearray
    queue: list[int]


def _reduct_bytes(program: Program) -> int:
    return (
        program.atom_count * _ATOM_BYTES
        + len(program.rules) * _RULE_BYTES
        + program.premise_count * _PREMISE_BYTES
    )


class _Reduct:
    """Indexed Horn reduct supporting repeated monotone closures in O(V + E)."""

    __slots__ = (
        "_atom_count",
        "_dependents",
        "_facts",
        "_heads",
        "_premise_counts",
        "_unless",
        "_zeros",
    )

    def __init__(self, program: Program, work: WorkTracker) -> None:
        atom_count = program.atom_count
        rules = program.rules
        dep_lists: list[list[int]] = [[] for _ in range(atom_count)]
        facts: list[int] = []
        heads: list[int] = []
        unless: list[int | None] = []
        counts: list[int] = []
        for idx, rule in enumerate(rules):
            heads.append(rule.head)
            unless.append(rule.unless)
            req = rule.requires
            counts.append(len(req))
            if not req:
                facts.append(idx)
            for atom in req:
                dep_lists[atom].append(idx)
            work.tick(len(req) + 1)
        self._atom_count = atom_count
        self._heads = tuple(heads)
        self._unless = tuple(unless)
        self._premise_counts = tuple(counts)
        self._facts = tuple(facts)
        self._dependents = tuple(tuple(items) for items in dep_lists)
        self._zeros = bytes(atom_count)

    @property
    def atom_count(self) -> int:
        """Number of dense atoms in this indexed program."""
        return self._atom_count

    def _seed_facts(self, blocked: bytearray, buffers: _PassBuffers, work: WorkTracker) -> None:
        facts = self._facts
        work.tick(len(facts) + 1)
        heads = self._heads
        unless = self._unless
        derived = buffers.derived
        queue = buffers.queue
        for rule_idx in facts:
            blocker = unless[rule_idx]
            if blocker is not None and blocked[blocker]:
                continue
            head = heads[rule_idx]
            if not derived[head]:
                derived[head] = _MARKED
                queue.append(head)

    def _propagate_atom(self, atom: int, blocked: bytearray, buffers: _PassBuffers) -> int:
        deps = self._dependents[atom]
        if not deps:
            return 0
        heads = self._heads
        unless = self._unless
        remaining = buffers.remaining
        derived = buffers.derived
        queue = buffers.queue
        for rule_idx in deps:
            rem = remaining[rule_idx] - 1
            remaining[rule_idx] = rem
            if rem != 0:
                continue
            blocker = unless[rule_idx]
            if blocker is not None and blocked[blocker]:
                continue
            head = heads[rule_idx]
            if not derived[head]:
                derived[head] = _MARKED
                queue.append(head)
        return len(deps)

    def close(self, blocked: bytearray, result: bytearray, work: WorkTracker) -> None:
        """Computes the least Horn model of this program with ``blocked`` suppressed."""
        result[:] = self._zeros
        buffers = _PassBuffers(
            remaining=list(self._premise_counts),
            derived=result,
            queue=[],
        )
        self._seed_facts(blocked, buffers, work)
        queue = buffers.queue
        while queue:
            atom = queue.pop()
            visited = self._propagate_atom(atom, blocked, buffers)
            if visited:
                work.tick(visited)


def _alternating_fixpoint(reduct: _Reduct, work: WorkTracker) -> tuple[Truth, ...]:
    n = reduct.atom_count
    if n == 0:
        work.tick(1)
        return ()
    zeros = bytearray(n)
    lower = bytearray(n)
    upper = bytearray(n)
    previous = bytearray(n)
    reduct.close(zeros, upper, work)
    if not any(upper):
        return (Truth.FALSE,) * n
    while True:
        previous[:] = lower
        reduct.close(upper, lower, work)
        if lower in (previous, upper):
            break
        reduct.close(lower, upper, work)
        if upper == lower:
            break
    return tuple(
        Truth.TRUE if lo else (Truth.UNDEFINED if hi else Truth.FALSE)
        for lo, hi in zip(lower, upper, strict=True)
    )


def _solve_single(program: Program, work: WorkTracker) -> tuple[Truth, ...]:
    with work.budget.reserve(_reduct_bytes(program)):
        reduct = _Reduct(program, work)
        return _alternating_fixpoint(reduct, work)


def _build_doubled(required: Program, possible: Program, work: WorkTracker) -> Program:
    n = required.atom_count
    doubled_rules: list[Rule] = []
    for rule in required.rules:
        blocker = None if rule.unless is None else rule.unless + n
        doubled_rules.append(Rule(head=rule.head, requires=rule.requires, unless=blocker))
        work.tick(1)
    for rule in possible.rules:
        shifted = tuple(atom + n for atom in rule.requires)
        doubled_rules.append(Rule(head=rule.head + n, requires=shifted, unless=rule.unless))
        work.tick(len(rule.requires) + 1)
    return Program(atom_count=2 * n, rules=tuple(doubled_rules))


def solve(
    required: Program,
    possible: Program,
    *,
    budget: Budget,
    work: WorkTracker | None = None,
) -> Analysis:
    """Solves the observed well-founded model and sound completion interval bounds."""
    if type(required) is not Program or type(possible) is not Program:
        raise TypeError("required and possible must be Program instances")
    if type(budget) is not Budget:
        raise TypeError("budget must be a Budget instance")
    if required.atom_count != possible.atom_count:
        raise ValueError("required and possible programs must share atom_count")
    tracker = WorkTracker(budget) if work is None else work
    observed = _solve_single(required, tracker)
    if required is possible or required.rules == possible.rules:
        tracker.flush()
        return Analysis(observed=observed, lower=observed, upper=observed)
    n = required.atom_count
    with budget.reserve(_reduct_bytes(required) + _reduct_bytes(possible)):
        doubled = _build_doubled(required, possible, tracker)
        interval = _solve_single(doubled, tracker)
    tracker.flush()
    return Analysis(observed=observed, lower=interval[:n], upper=interval[n:])
