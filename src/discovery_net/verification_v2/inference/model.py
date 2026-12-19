"""Immutable rules and results at the boundary of the inference kernel."""

from collections.abc import Callable
from contextlib import AbstractContextManager
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Protocol


class Truth(IntEnum):
    """Truth order used by interval endpoints."""

    FALSE = 0
    UNDEFINED = 1
    TRUE = 2


def _check_id(atom: int) -> None:
    if type(atom) is not int or atom < 0:
        raise ValueError("atom IDs must be nonnegative integers")


@dataclass(frozen=True, slots=True)
class Rule:
    """A conjunction of positive atoms and at most one default negation."""

    head: int
    requires: tuple[int, ...]
    unless: int | None = None

    def __post_init__(self) -> None:
        _check_id(self.head)
        if self.unless is not None:
            _check_id(self.unless)
        if not isinstance(self.requires, tuple):
            raise ValueError("rule body must be a tuple")
        previous = -1
        for atom in self.requires:
            _check_id(atom)
            if atom <= previous:
                raise ValueError("positive atoms must be strictly increasing")
            previous = atom


@dataclass(frozen=True, slots=True)
class Program:
    """Atoms range over [0, atom_count), including atoms with no defining rules."""

    atom_count: int
    rules: tuple[Rule, ...]
    premise_count: int = field(init=False, repr=False)

    def __post_init__(self) -> None:
        if type(self.atom_count) is not int or self.atom_count < 0:
            raise ValueError("atom count must be a nonnegative integer")
        if not isinstance(self.rules, tuple):
            raise ValueError("rules must be a tuple")
        count = 0
        for rule in self.rules:
            if not isinstance(rule, Rule):
                raise ValueError("program entries must be rules")
            if (
                rule.head >= self.atom_count
                or (rule.unless is not None and rule.unless >= self.atom_count)
                or (rule.requires and rule.requires[-1] >= self.atom_count)
            ):
                raise ValueError("atom ID outside program")
            count += len(rule.requires)
        object.__setattr__(self, "premise_count", count)


@dataclass(frozen=True, slots=True)
class Envelope:
    """The compiler budgets both programs and temporary rule sets at construction."""

    required: Program
    possible: Program
    has_optional_rules: bool = field(init=False, repr=False)

    def __post_init__(self) -> None:
        if not isinstance(self.required, Program) or not isinstance(self.possible, Program):
            raise ValueError("envelope entries must be programs")
        if self.required.atom_count != self.possible.atom_count:
            raise ValueError("both programs must use the same atoms")
        if self.required == self.possible:
            object.__setattr__(self, "has_optional_rules", False)
            return
        required = set(self.required.rules)
        possible = set(self.possible.rules)
        if not required <= possible:
            raise ValueError("possible program omits a required rule")
        object.__setattr__(self, "has_optional_rules", len(required) < len(possible))


@dataclass(frozen=True, slots=True)
class Analysis:
    """Observed well-founded model and certified bounds over all completions."""

    observed: tuple[Truth, ...]
    lower: tuple[Truth, ...]
    upper: tuple[Truth, ...]


class Meter(Protocol):
    def charge(self, _work: int, /) -> None: ...
    def reserve(self, _size: int, /) -> AbstractContextManager[object]: ...


type Solver = Callable[[Envelope, Meter], Analysis]


class Work:
    """Prepay small, fixed groups of visits, checking cancellation at each refill."""

    _BATCH = 32

    def __init__(self, meter: Meter) -> None:
        self._meter = meter
        self._credit = 0

    def spend(self, visits: int = 1) -> None:
        if visits > self._credit:
            units = (visits - self._credit + self._BATCH - 1) // self._BATCH
            self._meter.charge(units)
            self._credit += units * self._BATCH
        self._credit -= visits
