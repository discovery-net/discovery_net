"""Van Gelder's alternating fixpoint with one indexed Horn closure per reduct."""

from collections import deque

from .model import Meter, Program, Truth, Work


class _Reduct:
    """Reuse the incidence index, counters and buffers across closure passes."""

    def __init__(self, program: Program, work: Work) -> None:
        self.work = work
        self.rules = program.rules
        self.users: list[list[int]] = []
        for _ in range(program.atom_count):
            work.spend()
            self.users.append([])
        for index, rule in enumerate(self.rules):
            work.spend()
            for atom in rule.requires:
                work.spend()
                self.users[atom].append(index)
        work.spend(len(self.rules) + program.atom_count)
        self.missing = [0] * len(self.rules)
        self.empty = bytes(program.atom_count)

    def close(self, blocked: bytearray, result: bytearray) -> int:
        """Write Γ(blocked) from scratch and return its cardinality."""
        self.work.spend(1 + len(result))
        result[:] = self.empty
        queue: deque[int] = deque()
        for index, rule in enumerate(self.rules):
            self.work.spend()
            if rule.unless is not None and blocked[rule.unless]:
                # A disabled rule never reaches zero as its premises arrive.
                self.missing[index] = -1
                continue
            self.missing[index] = len(rule.requires)
            if not rule.requires and not result[rule.head]:
                result[rule.head] = 1
                queue.append(rule.head)
        count = 0
        while queue:
            self.work.spend()
            self._propagate(queue.popleft(), queue, result)
            count += 1
        return count

    def _propagate(self, atom: int, queue: deque[int], result: bytearray) -> None:
        for index in self.users[atom]:
            self.work.spend()
            self.missing[index] -= 1
            if self.missing[index]:
                continue
            head = self.rules[index].head
            if not result[head]:
                result[head] = 1
                queue.append(head)

    def fixed_point(self) -> tuple[Truth, ...]:
        n = len(self.users)
        self.work.spend(2 * n)
        true = bytearray(n)
        possible = bytearray(n)
        previous = 0
        while True:
            upper = self.close(true, possible)
            lower = self.close(possible, true)
            # T grows and T ⊆ U. Either equality of sizes implies equality
            # of the respective sets, so neither bound can change again.
            if lower in (previous, upper):
                return _model(true, possible, self.work)
            previous = lower


def _model(true: bytearray, possible: bytearray, work: Work) -> tuple[Truth, ...]:
    result = []
    for atom in range(len(true)):
        work.spend()
        if true[atom]:
            result.append(Truth.TRUE)
        else:
            result.append(Truth.UNDEFINED if possible[atom] else Truth.FALSE)
    work.spend(len(result))
    return tuple(result)


def solve(program: Program, meter: Meter) -> tuple[Truth, ...]:
    """Evaluate the complete program. Each atom enters the queue once per pass."""
    n = program.atom_count
    # Incidence lists, three masks, queue, result, counters and rule indices.
    scratch = 4096 + 128 * n + 96 * len(program.rules) + 16 * program.premise_count
    with meter.reserve(scratch):
        work = Work(meter)
        work.spend()
        return _Reduct(program, work).fixed_point()
