"""Choose a bounded batch from the current assessment's live questions."""

from dataclasses import dataclass
from heapq import nsmallest
from typing import Literal, NamedTuple

from .assessment.model import Purpose, Question
from .contracts import Ref
from .inference.model import Meter, Work

_NAMED_BATCH = 128
_WINDOW = 16


@dataclass(frozen=True, slots=True)
class Batch:
    """One optional attempt or a set of independently ready selected witnesses."""

    refs: tuple[Ref, ...]
    kind: Literal["named", "probe", "full", "metadata"]


type Choice = Batch | Literal["settled", "incomplete", "candidate_limit"]


class _Rank(NamedTuple):
    tier: int
    turn: int
    priority: int
    goal: Ref
    hint: int
    witness: Ref


def _priority(purposes: Purpose) -> int:
    if purposes & Purpose.DECISIVE_CHALLENGE:
        return 0
    if purposes & Purpose.UNRESOLVED_SUPPORT:
        return 1
    # Checking a witness also acquires its statement. Exhaust direct
    # alternatives before spending a turn on a standalone prerequisite.
    if purposes & Purpose.REQUIRED_INPUT:
        return 2
    return 3


def _named(questions: tuple[Question, ...], work: Work) -> Batch | None:
    """Keep selected work independent of optional attempt limits and hint order."""
    children = []
    for row in questions:
        work.spend()
        if row.purposes & Purpose.SELECTED_ROOT:
            return Batch((row.witness,), "named")
        if row.purposes & Purpose.SELECTED_WITNESS:
            children.append(row.witness)
    if not children:
        return None
    work.spend(len(children) * (1 + _NAMED_BATCH.bit_length()))
    return Batch(tuple(nsmallest(_NAMED_BATCH, children)), "named")


class Scheduler:
    """Round-robin among live goals, reserving a turn for a limited probe."""

    def __init__(self, *, hints: tuple[Ref, ...], max_candidates: int, meter: Meter) -> None:
        self._work = Work(meter)
        self._work.spend(len(hints))
        self._hints: dict[Ref, int] = {}
        for hint in hints:
            self._hints.setdefault(hint, len(self._hints))
        self._remaining = max_candidates
        self._probes = 0
        self._deferred: set[Ref] = set()
        self._retried: set[Ref] = set()
        # One turn per goal in the coordinator's reserved context. A newly
        # exposed chain cannot repeatedly jump ahead of an older live goal.
        self._turn: dict[Ref, int] = {}
        self._next_turn = 0

    def defer(self, ref: Ref) -> None:
        """Only a limited short probe may still need a full attempt."""
        if not self._deferred:
            # Earlier definitive rejections cannot consume the first live
            # retry's opportunity to sample a later alternative.
            self._probes = 1
        self._deferred.add(ref)

    def _rank(self, question: Question) -> _Rank:
        priority = _priority(question.purposes)
        # Decisive challenges win a tie with unresolved support. A chain of
        # freshly exposed challenges still joins behind older live goals.
        return _Rank(
            max(1, priority),
            self._turn.setdefault(question.goal, self._next_turn),
            priority,
            question.goal,
            self._hints.get(question.witness, len(self._hints)),
            question.witness,
        )

    def _best(
        self, questions: tuple[Question, ...], blocked: frozenset[Ref]
    ) -> tuple[_Rank | None, _Rank | None]:
        """Keep only the best fresh and deferred turns during the scan."""
        fresh: _Rank | None = None
        retry: _Rank | None = None
        for row in questions:
            self._work.spend()
            if row.witness in self._retried or row.witness in blocked:
                continue
            rank = self._rank(row)
            if row.witness in self._deferred:
                retry = rank if retry is None else min(rank, retry)
            else:
                fresh = rank if fresh is None else min(rank, fresh)
        return fresh, retry

    def _metadata(self, questions: tuple[Question, ...], blocked: frozenset[Ref]) -> Choice:
        """Inspect a blocked frontier together when no candidate can run.

        One turn can reveal independent prerequisite checks, even when many
        candidate closures all lack the same input.
        """
        self._work.spend(len(questions))
        failures = [row.witness for row in questions if row.witness in blocked]
        if not failures:
            return "incomplete"
        self._work.spend(len(failures) * (1 + len(failures).bit_length()))
        self._remaining -= 1
        return Batch(tuple(sorted(failures)), "metadata")

    def select(
        self, questions: tuple[Question, ...], *, blocked: frozenset[Ref] = frozenset()
    ) -> Choice:
        """Recheck relevance before any attempt, even a previously limited one."""
        if not questions:
            return "settled"
        if named := _named(questions, self._work):
            return named
        if not self._remaining:
            return "candidate_limit"
        fresh, retry = self._best(questions, blocked)
        # Probe a range before repeating work. A two-attempt search still
        # gives a later fresh witness its chance after a limited first probe.
        reserve = self._remaining == 1 and self._probes >= 2
        if retry is not None and (fresh is None or reserve or self._probes >= _WINDOW):
            chosen = retry
            self._deferred.remove(chosen.witness)
            self._retried.add(chosen.witness)
            self._probes = 0
            batch = Batch((chosen.witness,), "full")
        elif fresh is not None:
            chosen = fresh
            self._probes += 1
            batch = Batch((chosen.witness,), "probe")
        else:
            return self._metadata(questions, blocked)

        self._turn[chosen.goal] = self._next_turn + 1
        self._next_turn += 2
        self._remaining -= 1
        return batch
