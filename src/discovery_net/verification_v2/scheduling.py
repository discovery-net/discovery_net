"""Choose a bounded batch from the fresh questions of one assessment."""

from collections import Counter

from .assessment.model import Purpose, Question
from .contracts import Ref
from .inference.model import Meter

_NAMED_BATCH = 128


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


def _named(questions: tuple[Question, ...]) -> tuple[Ref, ...]:
    """Reassess the root's exact body before acquiring its discharges."""
    children: list[Ref] = []
    for row in questions:
        if row.purposes & Purpose.SELECTED_ROOT:
            return (row.witness,)
        if row.purposes & Purpose.SELECTED_WITNESS and len(children) < _NAMED_BATCH:
            children.append(row.witness)
    return tuple(children)


class Scheduler:
    """Remember goal turns across reassessments, independently of discovery order."""

    def __init__(self, *, hints: tuple[Ref, ...], max_candidates: int, meter: Meter) -> None:
        self._hints = hints
        self._remaining = max_candidates
        self._meter = meter
        # At most one entry per goal in the coordinator's reserved context.
        self._attempts: Counter[Ref] = Counter()

    def select(self, questions: tuple[Question, ...]) -> tuple[Ref, ...] | None:
        """Return fresh refs, an empty batch for no work, or None at the candidate cap."""
        if not questions:
            return ()
        self._meter.charge(len(questions))
        if named := _named(questions):
            return named
        if not self._remaining:
            return None

        # Hints only break ties within one goal at equal relevance. Remember
        # the first occurrence if the caller repeats a hint.
        self._meter.charge(len(questions) + len(self._hints))
        with self._meter.reserve(96 * len(self._hints)):
            order: dict[Ref, int] = {}
            for i, hint in enumerate(self._hints):
                order.setdefault(hint, i)

            def rank(row: Question) -> tuple[int, int, Ref, int, Ref]:
                return (
                    _priority(row.purposes),
                    self._attempts[row.goal],
                    row.goal,
                    order.get(row.witness, len(self._hints)),
                    row.witness,
                )

            chosen = min(questions, key=rank)
        self._attempts[chosen.goal] += 1
        self._remaining -= 1
        return (chosen.witness,)
