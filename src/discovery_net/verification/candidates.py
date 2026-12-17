"""Find reachable evidence and rotate finite probes independently of execution."""

import math
import time
from collections import defaultdict, deque
from collections.abc import Callable, Mapping
from dataclasses import dataclass

from discovery_net.knowledge_graph import ArtifactRef as Ref
from discovery_net.knowledge_graph import LeanRole

from .lookup import ContributionLookup


@dataclass(frozen=True)
class SearchBudget:
    """Maximum probe duration and number of escalations per invocation."""

    seconds: float = 5.0
    retries: int = 2

    def __post_init__(self) -> None:
        if not math.isfinite(self.seconds) or self.seconds <= 0 or self.retries < 0:
            raise ValueError("invalid probe budget")


@dataclass
class Search:
    cursor: int = 0
    retry: int = 0


@dataclass(frozen=True)
class Outcome:
    complete: bool
    attempted: tuple[Ref, ...]


def probe(
    refs: tuple[Ref, ...],
    hints: tuple[Ref, ...],
    state: Search,
    attempt: Callable[[Ref, float], bool],
    end: float,
    clock: Callable[[], float] = time.monotonic,
    budget: SearchBudget = SearchBudget(),
) -> Outcome:
    """Try each candidate once before escalating incomplete probes, within the deadline."""
    queue = list(dict.fromkeys((*hints, *refs[state.cursor :], *refs[: state.cursor])))
    positions = {r: i for i, r in enumerate(refs)}
    failures = []
    done: list[Ref] = []
    for ref in queue:
        now = clock()
        if now >= end:
            return Outcome(False, tuple(done))
        if ref not in hints:
            state.cursor = (positions[ref] + 1) % len(refs)
        if not attempt(ref, end if ref in hints else min(end, now + budget.seconds)):
            failures.append(ref)
        done.append(ref)
    remaining = len(failures)
    for _ in range(min(len(failures), budget.retries)):
        if clock() >= end:
            break
        ref = failures[state.retry % len(failures)]
        state.retry += 1
        remaining -= int(attempt(ref, end))
    return Outcome(remaining == 0, tuple(done))


def _fair(groups: dict[bytes, deque[Ref]]) -> tuple[Ref, ...]:
    active = deque(groups.values())
    order = []
    while active:
        bucket = active.popleft()
        order.append(bucket.popleft())
        if bucket:
            active.append(bucket)
    return tuple(order)


def discover(
    lookup: ContributionLookup, root: Ref, hints: Mapping[Ref, Ref], check: Callable[[], None]
) -> tuple[Ref, ...]:
    """Traverse only pinned prerequisites and the alternative witness graph."""
    index: dict[Ref, list[Ref]] = defaultdict(list)
    for ref, c in lookup.all_contributions():
        check()
        if c.lean and c.lean.target:
            index[c.lean.target].append(ref)
    todo = [root]
    seen: set[Ref] = set()
    groups: dict[bytes, deque[Ref]] = defaultdict(deque)
    while todo:
        check()
        ref = todo.pop()
        if ref in seen:
            continue
        seen.add(ref)
        item = lookup.get(ref)
        if not item or not item.lean:
            continue
        todo.extend((*item.lean.dependencies, *item.lean.assumptions))
        for witness in index.get(ref, ()):
            signer = getattr(lookup, "signer", lambda _: b"")(witness)
            groups[signer].append(witness)
            todo.append(witness)
    for target, hint in hints.items():
        candidate = lookup.get(hint)
        if (
            target not in seen
            or not candidate
            or not candidate.lean
            or candidate.lean.target != target
            or candidate.lean.role is not LeanRole.PROOF
        ):
            raise ValueError(f"proof hint must prove a reachable statement ({target})")
    return _fair(groups)
