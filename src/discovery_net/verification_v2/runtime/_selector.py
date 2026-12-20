"""Candidate scheduling seam and deterministic sequential v1 selector.

Maintains pending refutations and proofs behind a single private ``Protocol``
seam using insertion-ordered ``dict[Ref, None]`` sets so candidate selection
stays deterministic, O(1) per bucket lookup, and free of parallel list/set
bookkeeping.
"""

from collections import deque
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Protocol

from ..budget import Budget
from ..models import Artifact, Axiom, Claim, Proof, Ref, Refutation


class _WorkSelector(Protocol):
    def expand_statement(self, stmt: Ref, *, challenges_only: bool = False) -> None: ...

    def mark_observed(
        self,
        ref: Ref,
        *,
        rejected: bool,
        checked: bool,
        premises: tuple[Ref, ...],
        budget: Budget,
    ) -> tuple[Ref, ...]: ...

    def on_witness_outcome(
        self,
        ref: Ref,
        *,
        rejected: bool,
        checked: bool,
        premises: tuple[Ref, ...],
        budget: Budget,
    ) -> None: ...

    def next_candidate(
        self, *, budget: Budget, positive_targets: tuple[Ref, ...] | None = None
    ) -> Ref | None: ...

    def has_pending_refutations(self) -> bool: ...


@dataclass(slots=True)
class _WalkFrame:
    ref: Ref
    children: list[Ref]
    direct: list[Ref]
    index: int = 0
    touched_cycle: bool = False


def _witness_target(artifact: Artifact) -> Ref | None:
    match artifact:
        case Proof(target=target):
            return target
        case Refutation(target=target):
            return target
        case _:
            return None


def _node_edges(
    art: Artifact, by_ref: Mapping[Ref, Artifact], budget: Budget
) -> tuple[list[Ref], list[Ref]]:
    if not isinstance(art, Proof | Refutation):
        budget.charge(1)
        return [], []
    budget.charge(1 + len(art.assumptions) + len(art.dependencies))
    direct = [item for item in art.assumptions if isinstance(by_ref.get(item), Claim | Axiom)]
    children = [dep for dep in art.dependencies if isinstance(by_ref.get(dep), Proof | Refutation)]
    return direct, children


def _merge_premises(
    direct: list[Ref],
    children: list[Ref],
    resolved_map: Mapping[Ref, tuple[Ref, ...]],
    budget: Budget,
) -> tuple[Ref, ...]:
    non_empty: list[tuple[Ref, ...]] = []
    seen_ids: set[int] = set()
    for dep in children:
        part = resolved_map.get(dep, ())
        if part and id(part) not in seen_ids:
            seen_ids.add(id(part))
            non_empty.append(part)
    if not non_empty and not direct:
        return ()
    if len(non_empty) == 1 and not direct:
        return non_empty[0]
    merged: set[Ref] = set(direct)
    for part in non_empty:
        merged.update(part)
    budget.charge(len(merged))
    return tuple(sorted(merged))


def _make_frame(ref: Ref, by_ref: Mapping[Ref, Artifact], budget: Budget) -> _WalkFrame:
    direct, children = _node_edges(by_ref[ref], by_ref, budget)
    return _WalkFrame(ref=ref, children=children, direct=direct)


@dataclass(frozen=True, slots=True)
class _WalkState:
    by_ref: Mapping[Ref, Artifact]
    budget: Budget
    cache: dict[Ref, tuple[Ref, ...]]
    local_done: dict[Ref, tuple[Ref, ...]]
    on_stack: set[Ref]
    stack: list[_WalkFrame]


def _advance_frame(frame: _WalkFrame, state: _WalkState) -> bool:
    if frame.index >= len(frame.children):
        return False
    child = frame.children[frame.index]
    frame.index += 1
    if child in state.cache:
        state.local_done[child] = state.cache[child]
        return True
    if child in state.local_done:
        return True
    if child in state.on_stack:
        frame.touched_cycle = True
        return True
    state.on_stack.add(child)
    state.stack.append(_make_frame(child, state.by_ref, state.budget))
    return True


def _compute_premises(
    ref: Ref,
    by_ref: Mapping[Ref, Artifact],
    budget: Budget,
    cache: dict[Ref, tuple[Ref, ...]],
) -> tuple[Ref, ...]:
    if (cached := cache.get(ref)) is not None:
        budget.charge(1)
        return cached
    state = _WalkState(
        by_ref=by_ref,
        budget=budget,
        cache=cache,
        local_done={},
        on_stack={ref},
        stack=[_make_frame(ref, by_ref, budget)],
    )
    while state.stack:
        frame = state.stack[-1]
        if _advance_frame(frame, state):
            continue
        state.stack.pop()
        state.on_stack.remove(frame.ref)
        merged = _merge_premises(frame.direct, frame.children, state.local_done, budget)
        state.local_done[frame.ref] = merged
        if not frame.touched_cycle:
            cache[frame.ref] = merged
        elif state.stack:
            state.stack[-1].touched_cycle = True
    return state.local_done[ref]


def _syntactic_premises(
    ref: Ref,
    by_ref: Mapping[Ref, Artifact],
    known: tuple[Ref, ...],
    *,
    budget: Budget,
    cache: dict[Ref, tuple[Ref, ...]],
) -> tuple[Ref, ...]:
    base = _compute_premises(ref, by_ref, budget, cache)
    if not known:
        return base
    budget.charge(len(known))
    extra = {item for item in known if isinstance(by_ref.get(item), Claim | Axiom)}
    if not extra or extra.issubset(base):
        return base
    merged = set(base)
    merged.update(extra)
    budget.charge(len(merged))
    return tuple(sorted(merged))


class _SequentialSelector:
    """Deterministic refutation-first candidate queue with O(1) bucket lookups."""

    __slots__ = (
        "_active_by_target",
        "_by_ref",
        "_completed",
        "_expanded_challenges",
        "_expanded_full",
        "_pending_by_target",
        "_pending_proofs",
        "_pending_refutations",
        "_premise_cache",
        "_witnesses_by_target",
    )

    def __init__(
        self,
        by_ref: Mapping[Ref, Artifact],
        witnesses_by_target: Mapping[Ref, tuple[Ref, ...]],
    ) -> None:
        self._by_ref = by_ref
        self._witnesses_by_target = witnesses_by_target
        self._pending_refutations: dict[Ref, None] = {}
        self._pending_proofs: dict[Ref, None] = {}
        self._pending_by_target: dict[Ref, tuple[dict[Ref, None], dict[Ref, None]]] = {}
        self._active_by_target: dict[Ref, dict[Ref, tuple[Ref, ...]]] = {}
        self._completed: dict[Ref, None] = {}
        self._expanded_challenges: dict[Ref, None] = {}
        self._expanded_full: dict[Ref, None] = {}
        self._premise_cache: dict[Ref, tuple[Ref, ...]] = {}

    def _enqueue(self, target: Ref, witness: Ref) -> None:
        if witness in self._completed:
            return
        refuts, proofs = self._pending_by_target.setdefault(target, ({}, {}))
        if isinstance(self._by_ref[witness], Refutation):
            self._pending_refutations[witness] = None
            refuts[witness] = None
            return
        self._pending_proofs[witness] = None
        proofs[witness] = None

    def _dequeue(self, witness: Ref) -> None:
        self._pending_refutations.pop(witness, None)
        self._pending_proofs.pop(witness, None)
        target = _witness_target(self._by_ref[witness])
        if target is None or (bucket := self._pending_by_target.get(target)) is None:
            return
        bucket[0].pop(witness, None)
        bucket[1].pop(witness, None)
        if not bucket[0] and not bucket[1]:
            del self._pending_by_target[target]

    def _expand_challenges(self, stmt: Ref) -> None:
        if stmt in self._expanded_challenges or stmt in self._expanded_full:
            return
        self._expanded_challenges[stmt] = None
        for witness in self._witnesses_by_target.get(stmt, ()):
            if isinstance(self._by_ref[witness], Refutation):
                self._enqueue(stmt, witness)
        to_expand: list[Ref] = []
        for witness, premises in self._active_by_target.get(stmt, {}).items():
            if isinstance(self._by_ref[witness], Refutation):
                to_expand.extend(premises)
        for prem in to_expand:
            self.expand_statement(prem, challenges_only=False)

    def expand_statement(self, stmt: Ref, *, challenges_only: bool = False) -> None:
        """Enqueues unobserved witnesses targeting ``stmt`` and expands active premises."""
        if challenges_only:
            self._expand_challenges(stmt)
            return
        stack: list[Ref] = [stmt]
        while stack:
            cur = stack.pop()
            if cur in self._expanded_full:
                continue
            self._expanded_full[cur] = None
            self._expanded_challenges[cur] = None
            for witness in self._witnesses_by_target.get(cur, ()):
                self._enqueue(cur, witness)
            for premises in self._active_by_target.get(cur, {}).values():
                stack.extend(prem for prem in premises if prem not in self._expanded_full)

    def _record_active(
        self, ref: Ref, *, checked: bool, premises: tuple[Ref, ...], budget: Budget
    ) -> tuple[Ref, ...]:
        resolved = (
            premises
            if checked
            else _syntactic_premises(
                ref, self._by_ref, premises, budget=budget, cache=self._premise_cache
            )
        )
        target = _witness_target(self._by_ref[ref])
        if target is not None and target in self._witnesses_by_target:
            self._active_by_target.setdefault(target, {})[ref] = resolved
        return resolved

    def mark_observed(
        self,
        ref: Ref,
        *,
        rejected: bool,
        checked: bool,
        premises: tuple[Ref, ...],
        budget: Budget,
    ) -> tuple[Ref, ...]:
        """Marks ``ref`` observed without expanding its premises into search."""
        self._dequeue(ref)
        self._completed[ref] = None
        if rejected:
            return ()
        return self._record_active(ref, checked=checked, premises=premises, budget=budget)

    def on_witness_outcome(
        self,
        ref: Ref,
        *,
        rejected: bool,
        checked: bool,
        premises: tuple[Ref, ...],
        budget: Budget,
    ) -> None:
        """Updates pending/active tracking after executing ``ref`` and expands premises."""
        self._dequeue(ref)
        self._completed[ref] = None
        if rejected:
            return
        resolved = self._record_active(ref, checked=checked, premises=premises, budget=budget)
        for prem in resolved:
            self.expand_statement(prem, challenges_only=False)

    def has_pending_refutations(self) -> bool:
        """Returns whether any refutation remains queued."""
        return bool(self._pending_refutations)

    def _scan_bucket(self, stmt: Ref, *, allow_refutations: bool) -> tuple[Ref | None, Ref | None]:
        bucket = self._pending_by_target.get(stmt)
        if bucket is None:
            return None, None
        refuts, proofs = bucket
        if allow_refutations and refuts:
            return next(iter(refuts)), None
        if proofs:
            return None, next(iter(proofs))
        return None, None

    def _enqueue_witness_premises(
        self, premises: tuple[Ref, ...], visited: set[Ref], queue: deque[Ref]
    ) -> None:
        for prem in premises:
            if prem not in visited:
                visited.add(prem)
                queue.append(prem)

    def _enqueue_active_premises(
        self,
        stmt: Ref,
        *,
        proofs_only: bool,
        visited: set[Ref],
        queue: deque[Ref],
    ) -> None:
        active = self._active_by_target.get(stmt)
        if active is None:
            return
        for witness, premises in active.items():
            if proofs_only and not isinstance(self._by_ref[witness], Proof):
                continue
            self._enqueue_witness_premises(premises, visited, queue)

    def _find_positive_pending(self, targets: tuple[Ref, ...], budget: Budget) -> Ref | None:
        target_seen: set[Ref] = set()
        deep_visited: set[Ref] = set()
        deep_queue: deque[Ref] = deque()
        fallback_proof: Ref | None = None
        for target in targets:
            if target in target_seen:
                continue
            target_seen.add(target)
            budget.charge(1)
            _refut, proof = self._scan_bucket(target, allow_refutations=False)
            if proof is not None:
                return proof
            self._enqueue_active_premises(
                target, proofs_only=True, visited=deep_visited, queue=deep_queue
            )
        while deep_queue:
            stmt = deep_queue.popleft()
            budget.charge(1)
            refut, proof = self._scan_bucket(stmt, allow_refutations=True)
            if refut is not None:
                return refut
            if fallback_proof is None and proof is not None:
                fallback_proof = proof
            self._enqueue_active_premises(
                stmt, proofs_only=False, visited=deep_visited, queue=deep_queue
            )
        return fallback_proof

    def next_candidate(
        self, *, budget: Budget, positive_targets: tuple[Ref, ...] | None = None
    ) -> Ref | None:
        """Selects the next witness to check, preferring refutations in normal mode."""
        if positive_targets is not None:
            return self._find_positive_pending(positive_targets, budget)
        if self._pending_refutations:
            return next(iter(self._pending_refutations))
        if self._pending_proofs:
            return next(iter(self._pending_proofs))
        return None
