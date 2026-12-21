"""Syntactic premise resolution and deterministic sequential candidate scheduling.

Separates metered, cycle-safe premise closure computation (``_PremiseResolver``)
from candidate queue management (``_SequentialSelector``) using insertion-ordered
``dict[Ref, None]`` sets for deterministic selection and O(1) bucket lookups.
"""

from collections import deque
from collections.abc import Mapping
from dataclasses import dataclass

from ..budget import Budget
from ..models import Artifact, Axiom, Claim, Proof, Ref, Refutation
from ._execution import TargetStatus


@dataclass(slots=True)
class _WalkFrame:
    ref: Ref
    children: list[Ref]
    direct: list[Ref]
    index: int = 0
    touched_cycle: bool = False


@dataclass(slots=True)
class _TargetBucket:
    refutations: dict[Ref, None]
    proofs: dict[Ref, None]


def _witness_target(artifact: Artifact) -> Ref | None:
    match artifact:
        case Proof(target=target):
            return target
        case Refutation(target=target):
            return target
        case _:
            return None


def _make_frame(ref: Ref, by_ref: Mapping[Ref, Artifact], budget: Budget) -> _WalkFrame:
    art = by_ref[ref]
    if not isinstance(art, Proof | Refutation):
        budget.charge(1)
        return _WalkFrame(ref=ref, children=[], direct=[])
    budget.charge(1 + len(art.assumptions) + len(art.dependencies))
    direct = [item for item in art.assumptions if isinstance(by_ref.get(item), Claim | Axiom)]
    children = [dep for dep in art.dependencies if isinstance(by_ref.get(dep), Proof | Refutation)]
    return _WalkFrame(ref=ref, children=children, direct=direct)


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


def _next_unvisited_child(
    frame: _WalkFrame,
    cache: Mapping[Ref, tuple[Ref, ...]],
    local_done: dict[Ref, tuple[Ref, ...]],
    on_stack: set[Ref],
) -> Ref | None:
    while frame.index < len(frame.children):
        child = frame.children[frame.index]
        frame.index += 1
        if child in cache:
            local_done[child] = cache[child]
            continue
        if child in local_done:
            continue
        if child in on_stack:
            frame.touched_cycle = True
            continue
        return child
    return None


class _PremiseResolver:
    """Computes and memoizes metered, cycle-safe syntactic witness premises."""

    __slots__ = ("_by_ref", "_cache")

    def __init__(self, by_ref: Mapping[Ref, Artifact]) -> None:
        self._by_ref = by_ref
        self._cache: dict[Ref, tuple[Ref, ...]] = {}

    def _compute(self, ref: Ref, budget: Budget) -> tuple[Ref, ...]:
        if (cached := self._cache.get(ref)) is not None:
            budget.charge(1)
            return cached
        local_done: dict[Ref, tuple[Ref, ...]] = {}
        on_stack: set[Ref] = {ref}
        stack: list[_WalkFrame] = [_make_frame(ref, self._by_ref, budget)]
        while stack:
            frame = stack[-1]
            nxt = _next_unvisited_child(frame, self._cache, local_done, on_stack)
            if nxt is not None:
                on_stack.add(nxt)
                stack.append(_make_frame(nxt, self._by_ref, budget))
                continue
            stack.pop()
            on_stack.remove(frame.ref)
            merged = _merge_premises(frame.direct, frame.children, local_done, budget)
            local_done[frame.ref] = merged
            if not frame.touched_cycle:
                self._cache[frame.ref] = merged
            elif stack:
                stack[-1].touched_cycle = True
        return local_done[ref]

    def resolve(self, ref: Ref, *, known: tuple[Ref, ...], budget: Budget) -> tuple[Ref, ...]:
        """Returns sorted in-context statement premises reachable from ``ref``."""
        base = self._compute(ref, budget)
        if not known:
            return base
        budget.charge(len(known))
        extra = {item for item in known if isinstance(self._by_ref.get(item), Claim | Axiom)}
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
        self._pending_by_target: dict[Ref, _TargetBucket] = {}
        self._active_by_target: dict[Ref, dict[Ref, tuple[Ref, ...]]] = {}
        self._completed: dict[Ref, None] = {}
        self._expanded_challenges: dict[Ref, None] = {}
        self._expanded_full: dict[Ref, None] = {}

    def _enqueue(self, target: Ref, witness: Ref) -> None:
        if witness in self._completed:
            return
        bucket = self._pending_by_target.get(target)
        if bucket is None:
            bucket = _TargetBucket(refutations={}, proofs={})
            self._pending_by_target[target] = bucket
        if isinstance(self._by_ref[witness], Refutation):
            self._pending_refutations[witness] = None
            bucket.refutations[witness] = None
            return
        self._pending_proofs[witness] = None
        bucket.proofs[witness] = None

    def _dequeue(self, witness: Ref) -> None:
        self._pending_refutations.pop(witness, None)
        self._pending_proofs.pop(witness, None)
        target = _witness_target(self._by_ref[witness])
        if target is None or (bucket := self._pending_by_target.get(target)) is None:
            return
        bucket.refutations.pop(witness, None)
        bucket.proofs.pop(witness, None)
        if not bucket.refutations and not bucket.proofs:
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

    def record_outcome(
        self,
        ref: Ref,
        status: TargetStatus,
        premises: tuple[Ref, ...],
        *,
        expand_premises: bool,
    ) -> None:
        """Marks ``ref`` completed and records active premises, optionally expanding them."""
        self._dequeue(ref)
        self._completed[ref] = None
        if status is TargetStatus.REJECTED:
            return
        target = _witness_target(self._by_ref[ref])
        if target is not None and target in self._witnesses_by_target:
            self._active_by_target.setdefault(target, {})[ref] = premises
        if not expand_premises:
            return
        for prem in premises:
            self.expand_statement(prem, challenges_only=False)

    def has_pending_refutations(self) -> bool:
        """Returns whether any refutation remains queued."""
        return bool(self._pending_refutations)

    def _scan_bucket(self, stmt: Ref, *, allow_refutations: bool) -> tuple[Ref | None, Ref | None]:
        bucket = self._pending_by_target.get(stmt)
        if bucket is None:
            return None, None
        if allow_refutations and bucket.refutations:
            return next(iter(bucket.refutations)), None
        if bucket.proofs:
            return None, next(iter(bucket.proofs))
        return None, None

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
            new_prems = [prem for prem in premises if prem not in visited]
            visited.update(new_prems)
            queue.extend(new_prems)

    def next_global(self) -> Ref | None:
        """Returns the next pending witness in refutation-first global order."""
        if self._pending_refutations:
            return next(iter(self._pending_refutations))
        if self._pending_proofs:
            return next(iter(self._pending_proofs))
        return None

    def next_for_targets(self, targets: tuple[Ref, ...], *, budget: Budget) -> Ref | None:
        """Returns the next pending witness in the positive cone of ``targets``."""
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
