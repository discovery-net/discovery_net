"""Observation validation, rejection closure, and slice compilation for evaluation.

Builds an immutable context-scoped observation snapshot, validates checked
invariants, propagates ``Rejected`` outcomes across mandatory and
``Blocked.blocker`` edges, and compiles the backward relevant slice into dense
``Program`` instances for ``_solver.py``.
"""

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from enum import IntEnum
from typing import Final, assert_never

from ..budget import WorkTracker
from ..models import (
    Artifact,
    Axiom,
    Blocked,
    Checked,
    Claim,
    Definition,
    Incomplete,
    LocalOutcome,
    Observation,
    Proof,
    Ref,
    Refutation,
    Rejected,
    VerificationRequest,
)
from ._solver import Program, Rule

_SNAPSHOT_BYTES_PER_ARTIFACT: Final[int] = 256
_SLICE_BYTES_PER_NODE: Final[int] = 192
_PREMISE_SET_BYTES: Final[int] = 64


class LocalStatus(IntEnum):
    """Closed local observation state of an in-context artifact."""

    UNOBSERVED = 0
    UNCERTAIN = 1
    CHECKED = 2
    REJECTED = 3


class _DepVisit(IntEnum):
    UNVISITED = 0
    ACTIVE = 1
    DONE = 2


@dataclass(frozen=True, slots=True)
class StmtAtoms:
    """Dense solver atom IDs allocated for one statement in the relevant slice."""

    positive: int
    negative: int
    usable: int


@dataclass(frozen=True, slots=True)
class ContextSnapshot:
    """Validated, context-scoped graph and observation snapshot."""

    by_ref: dict[Ref, Artifact]
    obs: dict[Ref, Observation]
    status: dict[Ref, LocalStatus]
    witnesses_by_target: dict[Ref, tuple[Ref, ...]]


@dataclass(frozen=True, slots=True)
class CompiledSlice:
    """Compiled dense logic programs for the backward relevant slice."""

    atoms: dict[Ref, StmtAtoms]
    required: Program
    possible: Program


@dataclass(slots=True)
class _SliceBuilder:
    stmt_seen: set[Ref]
    stmt_queue: list[Ref]
    witness_seen: set[Ref]
    dep_seen: set[Ref]
    checked_witnesses: list[Ref]
    pending_targets: list[Ref]
    aux_pending: list[Ref]
    aux_checked: list[Ref]


def _meter_artifact(artifact: Artifact, work: WorkTracker) -> None:
    units = 1 + len(artifact.sources) + len(artifact.dependencies)
    if isinstance(artifact, Proof | Refutation):
        units += len(artifact.assumptions)
    work.tick(units)


def _validate_outcome(outcome: LocalOutcome) -> None:
    match outcome:
        case Checked(instance=instance, checked_type=checked_type):
            if not instance:
                raise ValueError("checked.instance must be non-empty")
            if not checked_type:
                raise ValueError("checked.checked_type must be non-empty")
        case Rejected() | Blocked() | Incomplete():
            return
        case _:
            assert_never(outcome)


def _check_unique_premises(key: Ref, premises: tuple[Ref, ...], work: WorkTracker) -> None:
    if not premises:
        return
    with work.budget.reserve(len(premises) * _PREMISE_SET_BYTES):
        if len(set(premises)) != len(premises):
            raise ValueError(f"duplicate premise in observation for {key!r}")


def _validate_observation_entry(key: Ref, obs: Observation, work: WorkTracker) -> None:
    _validate_outcome(obs.result)
    if obs.premises:
        work.tick(len(obs.premises))
    if obs.ref != key:
        raise ValueError(f"observation ref {obs.ref!r} does not match key {key!r}")
    _check_unique_premises(key, obs.premises, work)


def _index_request(
    request: VerificationRequest, work: WorkTracker
) -> tuple[Ref, dict[Ref, Artifact]]:
    by_ref: dict[Ref, Artifact] = {}
    for artifact in request.context.artifacts:
        _meter_artifact(artifact, work)
        if artifact.ref in by_ref:
            raise ValueError(f"duplicate_ref: {artifact.ref!r}")
        by_ref[artifact.ref] = artifact
    if request.root not in by_ref:
        raise ValueError(f"unknown_root: {request.root!r}")
    return request.root, by_ref


def _snapshot_observations(
    observations: Mapping[Ref, Observation],
    by_ref: dict[Ref, Artifact],
    work: WorkTracker,
) -> dict[Ref, Observation]:
    obs_by_ref: dict[Ref, Observation] = {}
    for key, obs in observations.items():
        work.tick(1)
        _validate_observation_entry(key, obs, work)
        if key not in by_ref:
            continue
        if key in obs_by_ref:
            raise ValueError(f"duplicate observation key: {key!r}")
        if not isinstance(by_ref[key], Proof | Refutation) and obs.premises:
            raise ValueError(f"non-witness artifact {key!r} cannot carry premises")
        obs_by_ref[key] = obs
    return obs_by_ref


def _require_checked_ref(
    ref: Ref,
    by_ref: dict[Ref, Artifact],
    obs_by_ref: dict[Ref, Observation],
    label: str,
) -> Observation:
    if ref not in by_ref:
        raise ValueError(f"checked artifact references missing {label} {ref!r}")
    obs = obs_by_ref.get(ref)
    if obs is None or not isinstance(obs.result, Checked):
        raise ValueError(f"checked artifact {label} {ref!r} must be Checked")
    return obs


def _validate_checked_witness_inputs(
    artifact: Proof | Refutation,
    premise_set: frozenset[Ref],
    by_ref: dict[Ref, Artifact],
    obs_by_ref: dict[Ref, Observation],
    work: WorkTracker,
) -> None:
    for asm in artifact.assumptions:
        work.tick(1)
        if asm == artifact.ref:
            raise ValueError(f"self-loop in assumptions of {artifact.ref!r}")
        _require_checked_ref(asm, by_ref, obs_by_ref, "assumption")
        if not isinstance(by_ref[asm], Claim | Axiom):
            raise ValueError(f"assumption {asm!r} must be a Claim or Axiom")
        if asm not in premise_set:
            raise ValueError(f"checked witness {artifact.ref!r} missing assumption {asm!r}")
    target = artifact.target
    if target is None:
        return
    if target == artifact.ref:
        raise ValueError(f"self-loop in target of {artifact.ref!r}")
    _require_checked_ref(target, by_ref, obs_by_ref, "target")
    target_art = by_ref[target]
    valid_target = (
        isinstance(target_art, Claim)
        if isinstance(artifact, Proof)
        else isinstance(target_art, Claim | Axiom)
    )
    if not valid_target:
        raise ValueError(f"invalid target role for checked witness {artifact.ref!r}")


def _validate_one_checked(
    artifact: Artifact,
    obs: Observation,
    by_ref: dict[Ref, Artifact],
    obs_by_ref: dict[Ref, Observation],
    work: WorkTracker,
) -> None:
    premise_set = frozenset(obs.premises)
    for prem in obs.premises:
        work.tick(1)
        _require_checked_ref(prem, by_ref, obs_by_ref, "premise")
        if not isinstance(by_ref[prem], Claim | Axiom):
            raise ValueError(f"premise {prem!r} must be a Claim or Axiom")
    for dep in artifact.dependencies:
        work.tick(1)
        if dep == artifact.ref:
            raise ValueError(f"self-loop in dependencies of {artifact.ref!r}")
        dep_obs = _require_checked_ref(dep, by_ref, obs_by_ref, "dependency")
        if not premise_set.issuperset(dep_obs.premises):
            raise ValueError(f"checked artifact {artifact.ref!r} missing inherited premises")
    if isinstance(artifact, Proof | Refutation):
        _validate_checked_witness_inputs(artifact, premise_set, by_ref, obs_by_ref, work)


def _dfs_checked_deps(
    start: Ref,
    by_ref: dict[Ref, Artifact],
    visit_states: dict[Ref, _DepVisit],
    work: WorkTracker,
) -> None:
    visit_states[start] = _DepVisit.ACTIVE
    stack: list[tuple[Ref, int]] = [(start, 0)]
    while stack:
        node, idx = stack[-1]
        deps = by_ref[node].dependencies
        if idx >= len(deps):
            visit_states[node] = _DepVisit.DONE
            stack.pop()
            continue
        stack[-1] = (node, idx + 1)
        nxt = deps[idx]
        work.tick(1)
        state = visit_states.get(nxt, _DepVisit.UNVISITED)
        if state is _DepVisit.ACTIVE:
            raise ValueError(f"cycle in checked dependencies at {nxt!r}")
        if state is _DepVisit.UNVISITED:
            visit_states[nxt] = _DepVisit.ACTIVE
            stack.append((nxt, 0))


def _validate_one_checked_reserved(
    artifact: Artifact,
    obs: Observation,
    by_ref: dict[Ref, Artifact],
    obs_by_ref: dict[Ref, Observation],
    work: WorkTracker,
) -> None:
    if not obs.premises:
        _validate_one_checked(artifact, obs, by_ref, obs_by_ref, work)
        return
    with work.budget.reserve(len(obs.premises) * _PREMISE_SET_BYTES):
        _validate_one_checked(artifact, obs, by_ref, obs_by_ref, work)


def _validate_checked_observations(
    by_ref: dict[Ref, Artifact],
    obs_by_ref: dict[Ref, Observation],
    work: WorkTracker,
) -> None:
    checked_with_deps: list[Ref] = []
    for ref, obs in obs_by_ref.items():
        if not isinstance(obs.result, Checked):
            continue
        _validate_one_checked_reserved(by_ref[ref], obs, by_ref, obs_by_ref, work)
        if by_ref[ref].dependencies:
            checked_with_deps.append(ref)
    visit_states: dict[Ref, _DepVisit] = {}
    for start in checked_with_deps:
        if visit_states.get(start, _DepVisit.UNVISITED) is _DepVisit.UNVISITED:
            _dfs_checked_deps(start, by_ref, visit_states, work)


def _link_dependents(
    ref: Ref,
    edges: tuple[Ref, ...],
    by_ref: dict[Ref, Artifact],
    dependents: dict[Ref, list[Ref]],
    work: WorkTracker,
) -> None:
    for dep in edges:
        work.tick(1)
        if dep in by_ref:
            dependents.setdefault(dep, []).append(ref)


def _add_reverse_edges(
    artifact: Artifact,
    obs: Observation | None,
    by_ref: dict[Ref, Artifact],
    dependents: dict[Ref, list[Ref]],
    work: WorkTracker,
) -> None:
    ref = artifact.ref
    _link_dependents(ref, artifact.dependencies, by_ref, dependents, work)
    if isinstance(artifact, Proof | Refutation):
        _link_dependents(ref, artifact.assumptions, by_ref, dependents, work)
        if artifact.target is not None:
            _link_dependents(ref, (artifact.target,), by_ref, dependents, work)
    if obs is not None:
        _link_dependents(ref, obs.premises, by_ref, dependents, work)
        if isinstance(obs.result, Blocked):
            _link_dependents(ref, (obs.result.blocker,), by_ref, dependents, work)


def _reject_parents(
    cur: Ref,
    parents: list[Ref],
    obs_by_ref: dict[Ref, Observation],
    rejected: set[Ref],
    work: WorkTracker,
) -> list[Ref]:
    added: list[Ref] = []
    for parent in parents:
        work.tick(1)
        if parent in rejected:
            continue
        parent_obs = obs_by_ref.get(parent)
        if parent_obs is not None and isinstance(parent_obs.result, Checked):
            raise ValueError(f"checked artifact {parent!r} depends on rejected {cur!r}")
        rejected.add(parent)
        added.append(parent)
    return added


def _propagate_rejected(
    dependents: dict[Ref, list[Ref]],
    obs_by_ref: dict[Ref, Observation],
    work: WorkTracker,
) -> set[Ref]:
    rejected = {ref for ref, obs in obs_by_ref.items() if isinstance(obs.result, Rejected)}
    queue = list(rejected)
    while queue:
        cur = queue.pop()
        parents = dependents.get(cur)
        if parents is not None:
            queue.extend(_reject_parents(cur, parents, obs_by_ref, rejected, work))
    return rejected


def _compute_local_statuses(
    by_ref: dict[Ref, Artifact],
    obs_by_ref: dict[Ref, Observation],
    work: WorkTracker,
) -> dict[Ref, LocalStatus]:
    dependents: dict[Ref, list[Ref]] = {}
    for ref, artifact in by_ref.items():
        work.tick(1)
        _add_reverse_edges(artifact, obs_by_ref.get(ref), by_ref, dependents, work)
    rejected = _propagate_rejected(dependents, obs_by_ref, work)
    status: dict[Ref, LocalStatus] = {}
    for ref in by_ref:
        if ref in rejected:
            status[ref] = LocalStatus.REJECTED
        elif ref not in obs_by_ref:
            status[ref] = LocalStatus.UNOBSERVED
        elif isinstance(obs_by_ref[ref].result, Checked):
            status[ref] = LocalStatus.CHECKED
        else:
            status[ref] = LocalStatus.UNCERTAIN
    return status


def _witness_target_if_valid(
    artifact: Artifact,
    by_ref: dict[Ref, Artifact],
    status: dict[Ref, LocalStatus],
) -> Ref | None:
    match artifact:
        case Proof(target=target) if target is not None:
            target_art = by_ref.get(target)
            if isinstance(target_art, Claim) and status[target] is not LocalStatus.REJECTED:
                return target
            return None
        case Refutation(target=target):
            target_art = by_ref.get(target)
            if isinstance(target_art, Claim | Axiom) and status[target] is not LocalStatus.REJECTED:
                return target
            return None
        case Definition() | Claim() | Axiom() | Proof():
            return None
        case _:
            assert_never(artifact)


def _index_witnesses(
    by_ref: dict[Ref, Artifact],
    status: dict[Ref, LocalStatus],
    work: WorkTracker,
) -> dict[Ref, tuple[Ref, ...]]:
    raw_targets: dict[Ref, list[Ref]] = {}
    for ref, artifact in by_ref.items():
        work.tick(1)
        if status[ref] is LocalStatus.REJECTED:
            continue
        target = _witness_target_if_valid(artifact, by_ref, status)
        if target is not None:
            raw_targets.setdefault(target, []).append(ref)
    return {target: tuple(sorted(refs)) for target, refs in raw_targets.items()}


def snapshot_reserve_bytes(request: VerificationRequest) -> int:
    """Returns transient bytes to reserve for snapshotting ``request``."""
    return max(1, len(request.context.artifacts)) * _SNAPSHOT_BYTES_PER_ARTIFACT


def build_snapshot(
    request: VerificationRequest,
    observations: Mapping[Ref, Observation],
    work: WorkTracker,
) -> tuple[Ref, ContextSnapshot]:
    """Validates request and observations and builds a closed context snapshot."""
    root, by_ref = _index_request(request, work)
    obs_by_ref = _snapshot_observations(observations, by_ref, work)
    _validate_checked_observations(by_ref, obs_by_ref, work)
    status = _compute_local_statuses(by_ref, obs_by_ref, work)
    witnesses_by_target = _index_witnesses(by_ref, status, work)
    work.flush()
    return root, ContextSnapshot(
        by_ref=by_ref,
        obs=obs_by_ref,
        status=status,
        witnesses_by_target=witnesses_by_target,
    )


def _add_statement_refs(refs: Iterable[Ref], by_ref: dict[Ref, Artifact], out: set[Ref]) -> None:
    for item in refs:
        if isinstance(by_ref.get(item), Claim | Axiom):
            out.add(item)


def _push_witness_deps(
    artifact: Proof | Refutation,
    by_ref: dict[Ref, Artifact],
    visited: set[Ref],
    stack: list[Ref],
) -> None:
    for dep in artifact.dependencies:
        if dep not in visited and isinstance(by_ref.get(dep), Proof | Refutation):
            visited.add(dep)
            stack.append(dep)


def _expand_known_node(
    cur: Ref,
    snapshot: ContextSnapshot,
    found: set[Ref],
    visited: set[Ref],
    stack: list[Ref],
) -> None:
    by_ref = snapshot.by_ref
    cur_obs = snapshot.obs.get(cur)
    if cur_obs is not None:
        _add_statement_refs(cur_obs.premises, by_ref, found)
        if snapshot.status[cur] is LocalStatus.CHECKED:
            return
    art = by_ref[cur]
    if isinstance(art, Proof | Refutation):
        _add_statement_refs(art.assumptions, by_ref, found)
        _push_witness_deps(art, by_ref, visited, stack)


def known_premises(ref: Ref, snapshot: ContextSnapshot, work: WorkTracker) -> tuple[Ref, ...]:
    """Returns sorted in-context statement premises known for witness ``ref``."""
    if snapshot.status[ref] is LocalStatus.CHECKED:
        work.tick(len(snapshot.obs[ref].premises) + 1)
        return tuple(sorted(snapshot.obs[ref].premises))
    found: set[Ref] = set()
    visited: set[Ref] = {ref}
    stack: list[Ref] = [ref]
    while stack:
        cur = stack.pop()
        work.tick(1)
        _expand_known_node(cur, snapshot, found, visited, stack)
    return tuple(sorted(found))


def _enqueue_statements(
    refs: Iterable[Ref],
    by_ref: dict[Ref, Artifact],
    builder: _SliceBuilder,
) -> None:
    for ref in refs:
        if ref not in builder.stmt_seen and isinstance(by_ref.get(ref), Claim | Axiom):
            builder.stmt_seen.add(ref)
            builder.stmt_queue.append(ref)


def _walk_pending_witness(
    start_ref: Ref,
    snapshot: ContextSnapshot,
    builder: _SliceBuilder,
    work: WorkTracker,
) -> None:
    if start_ref in builder.dep_seen:
        return
    builder.dep_seen.add(start_ref)
    stack: list[Ref] = [start_ref]
    by_ref = snapshot.by_ref
    while stack:
        cur = stack.pop()
        work.tick(1)
        if snapshot.status[cur] is LocalStatus.CHECKED:
            builder.aux_checked.append(cur)
            _enqueue_statements(snapshot.obs[cur].premises, by_ref, builder)
            continue
        builder.aux_pending.append(cur)
        cur_obs = snapshot.obs.get(cur)
        if cur_obs is not None:
            _enqueue_statements(cur_obs.premises, by_ref, builder)
        art = by_ref[cur]
        if isinstance(art, Proof | Refutation):
            _enqueue_statements(art.assumptions, by_ref, builder)
            _push_witness_deps(art, by_ref, builder.dep_seen, stack)


def _expand_target_witnesses(
    stmt: Ref,
    snapshot: ContextSnapshot,
    builder: _SliceBuilder,
    work: WorkTracker,
) -> None:
    for w_ref in snapshot.witnesses_by_target.get(stmt, ()):
        if w_ref in builder.witness_seen:
            continue
        builder.witness_seen.add(w_ref)
        if snapshot.status[w_ref] is LocalStatus.CHECKED:
            builder.checked_witnesses.append(w_ref)
            _enqueue_statements(snapshot.obs[w_ref].premises, snapshot.by_ref, builder)
            continue
        builder.pending_targets.append(w_ref)
        _walk_pending_witness(w_ref, snapshot, builder, work)


def _witness_head_atom(artifact: Artifact, atoms: dict[Ref, StmtAtoms]) -> int:
    match artifact:
        case Proof(target=target) if target is not None:
            return atoms[target].positive
        case Refutation(target=target):
            return atoms[target].negative
        case _:
            raise TypeError(f"artifact {artifact.ref!r} has no statement target")


def _build_required_rules(
    sorted_stmts: list[Ref],
    checked_witnesses: list[Ref],
    snapshot: ContextSnapshot,
    atoms: dict[Ref, StmtAtoms],
) -> tuple[Rule, ...]:
    rules: list[Rule] = []
    for ref in sorted_stmts:
        if isinstance(snapshot.by_ref[ref], Claim):
            ids = atoms[ref]
            rules.append(Rule(head=ids.usable, requires=(ids.positive,), unless=ids.negative))
    for w_ref in sorted(checked_witnesses):
        head = _witness_head_atom(snapshot.by_ref[w_ref], atoms)
        req = tuple(sorted(atoms[p].usable for p in snapshot.obs[w_ref].premises))
        rules.append(Rule(head=head, requires=req))
    return tuple(dict.fromkeys(rules))


def _pending_aux_body(
    ref: Ref,
    snapshot: ContextSnapshot,
    atoms: dict[Ref, StmtAtoms],
    aux_atoms: dict[Ref, int],
) -> tuple[int, ...]:
    body: set[int] = set()
    cur_obs = snapshot.obs.get(ref)
    if cur_obs is not None:
        body.update(atoms[p].usable for p in cur_obs.premises if p in atoms)
    art = snapshot.by_ref[ref]
    if isinstance(art, Proof | Refutation):
        body.update(atoms[a].usable for a in art.assumptions if a in atoms)
        body.update(aux_atoms[d] for d in art.dependencies if d in aux_atoms)
    return tuple(sorted(body))


def _build_extra_rules(
    builder: _SliceBuilder,
    snapshot: ContextSnapshot,
    atoms: dict[Ref, StmtAtoms],
    aux_atoms: dict[Ref, int],
) -> tuple[Rule, ...]:
    extra: list[Rule] = []
    for ref in sorted(builder.aux_checked):
        req = tuple(sorted(atoms[p].usable for p in snapshot.obs[ref].premises))
        extra.append(Rule(head=aux_atoms[ref], requires=req))
    for ref in sorted(builder.aux_pending):
        req = _pending_aux_body(ref, snapshot, atoms, aux_atoms)
        extra.append(Rule(head=aux_atoms[ref], requires=req))
    for w_ref in sorted(builder.pending_targets):
        head = _witness_head_atom(snapshot.by_ref[w_ref], atoms)
        extra.append(Rule(head=head, requires=(aux_atoms[w_ref],)))
    return tuple(extra)


def _assemble_slice(
    builder: _SliceBuilder, snapshot: ContextSnapshot, work: WorkTracker
) -> CompiledSlice:
    sorted_stmts = sorted(builder.stmt_seen)
    atoms = {
        ref: StmtAtoms(positive=3 * idx, negative=3 * idx + 1, usable=3 * idx + 2)
        for idx, ref in enumerate(sorted_stmts)
    }
    sorted_aux = sorted((*builder.aux_pending, *builder.aux_checked))
    base = 3 * len(sorted_stmts)
    aux_atoms = {ref: base + idx for idx, ref in enumerate(sorted_aux)}
    atom_count = base + len(sorted_aux)
    work.tick(atom_count + 1)
    req_rules = _build_required_rules(sorted_stmts, builder.checked_witnesses, snapshot, atoms)
    required = Program(atom_count=atom_count, rules=req_rules)
    if not builder.pending_targets:
        return CompiledSlice(atoms=atoms, required=required, possible=required)
    extra = _build_extra_rules(builder, snapshot, atoms, aux_atoms)
    possible = Program(atom_count=atom_count, rules=tuple(dict.fromkeys((*req_rules, *extra))))
    return CompiledSlice(atoms=atoms, required=required, possible=possible)


def compile_slice(
    seed_statements: Iterable[Ref],
    snapshot: ContextSnapshot,
    work: WorkTracker,
) -> CompiledSlice:
    """Compiles the backward relevant slice from ``seed_statements`` into ``Program``s."""
    builder = _SliceBuilder(
        stmt_seen=set(),
        stmt_queue=[],
        witness_seen=set(),
        dep_seen=set(),
        checked_witnesses=[],
        pending_targets=[],
        aux_pending=[],
        aux_checked=[],
    )
    _enqueue_statements(seed_statements, snapshot.by_ref, builder)
    while builder.stmt_queue:
        stmt = builder.stmt_queue.pop()
        work.tick(1)
        _expand_target_witnesses(stmt, snapshot, builder, work)
    node_count = len(builder.stmt_seen) + len(builder.witness_seen) + len(builder.dep_seen)
    with work.budget.reserve(max(1, node_count) * _SLICE_BYTES_PER_NODE):
        compiled = _assemble_slice(builder, snapshot, work)
    work.flush()
    return compiled
