"""Iterative, transactional planning of one required closure at a time.

The header pass is a conservative preflight for simple Lean module names. It
cannot attest to actual imports or interpret arbitrary Lean source. Execution
must independently enforce the staged import scope and check compiler output.
"""

import re
from collections import ChainMap, deque
from collections.abc import Iterator, Mapping
from copy import copy
from dataclasses import dataclass
from graphlib import CycleError, TopologicalSorter
from typing import Literal, Protocol

from .context import ContextIndex, folded_name
from .contracts import Artifact, Kind, Ref, Source
from .resources import Budget, Limits

_WITNESSES = (Kind.PROOF, Kind.REFUTATION)
_STATEMENTS = (Kind.CLAIM, Kind.AXIOM)
_RESERVED = {"init", "std", "lean", "lake", "mathlib"}
_STANDARD = {"Init", "Std"}

type _Cause = Literal[
    "missing_input",
    "rejected_input",
    "invalid_artifact",
    "invalid_edge",
    "cycle",
    "module_collision",
    "unsupported_import",
]


@dataclass(frozen=True, slots=True)
class PlanningFailure:
    """A stable diagnostic identifying an absent binding or a rejected artifact."""

    ref: Ref
    cause: _Cause
    premises: tuple[Ref, ...] = ()

    @property
    def incomplete(self) -> bool:
        """Whether an absent binding prevented a definitive check."""
        return self.cause == "missing_input"


class _Invalid(Exception):
    def __init__(self, ref: Ref, cause: _Cause) -> None:
        super().__init__(ref, cause)
        self.failure = PlanningFailure(ref, cause)


def _check_role(artifact: Artifact) -> None:
    ref = artifact.ref
    name = artifact.declaration
    if artifact.kind is Kind.DEFINITION:
        if name is not None:
            raise _Invalid(ref, "invalid_artifact")
    elif not name or not name.strip():
        raise _Invalid(ref, "invalid_artifact")
    if not artifact.toolchain.strip():
        raise _Invalid(ref, "invalid_artifact")
    if artifact.kind not in _WITNESSES and (artifact.assumptions or artifact.target is not None):
        raise _Invalid(ref, "invalid_edge")
    if artifact.kind is Kind.REFUTATION and artifact.target is None:
        raise _Invalid(ref, "invalid_edge")


def _imports(artifact: Artifact) -> tuple[Ref, ...]:
    return artifact.dependencies + artifact.assumptions


def _edges(artifact: Artifact, index: ContextIndex) -> tuple[Ref, ...]:
    """Check typed edges, leaving missing vertices for the closure walk."""
    if artifact.ref in index.invalid_sources:
        raise _Invalid(artifact.ref, "invalid_artifact")
    _check_role(artifact)
    dependencies: tuple[Kind, ...] = (Kind.DEFINITION,)
    if artifact.kind in _WITNESSES:
        dependencies = (Kind.DEFINITION, Kind.PROOF)
    targets = _STATEMENTS if artifact.kind is Kind.REFUTATION else (Kind.CLAIM,)
    target = (artifact.target,) if artifact.target is not None else ()
    refs = artifact.required
    if artifact.ref in refs or len(set(refs)) != len(refs):
        raise _Invalid(artifact.ref, "invalid_edge")
    for group, allowed in (
        (artifact.dependencies, dependencies),
        (artifact.assumptions, _STATEMENTS),
        (target, targets),
    ):
        bound = (index.by_ref[ref] for ref in group if ref in index.by_ref)
        if any(p.kind not in allowed or p.toolchain != artifact.toolchain for p in bound):
            raise _Invalid(artifact.ref, "invalid_edge")
    return tuple(sorted(refs))


_IDENTIFIER = r"[^\W\d][\w']*"
_MODULE = re.compile(rf"{_IDENTIFIER}(?:\.{_IDENTIFIER})*")
_TRIVIA = re.compile(r"\s+|--[^\r\n]*")
_COMMENT = re.compile(r"/-|-/")


def _skip(text: str, pos: int, ref: Ref) -> int:
    """Skip whitespace, line comments and nested block comments iteratively."""
    while True:
        if match := _TRIVIA.match(text, pos):
            pos = match.end()
            continue
        if not text.startswith("/-", pos):
            return pos
        pos = _comment_end(text, pos + 2, ref)


def _comment_end(text: str, pos: int, ref: Ref) -> int:
    depth = 1
    while depth:
        marker = _COMMENT.search(text, pos)
        if marker is None:
            raise _Invalid(ref, "unsupported_import")
        depth += 1 if marker[0] == "/-" else -1
        pos = marker.end()
    return pos


def _header(source: Source, ref: Ref) -> Iterator[str]:
    """Read header imports with simple identifiers, including module modifiers."""
    text = source.content.decode("utf-8-sig")
    pos = _skip(text, 0, ref)
    importing = False
    while match := _MODULE.match(text, pos):
        word = match[0]
        end = match.end()
        pos = _skip(text, end, ref)
        if importing and pos == end and pos < len(text):
            raise _Invalid(ref, "unsupported_import")
        if word == "import":
            importing = True
        elif importing and word != "all":
            yield word
            importing = False
        elif word not in {"module", "prelude", "public", "meta", "all"}:
            break
    if importing:
        raise _Invalid(ref, "unsupported_import")


def _source_order(artifact: Artifact) -> tuple[tuple[Source, ...], set[str]]:
    """Order files within one artifact and identify required external modules."""
    modules: dict[str, Source] = {}
    names: set[str] = set()
    for source in artifact.sources:
        path = folded_name(source.path)
        if path in names:
            raise _Invalid(artifact.ref, "module_collision")
        names.add(path)
        stem = source.path.removesuffix(".lean")
        module = stem.replace("/", ".")
        if (
            "." in stem
            or not _MODULE.fullmatch(module)
            or module.split(".")[0].casefold() in _RESERVED
        ):
            raise _Invalid(artifact.ref, "invalid_artifact")
        modules[module] = source

    external: set[str] = set()
    order: TopologicalSorter[str] = TopologicalSorter()
    for module in sorted(modules):
        imports = set(_header(modules[module], artifact.ref))
        order.add(module, *sorted(imports.intersection(modules)))
        external.update(imports.difference(modules))
    try:
        return tuple(modules[name] for name in order.static_order()), external
    except CycleError as error:
        raise _Invalid(artifact.ref, "cycle") from error


@dataclass(frozen=True, slots=True)
class _Job:
    sources: tuple[Source, ...]
    # True if any module in this import closure has another potential owner.
    shared: bool
    # An unknown import ancestor might still provide a required module.
    open_imports: bool


class _Observation(Protocol):
    @property
    def status(self) -> str: ...

    @property
    def culprit(self) -> Ref | None: ...


class Plan:
    """Intern validated jobs across successive roots of one supplied graph."""

    def __init__(self, index: ContextIndex, *, budget: Budget | None = None) -> None:
        self._index = index
        self._budget = budget or Budget(Limits(), stage="planning")
        self._jobs: dict[Ref, _Job] = {}
        self._failures: dict[Ref, PlanningFailure] = {}

    def using(self, budget: Budget) -> "Plan":
        """Share committed jobs while bounding one candidate's entire plan."""
        view = copy(self)
        view._budget = budget
        return view

    def blocked_inputs(self) -> frozenset[Ref]:
        """Find closures that cannot dispatch, without inspecting source headers.

        This is a scheduling hint only. The normal walk still decides which
        failure to report and preserves the premises of incomplete candidates.
        """
        missing = self._index.missing_input_consumers
        self._budget.charge(len(missing) + len(self._index.invalid_sources))
        return self.affected_by(self._index.invalid_sources | missing)

    def affected_by(self, inputs: frozenset[Ref]) -> frozenset[Ref]:
        """Find inputs and their mandatory consumers, including indirect uses."""
        affected = set(inputs)
        pending = list(inputs)
        while pending:
            children = self._index.consumers_by_input.get(pending.pop(), ())
            self._budget.charge(1 + len(children))
            new = set(children).difference(affected)
            affected.update(new)
            pending.extend(new)
        return frozenset(affected)

    def extend(
        self, root: Ref, *, observed: Mapping[Ref, _Observation] | None = None
    ) -> tuple[Ref, ...] | PlanningFailure:
        """Commit only a complete extension, charging work even on failure.

        Args:
            root: A validated label from the request or selected candidates.
            observed: Local outcomes from earlier work in this assessment.

        Returns:
            New jobs in prerequisite order or a failure naming the input.
            With observations, include every unchecked job on success and
            known premises when a missing input prevents execution.

        Raises:
            BudgetExceeded: The shared allowance was exhausted or cancelled.
                No provisional jobs are committed.
        """
        self._budget.charge()
        if observed is None and root in self._failures:
            return self._failures[root]
        pending: dict[Ref, _Job] = {}
        available = ChainMap(pending, self._jobs)
        try:
            order, missing = self._walk(root, observed)
            new_refs = (ref for ref in order if ref not in self._jobs)
            for ref in new_refs:
                pending[ref] = self._job(self._index.by_ref[ref], available)
            if missing is not None and observed is None:
                raise _Invalid(missing, "missing_input")
        except _Invalid as error:
            # Only standalone structural queries can be safely memoized.
            if observed is None:
                self._failures[root] = error.failure
            return error.failure
        if missing is not None:
            return PlanningFailure(missing, "missing_input", self._premises(root))
        self._budget.check()
        self._jobs.update(pending)
        return order

    def sources(self, ref: Ref) -> tuple[Source, ...]:
        """Return the committed job's source files in local compilation order."""
        return self._jobs[ref].sources

    def _walk(
        self, root: Ref, observed: Mapping[Ref, _Observation] | None
    ) -> tuple[tuple[Ref, ...], Ref | None]:
        """Find known rejections before parsing headers or dispatching any job.

        Missing bindings prevent execution, never local structural checks.
        """
        order: list[Ref] = []
        missing: set[Ref] = set()
        for ref in self._postorder(root, observed):
            if ref not in self._index.by_ref:
                missing.add(ref)
            else:
                order.append(ref)
        return tuple(order), min(missing, default=None)

    def _covered(self, ref: Ref, observed: Mapping[Ref, _Observation] | None) -> bool:
        if observed is not None:
            prior = observed.get(ref)
            if prior is None:
                return False
            if prior.status == "rejected":
                raise _Invalid(prior.culprit or ref, "rejected_input")
        # A previous missing-input observation need not have a committed job.
        return ref in self._jobs

    def _postorder(self, root: Ref, observed: Mapping[Ref, _Observation] | None) -> Iterator[Ref]:
        """Visit each new vertex once, storing only direct edges on the active path."""
        stack: list[Iterator[Ref]] = [iter((root,))]
        active: dict[Ref, None] = {}
        seen: set[Ref] = set()
        while stack:
            ref = next(stack[-1], None)
            if ref is None and not active:
                break
            if ref is None:
                stack.pop()
                # The active map is insertion-ordered like the iterator stack.
                yield active.popitem()[0]
                continue
            if ref in active:
                raise _Invalid(ref, "cycle")
            if ref in seen or self._covered(ref, observed):
                continue
            seen.add(ref)
            artifact = self._index.by_ref.get(ref)
            if artifact is None:
                yield ref
                continue
            self._budget.charge(1 + len(_imports(artifact)) + len(artifact.sources))
            active[ref] = None
            stack.append(iter(_edges(artifact, self._index)))

    def _job(self, artifact: Artifact, jobs: Mapping[Ref, _Job]) -> _Job:
        size = sum(len(source.content) for source in artifact.sources)
        self._budget.charge(1 + size // 1024)
        with self._budget.reserve(64 * size + 2048 * len(artifact.sources)):
            sources, external = _source_order(artifact)
            needed = {name for name in external if name.split(".")[0] not in _STANDARD}
            parents = _imports(artifact)
            open_imports = any(ref not in jobs or jobs[ref].open_imports for ref in parents)
            if open_imports:
                # No missing artifact can provide modules with reserved names.
                needed = {name for name in needed if name.split(".")[0].casefold() in _RESERVED}
            if needed:
                self._validate_imports(artifact.ref, parents, needed)

        own = {folded_name(source.path) for source in sources}
        shared = own.intersection(self._index.shared_names)
        branches = {ref for ref in parents if ref in jobs and jobs[ref].shared}
        if len(branches) + bool(shared) > 1:
            self._check_names(artifact.ref, branches, shared)
        if artifact.target is not None and artifact.target in self._index.by_ref:
            # Compare the two sets of imports without merging the two self scopes.
            target = self._index.by_ref[artifact.target]
            other = {ref for ref in _imports(target) if ref in jobs and jobs[ref].shared}
            if other and branches:
                self._check_names(artifact.ref, branches | other, set())
        return _Job(sources, bool(shared or branches), open_imports)

    def _premises(self, root: Ref) -> tuple[Ref, ...]:
        """Preserve known direct and inherited assumptions of a blocked witness."""
        with self._budget.reserve(96 * len(self._index.by_ref)):
            premises = {
                ref
                for artifact in self._scope((root,))
                for ref in artifact.assumptions
                if ref in self._index.by_ref
            }
            self._budget.charge(len(premises) * len(premises).bit_length())
            return tuple(sorted(premises))

    def _scope(self, parents: tuple[Ref, ...]) -> Iterator[Artifact]:
        """Lazily stream import ancestors, excluding comparison targets."""
        queue = deque(parents)
        seen: set[Ref] = set()
        while queue:
            ref = queue.popleft()
            if ref in seen or ref not in self._index.by_ref:
                continue
            seen.add(ref)
            artifact = self._index.by_ref[ref]
            self._budget.charge(1 + len(_imports(artifact)) + len(artifact.sources))
            yield artifact
            queue.extend(_imports(artifact))

    def _check_names(self, ref: Ref, branches: set[Ref], names: set[str]) -> None:
        for artifact in self._scope(tuple(sorted(branches))):
            paths = {folded_name(source.path) for source in artifact.sources}
            if not names.isdisjoint(paths):
                raise _Invalid(ref, "module_collision")
            names.update(paths.intersection(self._index.shared_names))

    def _validate_imports(self, ref: Ref, parents: tuple[Ref, ...], needed: set[str]) -> None:
        for artifact in self._scope(tuple(sorted(parents))):
            for source in artifact.sources:
                needed.discard(source.path.removesuffix(".lean").replace("/", "."))
            if not needed:
                return
        raise _Invalid(ref, "unsupported_import")
