"""Plan required edges once. Witnesses enter only when the coordinator requests them."""

from __future__ import annotations

import hashlib
import json
import re
from collections import defaultdict
from collections.abc import Mapping
from dataclasses import dataclass, field
from graphlib import CycleError, TopologicalSorter
from types import MappingProxyType

from discovery_net.knowledge_graph import ArtifactRef, Contribution, LeanRole, LeanSpec, SourceFile

from .model import ContributionSource, Counts, Rejected

_IMPORT = re.compile(
    r"^\s*(?:(?:public|private)\s+)?(?:meta\s+)?import\s+(?:all\s+)?([\w.]+)", re.M
)
FLAGS = ("--threads=1",)


def digest(*parts: object) -> str:
    return hashlib.sha256(json.dumps(parts, separators=(",", ":")).encode()).hexdigest()


def module(path: str) -> str:
    return path.removesuffix(".lean").replace("/", ".")


@dataclass(frozen=True, slots=True)
class Snapshot:
    items: Mapping[ArtifactRef, Contribution]
    witnesses: Mapping[ArtifactRef, tuple[ArtifactRef, ...]]

    @classmethod
    def read(cls, source: ContributionSource) -> Snapshot:
        records = source.items() if isinstance(source, Mapping) else source.all_contributions()
        items: dict[ArtifactRef, Contribution] = {}
        witnesses: dict[ArtifactRef, list[ArtifactRef]] = defaultdict(list)
        for ref, item in records:
            if ref in items:
                raise Rejected(f"duplicate artifact '{ref}'")
            items[ref] = item
            if item.lean and item.lean.target:
                witnesses[item.lean.target].append(ref)
        return cls(
            MappingProxyType(items), MappingProxyType({k: tuple(v) for k, v in witnesses.items()})
        )

    def spec(self, ref: ArtifactRef) -> LeanSpec:
        item = self.items.get(ref)
        if item is None:
            raise Rejected(f"artifact '{ref}' was not found")
        if item.lean is None:
            raise Rejected(f"artifact '{ref}' does not declare a LeanSpec")
        return item.lean


@dataclass(frozen=True, slots=True)
class Environment:
    toolchain: str
    mathlib: str | None
    checker: str
    reserved: frozenset[str] = frozenset()


def _sources(item: Contribution, spec: LeanSpec, env: Environment) -> tuple[SourceFile, ...]:
    by_name = {module(f.path): f for f in item.files if f.path.endswith(".lean")}
    graph: TopologicalSorter[str] = TopologicalSorter()
    entry = module(spec.entrypoint)
    for name, file in by_name.items():
        if name.partition(".")[0].casefold() in env.reserved:
            raise Rejected(f"'{file.path}' shadows a trusted Mathlib package")
        graph.add(name, *(dep for dep in _IMPORT.findall(file.content) if dep in by_name))
    # The statement sealer treats the final module specially.
    graph.add(entry, *(name for name in by_name if name != entry))
    return tuple(by_name[name] for name in graph.static_order())


def _parents(snapshot: Snapshot, ref: ArtifactRef) -> tuple[ArtifactRef, ...]:
    spec = snapshot.spec(ref)
    for dep in spec.dependencies:
        if snapshot.spec(dep).role not in (LeanRole.CONTEXT, LeanRole.PROOF):
            raise Rejected(f"dependency '{dep}' must be a Lean context or proof artifact")
    targets = (spec.target,) if spec.target else ()
    for stmt in spec.assumptions + targets:
        if snapshot.spec(stmt).role is not LeanRole.STATEMENT:
            raise Rejected(f"assumption or target '{stmt}' must be a Lean statement")
    parents = spec.dependencies + spec.assumptions + targets
    for parent in parents:
        if snapshot.spec(parent).toolchain != spec.toolchain:
            raise Rejected(f"toolchain mismatch between '{ref}' and '{parent}'")
    return parents


@dataclass(frozen=True, slots=True, eq=False)
class Job:
    """A vertex of the immutable DAG. Share predecessor objects, never copy ancestor maps."""

    ref: ArtifactRef
    item: Contribution
    environment: Environment
    imports: tuple[Job, ...] = field(repr=False)
    target: Job | None = field(repr=False)
    files: tuple[SourceFile, ...] = field(init=False)
    build: str = field(init=False)
    identity: str = field(init=False)

    @property
    def spec(self) -> LeanSpec:
        assert self.item.lean is not None
        return self.item.lean

    @property
    def requires(self) -> tuple[Job, ...]:
        return self.imports + ((self.target,) if self.target else ())

    def __post_init__(self) -> None:
        spec, env = self.spec, self.environment
        if tuple(job.ref for job in self.imports) != spec.dependencies + spec.assumptions:
            raise Rejected("unexpected imports")
        if (self.target.ref if self.target else None) != spec.target:
            raise Rejected("unexpected proof target")
        object.__setattr__(self, "files", _sources(self.item, spec, env))
        # Supplement the signed reference with actual inputs for in-memory callers.
        build = digest(
            "lean-build-v2",
            self.ref,
            self.item.kind,
            spec.role,
            spec.toolchain,
            spec.declaration,
            spec.entrypoint,
            spec.target,
            spec.dependencies,
            spec.assumptions,
            [(f.path, hashlib.sha256(f.content.encode()).hexdigest()) for f in self.item.files],
            env.toolchain,
            env.mathlib,
            FLAGS,
            [job.build for job in self.requires],
        )
        object.__setattr__(self, "build", build)
        object.__setattr__(
            self,
            "identity",
            digest(
                "lean-certificate-v2", build, env.checker, [job.identity for job in self.requires]
            ),
        )

    def import_order(self) -> tuple[Job, ...]:
        """Materialize only the current import scope, excluding proof targets."""
        graph: TopologicalSorter[Job] = TopologicalSorter()
        stack = list(self.imports)
        seen: set[Job] = set()
        while stack:
            parent = stack.pop()
            if parent in seen:
                continue
            seen.add(parent)
            graph.add(parent, *parent.imports)
            stack.extend(parent.imports)
        return tuple(graph.static_order())


class Planner:
    """Extend a snapshot's plan transactionally. Invalid candidates leave no partial plan."""

    def __init__(self, view: Snapshot, environment: Environment, counts: Counts):
        self.view = view
        self.environment = environment
        self.counts = counts
        self._jobs: dict[ArtifactRef, Job] = {}
        self.jobs = MappingProxyType(self._jobs)
        self._names: set[str] = set()

    def extend(self, root: ArtifactRef) -> tuple[Job, ...]:
        if root in self._jobs:
            return ()
        graph: TopologicalSorter[ArtifactRef] = TopologicalSorter()
        pending = [root]
        unseen: set[ArtifactRef] = set()
        while pending:
            ref = pending.pop()
            if ref in unseen or ref in self.jobs:
                continue
            unseen.add(ref)
            parents = _parents(self.view, ref)
            self.counts.vertices += 1
            self.counts.edges += len(parents)
            graph.add(ref, *(p for p in parents if p not in self.jobs))
            pending.extend(parents)
        try:
            added = []
            for ref in graph.static_order():
                spec = self.view.spec(ref)
                imports = tuple(self.jobs[r] for r in spec.dependencies + spec.assumptions)
                target = self.jobs[spec.target] if spec.target else None
                job = Job(ref, self.view.items[ref], self.environment, imports, target)
                self._jobs[ref] = job
                added.append(job)
            self._check_names(self.jobs[root], added)
        except (CycleError, Rejected) as error:
            for ref in unseen:
                self._jobs.pop(ref, None)
            if isinstance(error, CycleError):
                raise Rejected("cyclic dependency in Lean artifacts or modules") from error
            raise
        return tuple(added)

    def _check_names(self, root: Job, added: list[Job]) -> None:
        # Most closures have no overlapping filenames at all. Only disambiguate
        # scopes if a name could collide. A proof may copy its target's filename.
        paths = [f.path.casefold() for job in added for f in job.files]
        if len(set(paths)) < len(paths) or not self._names.isdisjoint(paths):
            for scope in dict.fromkeys([root, *(j.target for j in added if j.target)]):
                _check_scope(scope)
        self._names.update(paths)


def _check_scope(scope: Job) -> None:
    names: set[str] = set()
    owners = (*scope.import_order(), scope)
    for file in (f for job in owners for f in job.files):
        key = file.path.casefold()
        if key in names:
            raise Rejected(f"Lean module path collision on '{file.path}'")
        names.add(key)
