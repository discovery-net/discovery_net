"""Immutable compiled modules. Paths are derived afresh in each disposable workspace."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path

from discovery_net.knowledge_graph import validate_lean_module_path

from .execution import Workspace
from .files import OleanSizeLimitError, read_module
from .model import Counts, Rejected
from .plan import Job, module
from .process import Limits

_COMPANIONS = (".server", ".private")


@dataclass(frozen=True, slots=True)
class Part:
    data: bytes
    sha256: str
    size: int

    def check(self, limit: int) -> None:
        if self.size > limit:
            raise OleanSizeLimitError("compiled file exceeds limit")
        if len(self.data) != self.size or hashlib.sha256(self.data).hexdigest() != self.sha256:
            raise Rejected("corrupt compiled module or companion")


@dataclass(frozen=True, slots=True)
class Module:
    source: str
    main: Part
    companions: tuple[Part, ...] = ()

    def __post_init__(self) -> None:
        validate_lean_module_path(self.source)

    @property
    def size(self) -> int:
        return self.main.size + sum(p.size for p in self.companions)

    def stage(self, root: Path) -> dict[str, str]:
        path = output_path(root, self.source)
        path.write_bytes(self.main.data)
        if self.companions:
            for suffix, part in zip(_COMPANIONS, self.companions, strict=True):
                path.with_name(path.name + suffix).write_bytes(part.data)
        return {"module": module(self.source), "path": str(path)}


def output_path(root: Path, source: str) -> Path:
    path = (root / source).with_suffix(".olean")
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


def collect(layout: Workspace, source: str, limits: Limits, *, used: int = 0) -> Module:
    """Read a bounded regular file only after the subprocess group has exited."""
    path = (layout.output / source).with_suffix(".olean")
    remaining = limits.max_artifact_olean_bytes - used

    def read(file: Path) -> Part:
        nonlocal remaining
        data = read_module(layout.output, file, min(limits.max_olean_bytes, remaining))
        remaining -= len(data)
        return Part(data, hashlib.sha256(data).hexdigest(), len(data))

    main = read(path)
    companions = tuple(path.with_name(path.name + suffix) for suffix in _COMPANIONS)
    if any(file.is_symlink() or file.exists() for file in companions):
        return Module(source, main, tuple(read(file) for file in companions))
    return Module(source, main)


@dataclass(frozen=True, slots=True)
class Bundle:
    build: str
    modules: tuple[Module, ...]

    @property
    def size(self) -> int:
        return sum(m.size for m in self.modules)


@dataclass(frozen=True, slots=True)
class Checked:
    job: Job
    bundle: Bundle


def validate_integrity(job: Job, bundle: Bundle, limits: Limits, counts: Counts) -> Checked:
    """Verify the expected build and complete ordered file set without invoking Lean."""
    counts.integrity_checks += 1
    if job.build != bundle.build or tuple(m.source for m in bundle.modules) != tuple(
        f.path for f in job.files
    ):
        raise Rejected("unexpected artifact identity or module manifest")
    if bundle.size > limits.max_artifact_olean_bytes:
        raise OleanSizeLimitError("artifact exceeds limit")
    for mod in bundle.modules:
        if len(mod.companions) not in (0, len(_COMPANIONS)):
            raise Rejected("incomplete module companions")
        for part in (mod.main, *mod.companions):
            part.check(limits.max_olean_bytes)
    return Checked(job, bundle)
