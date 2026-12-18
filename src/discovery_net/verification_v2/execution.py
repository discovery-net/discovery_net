"""Turn a compiler, probe, or replay request into one bounded process."""

from __future__ import annotations

import os
import tempfile
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from .model import Counts, FailureKind, Incomplete, Rejected
from .process import BoundedProcessResult, Limits, run_bounded_process
from .sandbox import Grants


def remaining(deadline: float) -> float:
    seconds = deadline - time.monotonic()
    if seconds <= 0:
        raise Incomplete("overall verification time budget exhausted", FailureKind.BUDGET_EXHAUSTED)
    return seconds


@dataclass(frozen=True, slots=True)
class Workspace:
    """Fresh host-owned inputs. Only work is writable by the subprocess."""

    root: Path

    @property
    def work(self) -> Path:
        return self.root / "work"

    @property
    def modules(self) -> Path:
        return self.root / "imports"

    @property
    def source(self) -> Path:
        return self.root / "source"

    @property
    def home(self) -> Path:
        return self.work / "home"

    @property
    def tmp(self) -> Path:
        return self.work / "tmp"

    @property
    def output(self) -> Path:
        return self.work / "out"

    def prepare(self) -> None:
        for directory in (self.source, self.modules, self.home, self.tmp, self.output):
            directory.mkdir(parents=True)


@contextmanager
def workspace(counts: Counts) -> Iterator[Workspace]:
    with tempfile.TemporaryDirectory(prefix="dn-lean-") as tmp:
        counts.workspaces += 1
        layout = Workspace(Path(tmp).resolve())
        layout.prepare()
        yield layout


@dataclass(frozen=True, slots=True)
class Installation:
    prefix: Path
    lib: Path
    libraries: tuple[Path, ...]

    @property
    def lean(self) -> str:
        return str(self.prefix / "bin" / "lean")


@dataclass(frozen=True, slots=True)
class ExecutionPlan:
    layout: Workspace
    search: tuple[Path, ...]
    grants: Grants
    shared_lib: Path | None = None

    @classmethod
    def compiler(cls, layout: Workspace, lean: Installation) -> ExecutionPlan:
        readable = (lean.prefix, *lean.libraries, layout.source, layout.modules)
        return cls(
            layout,
            (lean.lib, *lean.libraries, layout.modules),
            Grants(layout.work, readable, (layout.home, layout.tmp)),
        )

    @classmethod
    def checker(cls, layout: Workspace, lean: Installation, checker: Path) -> ExecutionPlan:
        # Checker reads submitted modules by explicit path. Never import them by name.
        readable = (lean.prefix, checker, *lean.libraries, layout.source, layout.modules)
        return cls(
            layout,
            (lean.lib, checker, *lean.libraries),
            Grants(layout.work, readable, (layout.home, layout.tmp)),
            lean.lib,
        )

    def environment(self) -> dict[str, str]:
        env = {
            "HOME": str(self.layout.home),
            "TMPDIR": str(self.layout.tmp),
            "LEAN_PATH": os.pathsep.join(map(str, self.search)),
            "PATH": os.defpath,
        }
        if self.shared_lib:
            env.update(LD_LIBRARY_PATH=str(self.shared_lib), DYLD_LIBRARY_PATH=str(self.shared_lib))
        return env


@dataclass(frozen=True, slots=True)
class Run:
    limits: Limits
    deadline: float
    counts: Counts

    def execute(
        self, plan: ExecutionPlan, args: tuple[str, ...], label: str, *, compiling: bool = False
    ) -> None:
        command = plan.grants.wrap(args, self.limits)
        timeout = min(self.limits.timeout_seconds, remaining(self.deadline))
        result = run_bounded_process(
            command, plan.layout.work, plan.environment(), self.limits, timeout
        )
        check_limits(result, label)
        if not result.returncode:
            return
        details = (
            (result.stderr or result.stdout).strip().replace(str(plan.layout.root), "<workspace>")
        )
        if "unknown module prefix 'Mathlib'" in details:
            raise Incomplete(
                "Mathlib is unavailable. Pass --mathlib-root with a trusted pinned build.",
                FailureKind.MATHLIB_UNAVAILABLE,
            )
        reason = f"Lean failed while {label}: {details[:600] or result.returncode}"
        if compiling and result.returncode > 0:
            raise Rejected(reason)
        raise Incomplete(reason)


def check_limits(result: BoundedProcessResult, label: str) -> None:
    errors = (
        (result.output_limit_exceeded, FailureKind.OUTPUT_LIMIT, "exceeded output limit"),
        (result.oom_killed, FailureKind.OOM_KILL, "exceeded memory limit"),
        (result.file_size_limit_exceeded, FailureKind.FILE_SIZE_LIMIT, "exceeded file size limit"),
        (result.timed_out or result.cpu_limit_exceeded, FailureKind.TIMEOUT, "timed out"),
    )
    for hit, kind, reason in errors:
        if hit:
            raise Incomplete(f"Lean process {reason} while {label}", kind)
