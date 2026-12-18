"""Identify a pinned installation separately from building the trusted checker."""

from __future__ import annotations

import hashlib
import os
import re
import subprocess
import tempfile
from dataclasses import dataclass
from functools import cached_property
from importlib.resources import files
from pathlib import Path

from .execution import ExecutionPlan, Installation, Run, check_limits, remaining, workspace
from .mathlib import MATHLIB_REVISIONS, load_mathlib
from .model import FailureKind, Incomplete
from .plan import Environment, digest
from .process import Limits, run_bounded_process

_MAIN = "\ndef main (args : List String) : IO Unit := DiscoveryVerify.runChecker args\n"


@dataclass(frozen=True, slots=True)
class Checker:
    root: Path
    command: tuple[str, ...]


class Toolchain:
    """One operator-selected installation per open verifier. Build lazily on replay."""

    def __init__(self, binary: str, mathlib: Path | None):
        self.binary = binary
        self.mathlib = mathlib
        self._directory: tempfile.TemporaryDirectory[str] | None = None
        self._checker: Checker | None = None
        self._probed = False

    def _query(self, flag: str) -> str:
        try:
            return subprocess.check_output(
                (self.binary, flag), text=True, timeout=10, stderr=subprocess.PIPE
            ).strip()
        except (OSError, subprocess.SubprocessError) as error:
            raise Incomplete(f"failed to query Lean: {error}") from error

    @cached_property
    def _build_version(self) -> str:
        return self._query("--version")

    @cached_property
    def version(self) -> str:
        match = re.search(r"version\s+([\w.-]+)", self._build_version)
        if not match:
            raise Incomplete("unrecognized Lean version")
        return match[1]

    @cached_property
    def source(self) -> str:
        return files(__package__).joinpath("checker.lean").read_text(encoding="utf-8") + _MAIN

    @cached_property
    def pinned(self) -> tuple[Installation, Environment]:
        prefix = Path(self._query("--print-prefix")).resolve(strict=True)
        lib = Path(self._query("--print-libdir")).resolve(strict=True)
        try:
            mathlib = load_mathlib(self.mathlib, self.version) if self.mathlib else None
        except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
            raise Incomplete(
                f"Mathlib unavailable: {error}", FailureKind.MATHLIB_UNAVAILABLE
            ) from error
        libs = mathlib.libraries if mathlib else ()
        revision = (
            digest(MATHLIB_REVISIONS[self.version], sorted(mathlib.reserved_roots))
            if mathlib
            else None
        )
        fingerprint = Environment(
            digest(self.version, self._build_version),
            revision,
            hashlib.sha256(self.source.encode()).hexdigest(),
            mathlib.reserved_roots if mathlib else frozenset(),
        )
        return Installation(prefix, lib, libs), fingerprint

    def check_pin(self, pin: str) -> None:
        if pin.rpartition(":")[2].removeprefix("v") != self.version:
            raise Incomplete(
                f"toolchain mismatch: artifact pins '{pin}', local Lean is {self.version}",
                FailureKind.TOOLCHAIN_MISMATCH,
            )

    def probe(self, run: Run) -> None:
        if self._probed:
            return
        lean, _ = self.pinned
        with workspace(run.counts) as layout:
            run.execute(
                ExecutionPlan.compiler(layout, lean), (lean.lean, "--version"), "probing sandbox"
            )
        self._probed = True

    def checker(self, run: Run) -> Checker:
        if self._checker is None:
            self.close()
            directory = tempfile.TemporaryDirectory(prefix="dn-checker-")
            try:
                self._checker = self._build(Path(directory.name).resolve(), run)
            except BaseException:
                directory.cleanup()
                raise
            self._directory = directory
        return self._checker

    def _build(self, root: Path, run: Run) -> Checker:
        lean, _ = self.pinned
        main = root / "Main.lean"
        main.write_text(self.source, encoding="utf-8")
        native = root / "checker"
        compiler = lean.prefix / "bin" / "leanc"
        fallback = Checker(root, (lean.lean, "--threads=1", "--run", str(main)))
        if not compiler.is_file():
            return fallback
        c_file = root / "checker.c"
        env = {
            "LEAN_PATH": str(lean.lib),
            "HOME": str(root),
            "PATH": os.environ.get("PATH", os.defpath),
        }
        commands = (
            (lean.lean, f"--root={root}", "-c", str(c_file), str(main)),
            (
                str(compiler),
                "-O2",
                "-o",
                str(native),
                str(c_file),
                f"-Wl,-rpath,{lean.lib}",
                "-lleanshared",
            ),
        )
        for command in commands:
            result = run_bounded_process(
                command, root, env, Limits(), min(60.0, remaining(run.deadline))
            )
            check_limits(result, "building trusted checker")
            if result.returncode:
                return fallback
        return Checker(root, (str(native),))

    def close(self) -> None:
        if self._directory:
            self._directory.cleanup()
        self._directory = None
        self._checker = None
