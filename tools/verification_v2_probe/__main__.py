"""Compile only the bundled, trusted fixtures and discard all outputs afterwards."""

import os
import resource
import signal
import stat
import subprocess
import sys
import time
from contextlib import suppress
from itertools import islice
from pathlib import Path
from tempfile import TemporaryDirectory

from discovery_net.verification_v2.coverage_gate import (
    REVISION,
    Bounds,
    IncompleteCoverage,
    Traversal,
)
from discovery_net.verification_v2.resources import Budget, Limits

from .coverage import Part, compare, filenames, source
from .specimens import MODULES

_FIXTURES = Path(__file__).resolve().parent
_SYSROOT = Path.home() / ".elan/toolchains/leanprover--lean4---v4.36.0"
_LEAN = _SYSROOT / "bin/lean"
_FLAGS = (
    "--threads=1",
    "--trust=0",
    "--memory=1500",
    "--timeout=400000",
    "-D",
    "autoImplicit=false",
    "-D",
    "relaxedAutoImplicit=false",
)


def _stop_if_running(proc: subprocess.Popen[bytes]) -> None:
    """Stop an interrupted process group before the context manager reaps Lean."""
    if proc.returncode is None:
        with suppress(ProcessLookupError):
            os.killpg(proc.pid, signal.SIGKILL)


def _run(work: Path, deadline: float, *args: str, imports: Path | None = None) -> str:
    """Run Lean in a fresh process group.

    Args:
        work: Temporary workspace for the whole experiment.
        deadline: Monotonic deadline shared by all commands.
        *args: Arguments constructed exclusively by this module.
        imports: Optional directory containing the staged Sealed module.

    Returns:
        Bounded diagnostics for human inspection.
    """
    if time.monotonic() >= deadline:
        raise TimeoutError("probe deadline exceeded")
    roots = [_SYSROOT / "lib/lean"] + ([imports] if imports is not None else [])
    env = {
        "HOME": str(work),
        "TMPDIR": str(work),
        "PATH": str(_LEAN.parent),
        "LEAN_PATH": os.pathsep.join(map(str, roots)),
    }
    with (
        (work / "log").open("w+b") as log,
        subprocess.Popen(
            [_LEAN, *args],
            cwd=work,
            env=env,
            start_new_session=True,
            stdin=subprocess.DEVNULL,
            stdout=log,
            stderr=subprocess.STDOUT,
        ) as proc,
    ):
        try:
            code = proc.wait(timeout=deadline - time.monotonic())
        finally:
            _stop_if_running(proc)
        log.seek(0)
        return _diagnostics(code, log.read(65537))


def _diagnostics(code: int, output: bytes) -> str:
    """Bound diagnostic output and surface failed fixture runs."""
    if len(output) > 65536:
        raise RuntimeError("unexpectedly large fixture diagnostics")
    if code:
        raise RuntimeError(f"Lean exited with {code}\n{output.decode(errors='replace')}")
    return output.decode()


def _parts(module: str, files: set[str], *, multipart: bool) -> set[str]:
    """Check the fixed output inventory and exclude compiler IR from the import set."""
    if files != set(filenames(module, multipart=multipart)):
        raise RuntimeError(f"unexpected fixture output for {module}: {files}")
    return {path for path in files if path.startswith(f"{module}.olean")}


def _collect(path: Path, left: int, budget: Budget) -> Part:
    """Bound reads in this trusted workspace. Production collection remains separate."""
    info = path.lstat()
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_nlink != 1
        or info.st_uid != os.geteuid()
        or info.st_size > left
    ):
        raise IncompleteCoverage("unsafe or oversized fixture output")
    budget.charge(info.st_size + 1)
    descriptor = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(descriptor, "rb") as stream:
        if os.fstat(descriptor) != info:
            raise IncompleteCoverage("changed fixture output")
        data = stream.read(info.st_size + 1)
        if len(data) != info.st_size:
            raise IncompleteCoverage("changed fixture size")
    return Part(path.name, data)


def _stage(out: Path, module: str, traversal: Traversal, *, multipart: bool) -> None:
    """Check every output first. Copy just the matched object bytes into fresh files."""
    expected = filenames(module, multipart=multipart)
    with os.scandir(out) as files:
        inventory = {entry.name for entry in islice(files, len(expected) + 1)}
    objects = _parts(module, inventory, multipart=multipart)
    candidates = []
    left = traversal.bounds.size - traversal.size
    for filename in expected:
        part = _collect(out / filename, left, traversal.budget)
        left -= len(part.content)
        candidates.append(part)
    compare(module, tuple(candidates), traversal, multipart=multipart)
    for part in candidates:
        if part.filename not in objects:
            continue
        staged = out.parent / part.filename
        with staged.open("xb") as output:
            output.write(part.content)
        staged.chmod(0o400)
        if module == "Sealed":
            (out.parent / "imports" / part.filename).hardlink_to(staged)


def _build(work: Path, deadline: float, traversal: Traversal, *, multipart: bool) -> None:
    """Build the three trusted specimens with only the sealed dependency staged."""
    layout = work / ("multipart" if multipart else "ordinary")
    imports = layout / "imports"
    imports.mkdir(parents=True)
    for module in MODULES:
        src = layout / f"{module}.lean"
        src.write_bytes(source(module, multipart=multipart))
        out = layout / f"build-{module}"
        out.mkdir()
        result = _run(
            work,
            deadline,
            *_FLAGS,
            f"--root={layout}",
            "-o",
            str(out / f"{module}.olean"),
            str(src),
            imports=imports if module == "Witnesses" else None,
        )
        print(result, end="")
        _stage(out, module, traversal, multipart=multipart)


def main() -> None:
    """Run the fixed probe as a standalone development command on a trusted checkout."""
    if len(sys.argv) != 1:
        raise SystemExit("This probe accepts no arguments or submission files.")
    budget = Budget(Limits(seconds=60), stage="fixed module coverage")
    deadline = time.monotonic() + 60
    resource.setrlimit(resource.RLIMIT_FSIZE, (2**20, 2**20))
    with TemporaryDirectory(prefix="lean-v2-probe-") as directory:
        work = Path(directory)
        if _run(work, deadline, "--githash").strip() != REVISION:
            raise RuntimeError("expected the Lean 4.36.0 release")
        bounds = Bounds()
        with budget.reserve(bounds.size + 1) as lease:
            traversal = Traversal(lease, bounds)
            _build(work, deadline, traversal, multipart=False)
            _build(work, deadline, traversal, multipart=True)
            print(
                f"Fixed reconstruction matched {traversal.size} bytes, {traversal.nodes} nodes, "
                f"{traversal.edges} edges, depth {traversal.depth}, {budget.work_used} work."
            )
        print(_run(work, deadline, *_FLAGS, "--run", str(_FIXTURES / "Audit.lean")), end="")


if __name__ == "__main__":
    main()
