"""Compile only the bundled, trusted fixtures and discard all outputs afterwards."""

import os
import resource
import signal
import subprocess
import sys
import time
from contextlib import suppress
from pathlib import Path
from tempfile import TemporaryDirectory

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
    parts = {f"{module}.olean"}
    sidecars: set[str] = set()
    if multipart:
        parts.update((f"{module}.olean.server", f"{module}.olean.private"))
        sidecars.update((f"{module}.ir", f"{module}.ir.sig"))
    if files != parts | sidecars:
        raise RuntimeError(f"unexpected fixture output for {module}: {files}")
    return parts


def _stage(out: Path, module: str, *, multipart: bool) -> None:
    """Move object parts out of the build tree and expose only Sealed to the compiler."""
    files = {p.name for p in out.iterdir()}
    for name in _parts(module, files, multipart=multipart):
        part = (out / name).rename(out.parent / name)
        part.chmod(0o400)
        if module == "Sealed":
            (out.parent / "imports" / name).hardlink_to(part)


def _build(work: Path, deadline: float, *, multipart: bool) -> None:
    """Build the three trusted specimens with only the sealed dependency staged."""
    layout = work / ("multipart" if multipart else "ordinary")
    imports = layout / "imports"
    imports.mkdir(parents=True)
    for module in ("Claims", "Sealed", "Witnesses"):
        src = layout / f"{module}.lean"
        source = (_FIXTURES / src.name).read_text(encoding="utf-8")
        if multipart:
            header = "public import Sealed\n" if module == "Witnesses" else ""
            source = f"module\n{header}@[expose] public section\n" + source.removeprefix(
                "import Sealed\n"
            )
        src.write_text(source, encoding="utf-8")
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
        _stage(out, module, multipart=multipart)


def main() -> None:
    """Run the fixed probe as a standalone development command on a trusted checkout."""
    if len(sys.argv) != 1:
        raise SystemExit("This probe accepts no arguments or submission files.")
    deadline = time.monotonic() + 60
    resource.setrlimit(resource.RLIMIT_FSIZE, (2**20, 2**20))
    with TemporaryDirectory(prefix="lean-v2-probe-") as directory:
        work = Path(directory)
        if _run(work, deadline, "--githash").strip() != "611c117bfaf7b7ae1cfcf246ce6fba31e8f509e9":
            raise RuntimeError("expected the Lean 4.36.0 release")
        for multipart in (False, True):
            _build(work, deadline, multipart=multipart)
        print(_run(work, deadline, *_FLAGS, "--run", str(_FIXTURES / "Audit.lean")), end="")


if __name__ == "__main__":
    main()
