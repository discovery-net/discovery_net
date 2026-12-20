"""Run the repository's Python checks on changed files or the entire checkout."""

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

from tools.dead_code import check_unused
from tools.python_policy import check_source

RULES = "ARG,C901,PLR0912,D100,D104,D419,RET505,RET506,RET507,RET508"
GENERATED = Path("src/discovery_net/_cometbft")


def _git(*args: str) -> bytes:
    return subprocess.check_output(["git", *args])


def _default_base() -> str:
    for ref in ("upstream/main", "origin/main", "main"):
        command = ["git", "rev-parse", "--verify", "--quiet", ref]
        if subprocess.run(command, stdout=subprocess.DEVNULL).returncode == 0:
            return ref
    raise SystemExit("No main branch found. Set LINT_BASE to the target commit or branch.")


def _is_lintable(path: Path) -> bool:
    return (
        path.suffix in {".py", ".pyi"}
        and not path.is_relative_to(GENERATED)
        and not path.is_symlink()
        and path.is_file()
    )


def _selected_files(targets: list[str]) -> list[Path]:
    """Expand explicit file or directory paths into sorted lintable Python files."""
    cwd = Path.cwd().resolve()
    found: set[Path] = set()
    for raw in targets:
        target = Path(raw)
        if not target.exists():
            raise SystemExit(f"Path not found: {raw}")
        resolved = target.resolve()
        rel = resolved.relative_to(cwd) if resolved.is_relative_to(cwd) else target
        candidates = rel.rglob("*") if rel.is_dir() else [rel]
        found.update(path for path in candidates if _is_lintable(path))
    return sorted(found)


def python_files(base: str | None) -> list[Path]:
    """Select existing Python files, including untracked files. None selects all."""
    if base is None:
        tracked = _git("ls-files", "--cached", "-z")
    else:
        revision = _git("rev-parse", "--verify", "--end-of-options", f"{base}^{{commit}}").strip()
        start = _git("merge-base", revision.decode(), "HEAD").strip().decode()
        tracked = _git("diff", "--no-renames", "--name-only", "-z", start, "--")
    new = _git("ls-files", "--others", "--exclude-standard", "-z")
    paths = {Path(os.fsdecode(name)) for name in (tracked + new).split(b"\0") if name}
    return sorted(path for path in paths if _is_lintable(path))


def _advice(paths: list[str]) -> None:
    """Keep the preview nesting rule separate from the stable, blocking Ruff checks."""
    output = subprocess.check_output(
        [
            sys.executable,
            "-m",
            "ruff",
            "check",
            "--preview",
            "--select",
            "PLR1702,PLR0913",
            "--output-format=json",
            "--exit-zero",
            "--",
            *paths,
        ]
    )
    reported: set[tuple[str, int, str]] = set()
    for issue in json.loads(output):
        location = (issue["filename"], issue["location"]["row"], issue["code"])
        if location in reported:
            continue
        reported.add(location)
        path = Path(issue["filename"]).relative_to(Path.cwd())
        message = issue["message"]
        if issue["code"] == "PLR0913":
            message += ". Consider a typed configuration object for related settings."
        print(f"{path}:{issue['location']['row']}: warning {issue['code']} {message}")


def lint(files: list[Path]) -> int:
    """Run all checks even if one fails, without letting an empty diff select the repository."""
    if not files:
        print("No Python files to lint.")
        return 0
    paths = [f"./{path}" for path in files]
    print(f"Checking {len(paths)} Python file(s).", flush=True)
    ruff = [sys.executable, "-m", "ruff"]
    check = subprocess.run([*ruff, "check", "--extend-select", RULES, "--", *paths])
    formatting = subprocess.run([*ruff, "format", "--check", "--", *paths])
    _advice(paths)
    errors = sum(check_source(path) for path in files)
    analysis_error = check_unused(files)
    return int(bool(check.returncode or formatting.returncode or errors or analysis_error))


def main() -> int:
    """Compare the working tree to the branch point unless a full audit is requested."""
    parser = argparse.ArgumentParser(description=__doc__)
    scope = parser.add_mutually_exclusive_group()
    scope.add_argument("--base", help="target ref or SHA (defaults to LINT_BASE or main)")
    scope.add_argument("--all", action="store_true", help="audit all Python files")
    parser.add_argument("paths", nargs="*", help="optional files or directories to audit")
    args = parser.parse_args()
    if args.paths:
        if args.all or args.base:
            parser.error("positional paths cannot be combined with --all or --base")
        return lint(_selected_files(args.paths))
    base = None if args.all else args.base or os.getenv("LINT_BASE") or _default_base()
    if base:
        print(f"Linting changes since the merge base with {base}.", flush=True)
    return lint(python_files(base))


if __name__ == "__main__":
    sys.exit(main())
