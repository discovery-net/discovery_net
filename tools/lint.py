"""Run the repository's Python checks on changed files or the entire checkout."""

import argparse
import json
import os
import subprocess
import sys
import tokenize
from collections.abc import Mapping
from pathlib import Path

from tools._diff_scope import (
    FileDiff,
    RuffIssue,
    filter_advice_issues,
    filter_policy_diagnostics,
    filter_ruff_issues,
    load_file_diff,
)
from tools.dead_code import check_unused
from tools.python_policy import check_source

RULES = "ARG,C901,PLR0912,D100,D104,D419,RET505,RET506,RET507,RET508"
_ADVICE_RULES = "PLR1702,PLR0913"
GENERATED = Path("src/discovery_net/_cometbft")


def _git(*args: str) -> bytes:
    return subprocess.check_output(["git", *args])


def _merge_base(base: str) -> str:
    revision = _git("rev-parse", "--verify", "--end-of-options", f"{base}^{{commit}}").strip()
    return _git("merge-base", revision.decode(), "HEAD").strip().decode()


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
        start = _merge_base(base)
        tracked = _git("diff", "--no-renames", "--name-only", "-z", start, "--")
    new = _git("ls-files", "--others", "--exclude-standard", "-z")
    paths = {Path(os.fsdecode(name)) for name in (tracked + new).split(b"\0") if name}
    return sorted(path for path in paths if _is_lintable(path))


def _parse_ruff_json(raw: bytes, resolved_map: Mapping[Path, Path]) -> list[RuffIssue]:
    issues: list[RuffIssue] = []
    for item in json.loads(raw):
        filename = Path(item["filename"])
        path = resolved_map.get(filename.resolve(), filename)
        location = item["location"]
        issues.append(
            RuffIssue(
                path=path,
                row=int(location["row"]),
                column=int(location["column"]),
                code=item["code"],
                message=str(item["message"]),
            )
        )
    return issues


def _ruff_json_files(paths: list[str], extra_args: list[str], files: list[Path]) -> list[RuffIssue]:
    command = [
        sys.executable,
        "-m",
        "ruff",
        "check",
        *extra_args,
        "--output-format=json",
        "--exit-zero",
        "--",
        *paths,
    ]
    resolved_map = {path.resolve(): path for path in files}
    return _parse_ruff_json(subprocess.check_output(command), resolved_map)


def _ruff_json_stdin(path: Path, source: str, extra_args: list[str]) -> list[RuffIssue]:
    command = [
        sys.executable,
        "-m",
        "ruff",
        "check",
        *extra_args,
        "--stdin-filename",
        path.as_posix(),
        "--output-format=json",
        "--exit-zero",
        "-",
    ]
    output = subprocess.check_output(command, input=source.encode("utf-8"))
    return _parse_ruff_json(output, {path.resolve(): path})


def _group_by_path(issues: list[RuffIssue]) -> dict[Path, list[RuffIssue]]:
    grouped: dict[Path, list[RuffIssue]] = {}
    for issue in issues:
        grouped.setdefault(issue.path, []).append(issue)
    return grouped


def _run_ruff_diff(files: list[Path], paths: list[str], diffs: Mapping[Path, FileDiff]) -> int:
    extra = ["--extend-select", RULES]
    by_path = _group_by_path(_ruff_json_files(paths, extra, files))
    findings: list[RuffIssue] = []
    for path in files:
        file_issues = by_path.get(path, [])
        if not file_issues:
            continue
        file_diff = diffs[path]
        base_issues = (
            []
            if file_diff.is_new or file_diff.base_source is None
            else _ruff_json_stdin(path, file_diff.base_source, extra)
        )
        findings.extend(filter_ruff_issues(file_issues, file_diff, base_issues))
    for issue in findings:
        code = issue.code or "invalid-syntax"
        print(f"{issue.path}:{issue.row}:{issue.column}: {code} {issue.message}")
    return int(bool(findings))


def _filtered_advice_issues(
    files: list[Path],
    raw_issues: list[RuffIssue],
    diffs: Mapping[Path, FileDiff],
    extra: list[str],
) -> list[RuffIssue]:
    by_path = _group_by_path(raw_issues)
    issues: list[RuffIssue] = []
    for path in files:
        file_issues = by_path.get(path, [])
        if not file_issues:
            continue
        file_diff = diffs[path]
        base_issues = (
            []
            if file_diff.is_new or file_diff.base_source is None
            else _ruff_json_stdin(path, file_diff.base_source, extra)
        )
        issues.extend(filter_advice_issues(file_issues, file_diff, base_issues))
    return issues


def _advice(
    files: list[Path],
    paths: list[str],
    diffs: Mapping[Path, FileDiff] | None = None,
) -> None:
    """Keep the preview nesting rule separate from the stable, blocking Ruff checks."""
    extra = ["--preview", "--select", _ADVICE_RULES]
    raw_issues = _ruff_json_files(paths, extra, files)
    issues = (
        raw_issues if diffs is None else _filtered_advice_issues(files, raw_issues, diffs, extra)
    )
    reported: set[tuple[Path, int, str | None]] = set()
    for issue in issues:
        location = (issue.path, issue.row, issue.code)
        if location in reported:
            continue
        reported.add(location)
        message = issue.message
        if issue.code == "PLR0913":
            message += ". Consider a typed configuration object for related settings."
        print(f"{issue.path}:{issue.row}: warning {issue.code} {message}")


def _check_policy_diff(path: Path, file_diff: FileDiff) -> int:
    errors = 0
    try:
        with tokenize.open(path) as stream:
            source = stream.read()
        for line, message in filter_policy_diagnostics(path, source, file_diff):
            print(f"{path}:{line}: {message}")
            errors += int(not message.startswith("warning"))
    except (SyntaxError, tokenize.TokenError, UnicodeError) as error:
        print(f"{path}: cannot parse Python source: {error}")
        return 1
    return errors


def lint(files: list[Path], *, base: str | None = None) -> int:
    """Run all checks even if one fails, without letting an empty diff select the repository."""
    if not files:
        print("No Python files to lint.")
        return 0
    paths = [f"./{path}" for path in files]
    print(f"Checking {len(paths)} Python file(s).", flush=True)
    ruff = [sys.executable, "-m", "ruff"]
    formatting = subprocess.run([*ruff, "format", "--check", "--", *paths])
    if base is None:
        check_rc = subprocess.run(
            [*ruff, "check", "--extend-select", RULES, "--", *paths]
        ).returncode
        _advice(files, paths)
        errors = sum(check_source(path) for path in files)
        analysis_error = check_unused(files)
    else:
        start = _merge_base(base)
        diffs = {path: load_file_diff(start, path) for path in files}
        check_rc = _run_ruff_diff(files, paths, diffs)
        _advice(files, paths, diffs)
        errors = sum(_check_policy_diff(path, diffs[path]) for path in files)
        allowed = {path: diff.changed_lines for path, diff in diffs.items() if not diff.is_new}
        analysis_error = check_unused(files, allowed_lines=allowed)
    return int(bool(check_rc or formatting.returncode or errors or analysis_error))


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
    return lint(python_files(base), base=base)


if __name__ == "__main__":
    sys.exit(main())
