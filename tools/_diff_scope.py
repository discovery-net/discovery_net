"""Diff-scoped lint filtering so branch checks ratchet new and touched violations only."""

import ast
import io
import re
import subprocess
import tokenize
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from tools.python_policy import diagnostics
from tools.structure_policy import MAX_MODULE_FUNCTIONS, MAX_MODULE_LINES

_HUNK_HEADER = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", re.MULTILINE)
_COMPLEXITY_SCORE = re.compile(r"\((\d+)\s*>\s*\d+\)")
_SYNTAX_CODES = frozenset({None, "invalid-syntax", "E999"})
_MODULE_DOCSTRING_CODES = frozenset({"D100", "D104"})
_COMPLEXITY_CODES = frozenset({"C901", "PLR0912"})
_FUNCTION_WARNING_CODES = frozenset({"DN001", "DN019"})


@dataclass(frozen=True, slots=True)
class DiffHunk:
    """One unified-diff hunk with zero context lines."""

    old_start: int
    old_count: int
    new_start: int
    new_count: int


@dataclass(frozen=True, slots=True)
class ScopeSpan:
    """Source span for a function, method, or class definition."""

    qualname: str
    first_lineno: int
    def_lineno: int
    end_lineno: int


@dataclass(frozen=True, slots=True)
class ModuleScopes:
    """AST-derived function spans, class spans, and module size metrics."""

    functions: tuple[ScopeSpan, ...]
    classes: tuple[ScopeSpan, ...]
    top_level_functions: int
    line_count: int


@dataclass(frozen=True, slots=True)
class RuffIssue:
    """Parsed diagnostic emitted by ``ruff check --output-format=json``."""

    path: Path
    row: int
    column: int
    code: str | None
    message: str


@dataclass(frozen=True, slots=True)
class FileDiff:
    """Diff metadata for one linted Python file against the merge-base commit."""

    path: Path
    base_source: str | None
    hunks: tuple[DiffHunk, ...]
    changed_lines: frozenset[int]
    deletion_anchors: frozenset[int]
    current_scopes: ModuleScopes | None
    base_scopes: ModuleScopes | None

    @property
    def is_new(self) -> bool:
        """Return True when the file did not exist (or could not be parsed) at base."""
        return self.base_source is None or self.base_scopes is None

    def map_to_base_line(self, line: int) -> int | None:
        """Map an untouched current-file line back to its 1-based line in the base file."""
        if line in self.changed_lines:
            return None
        delta = 0
        for hunk in self.hunks:
            if hunk.new_count > 0 and line >= hunk.new_start + hunk.new_count:
                delta += hunk.new_count - hunk.old_count
            elif hunk.new_count == 0 and line > hunk.new_start:
                delta -= hunk.old_count
        return line - delta

    def is_span_touched(self, span: ScopeSpan) -> bool:
        """Return True when added/modified lines or in-body deletions touch ``span``."""
        if any(span.first_lineno <= line <= span.end_lineno for line in self.changed_lines):
            return True
        return any(
            span.first_lineno <= anchor < span.end_lineno for anchor in self.deletion_anchors
        )

    def matching_base_function(self, fn: ScopeSpan) -> ScopeSpan | None:
        """Find the base-file function corresponding to ``fn``."""
        if self.base_scopes is None:
            return None
        base_line = self.map_to_base_line(fn.def_lineno)
        by_line = (
            next((c for c in self.base_scopes.functions if c.def_lineno == base_line), None)
            if base_line is not None
            else None
        )
        if by_line is not None:
            return by_line
        return next((c for c in self.base_scopes.functions if c.qualname == fn.qualname), None)


def parse_diff_hunks(diff_text: str) -> tuple[DiffHunk, ...]:
    """Extract zero-context unified diff hunks from ``git diff -U0`` output."""
    hunks: list[DiffHunk] = []
    for match in _HUNK_HEADER.finditer(diff_text):
        old_start = int(match.group(1))
        old_count = 1 if match.group(2) is None else int(match.group(2))
        new_start = int(match.group(3))
        new_count = 1 if match.group(4) is None else int(match.group(4))
        hunks.append(DiffHunk(old_start, old_count, new_start, new_count))
    return tuple(hunks)


def _collect_scopes(
    body: list[ast.stmt],
    prefix: tuple[str, ...],
    functions: list[ScopeSpan],
    classes: list[ScopeSpan],
) -> None:
    for stmt in body:
        match stmt:
            case ast.FunctionDef() | ast.AsyncFunctionDef():
                first = stmt.decorator_list[0].lineno if stmt.decorator_list else stmt.lineno
                end = stmt.end_lineno or stmt.lineno
                qualname = ".".join((*prefix, stmt.name))
                functions.append(ScopeSpan(qualname, first, stmt.lineno, end))
                _collect_scopes(stmt.body, (*prefix, stmt.name, "<locals>"), functions, classes)
            case ast.ClassDef():
                first = stmt.decorator_list[0].lineno if stmt.decorator_list else stmt.lineno
                end = stmt.end_lineno or stmt.lineno
                qualname = ".".join((*prefix, stmt.name))
                classes.append(ScopeSpan(qualname, first, stmt.lineno, end))
                _collect_scopes(stmt.body, (*prefix, stmt.name), functions, classes)
            case ast.If() | ast.For() | ast.AsyncFor() | ast.While():
                _collect_scopes(stmt.body, prefix, functions, classes)
                _collect_scopes(stmt.orelse, prefix, functions, classes)
            case ast.With() | ast.AsyncWith():
                _collect_scopes(stmt.body, prefix, functions, classes)
            case ast.Try() | ast.TryStar():
                _collect_scopes(stmt.body, prefix, functions, classes)
                for handler in stmt.handlers:
                    _collect_scopes(handler.body, prefix, functions, classes)
                _collect_scopes(stmt.orelse, prefix, functions, classes)
                _collect_scopes(stmt.finalbody, prefix, functions, classes)
            case ast.Match():
                for case in stmt.cases:
                    _collect_scopes(case.body, prefix, functions, classes)


def extract_scopes(source: str) -> ModuleScopes | None:
    """Parse ``source`` and return its function/class spans and module size metrics."""
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return None
    functions: list[ScopeSpan] = []
    classes: list[ScopeSpan] = []
    _collect_scopes(tree.body, (), functions, classes)
    top_fns = sum(
        1 for stmt in tree.body if isinstance(stmt, ast.FunctionDef | ast.AsyncFunctionDef)
    )
    return ModuleScopes(
        functions=tuple(functions),
        classes=tuple(classes),
        top_level_functions=top_fns,
        line_count=len(source.splitlines()),
    )


def _decode_python_bytes(raw: bytes) -> str | None:
    try:
        encoding, _ = tokenize.detect_encoding(io.BytesIO(raw).readline)
        return raw.decode(encoding)
    except (SyntaxError, LookupError, UnicodeError):
        return None


def load_file_diff(start: str, path: Path) -> FileDiff:
    """Build diff metadata comparing working-tree ``path`` to base commit ``start``."""
    try:
        with tokenize.open(path) as stream:
            current_source = stream.read()
        current_scopes = extract_scopes(current_source)
    except (SyntaxError, tokenize.TokenError, UnicodeError, OSError):
        current_scopes = None

    show = subprocess.run(
        ["git", "show", f"{start}:{path.as_posix()}"],
        capture_output=True,
    )
    if show.returncode != 0:
        return FileDiff(path, None, (), frozenset(), frozenset(), current_scopes, None)

    base_source = _decode_python_bytes(show.stdout)
    base_scopes = extract_scopes(base_source) if base_source is not None else None
    if base_source is None or base_scopes is None:
        return FileDiff(path, None, (), frozenset(), frozenset(), current_scopes, None)

    diff_proc = subprocess.run(
        ["git", "diff", "-U0", "--no-renames", start, "--", path.as_posix()],
        capture_output=True,
        check=True,
    )
    hunks = parse_diff_hunks(diff_proc.stdout.decode("utf-8", errors="replace"))
    changed_lines = frozenset(
        line for hunk in hunks for line in range(hunk.new_start, hunk.new_start + hunk.new_count)
    )
    deletion_anchors = frozenset(hunk.new_start for hunk in hunks if hunk.new_count == 0)
    return FileDiff(
        path=path,
        base_source=base_source,
        hunks=hunks,
        changed_lines=changed_lines,
        deletion_anchors=deletion_anchors,
        current_scopes=current_scopes,
        base_scopes=base_scopes,
    )


def complexity_score(message: str) -> int | None:
    """Extract the measured score from Ruff C901/PLR0912 messages like ``(20 > 10)``."""
    match = _COMPLEXITY_SCORE.search(message)
    return int(match.group(1)) if match else None


@dataclass(frozen=True, slots=True)
class _BaseRuffIndex:
    codes: frozenset[str | None]
    by_line_code: dict[tuple[int, str | None], RuffIssue]
    by_position: frozenset[tuple[int, int, str | None]]


def _is_complexity_regression(
    issue: RuffIssue,
    file_diff: FileDiff,
    base_by_line_code: dict[tuple[int, str | None], RuffIssue],
) -> bool:
    if file_diff.current_scopes is None:
        return True
    fn = next((f for f in file_diff.current_scopes.functions if f.def_lineno == issue.row), None)
    if fn is None:
        return True
    if not file_diff.is_span_touched(fn):
        return False
    base_fn = file_diff.matching_base_function(fn)
    if base_fn is None:
        return True
    base_issue = base_by_line_code.get((base_fn.def_lineno, issue.code))
    if base_issue is None:
        return True
    cur_score = complexity_score(issue.message)
    base_score = complexity_score(base_issue.message)
    return cur_score is None or base_score is None or cur_score > base_score


def _should_keep_ruff_issue(
    issue: RuffIssue,
    file_diff: FileDiff,
    base: _BaseRuffIndex,
) -> bool:
    if issue.code in _SYNTAX_CODES:
        return True
    if issue.code in _MODULE_DOCSTRING_CODES:
        return issue.code not in base.codes
    if issue.code in _COMPLEXITY_CODES:
        return _is_complexity_regression(issue, file_diff, base.by_line_code)
    if issue.row in file_diff.changed_lines:
        return True
    base_line = file_diff.map_to_base_line(issue.row)
    return base_line is None or (base_line, issue.column, issue.code) not in base.by_position


def filter_ruff_issues(
    issues: list[RuffIssue],
    file_diff: FileDiff,
    base_issues: list[RuffIssue],
) -> list[RuffIssue]:
    """Keep only syntax errors, new/touched findings, and complexity regressions."""
    if file_diff.is_new:
        return issues
    base = _BaseRuffIndex(
        codes=frozenset(item.code for item in base_issues),
        by_line_code={(item.row, item.code): item for item in base_issues},
        by_position=frozenset((item.row, item.column, item.code) for item in base_issues),
    )
    return [issue for issue in issues if _should_keep_ruff_issue(issue, file_diff, base)]


def filter_advice_issues(
    issues: list[RuffIssue],
    file_diff: FileDiff,
    base_issues: list[RuffIssue],
) -> list[RuffIssue]:
    """Filter advisory Ruff warnings (PLR1702/PLR0913) to touched or new sites."""
    if file_diff.is_new:
        return issues
    base_positions = {(item.row, item.column, item.code) for item in base_issues}
    kept: list[RuffIssue] = []
    for issue in issues:
        if issue.row in file_diff.changed_lines:
            kept.append(issue)
            continue
        base_line = file_diff.map_to_base_line(issue.row)
        if base_line is None or (base_line, issue.column, issue.code) not in base_positions:
            kept.append(issue)
    return kept


def _policy_code(message: str) -> str:
    parts = message.split()
    if len(parts) >= 2 and parts[0] == "warning":
        return parts[1]
    return parts[0] if parts else ""


def _filter_dn017(line: int, message: str, file_diff: FileDiff) -> tuple[int, str] | None:
    if file_diff.is_new or file_diff.current_scopes is None or file_diff.base_scopes is None:
        return (line, message)
    cur = file_diff.current_scopes
    base = file_diff.base_scopes
    lines_worsened = cur.line_count > MAX_MODULE_LINES and (
        base.line_count <= MAX_MODULE_LINES or cur.line_count > base.line_count
    )
    fns_worsened = cur.top_level_functions > MAX_MODULE_FUNCTIONS and (
        base.top_level_functions <= MAX_MODULE_FUNCTIONS
        or cur.top_level_functions > base.top_level_functions
    )
    return (line, message) if (lines_worsened or fns_worsened) else None


def _is_touched_scope(line: int, spans: tuple[ScopeSpan, ...], file_diff: FileDiff) -> bool:
    span = next((item for item in spans if item.def_lineno == line), None)
    return span is None or file_diff.is_span_touched(span)


def _filter_modified_policy_item(
    line: int,
    message: str,
    file_diff: FileDiff,
    base_counts: Counter[tuple[int, str]],
) -> tuple[int, str] | None:
    code = _policy_code(message)
    if code == "DN017":
        return _filter_dn017(line, message, file_diff)
    scopes = file_diff.current_scopes
    if code in _FUNCTION_WARNING_CODES:
        spans = scopes.functions if scopes else ()
        return (line, message) if _is_touched_scope(line, spans, file_diff) else None
    if code == "DN016":
        spans = scopes.classes if scopes else ()
        return (line, message) if _is_touched_scope(line, spans, file_diff) else None
    if line in file_diff.changed_lines:
        return (line, message)
    base_line = file_diff.map_to_base_line(line)
    if base_line is None:
        return (line, message)
    key = (base_line, code)
    if base_counts[key] > 0:
        base_counts[key] -= 1
        return None
    return (line, message)


def filter_policy_diagnostics(
    path: Path,
    source: str,
    file_diff: FileDiff,
) -> list[tuple[int, str]]:
    """Filter ``python_policy.diagnostics`` findings for ``path`` against ``file_diff``."""
    current = list(diagnostics(source, path=path))
    if file_diff.is_new:
        return current

    assert file_diff.base_source is not None
    base_counts = Counter(
        (line, _policy_code(msg)) for line, msg in diagnostics(file_diff.base_source, path=path)
    )
    kept = [
        _filter_modified_policy_item(line, message, file_diff, base_counts)
        for line, message in current
    ]
    return [item for item in kept if item is not None]
