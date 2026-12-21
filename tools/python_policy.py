"""Check project-specific Python policies on a shared syntax tree."""

import ast
import io
import re
import tokenize
from collections.abc import Iterator
from pathlib import Path

from tools.import_policy import forbidden_imports
from tools.state_policy import numeric_states
from tools.structure_policy import structure_policy
from tools.typing_policy import typing_policy

MAX_FUNCTION_LINES = 40
_BROAD = {"Exception", "BaseException"}
_UNTYPED = {"Any", "object", "dict", "Dict", "Mapping", "MutableMapping"}
_REASON = re.compile(r"# lint-reason:\s*.*\w")


def _name(expr: ast.expr) -> str:
    if isinstance(expr, ast.Name):
        return expr.id
    if isinstance(expr, ast.Attribute):
        return expr.attr
    return ""


def _untyped_config(arg: ast.arg) -> bool:
    """Require a specific type for explicitly named configuration objects."""
    if arg.arg.split("_")[-1] not in {"config", "cfg", "settings", "options"}:
        return False
    if arg.annotation is None:
        return True
    annotation = arg.annotation
    if isinstance(annotation, ast.Constant) and isinstance(annotation.value, str):
        annotation = ast.parse(annotation.value, mode="eval").body
    return any(
        _name(node) in _UNTYPED for node in ast.walk(annotation) if isinstance(node, ast.expr)
    )


def _function_checks(node: ast.FunctionDef | ast.AsyncFunctionDef) -> Iterator[tuple[int, str]]:
    span = (node.end_lineno or node.lineno) - node.lineno + 1
    if span > MAX_FUNCTION_LINES:
        yield node.lineno, f"warning DN001 {node.name} spans {span} lines (aim for 40 or fewer)"
    args = node.args
    for arg in (*args.posonlyargs, *args.args, *args.kwonlyargs):
        if _untyped_config(arg):
            yield arg.lineno, f"DN002 Use a typed configuration object for '{arg.arg}'"


def _broad_handler(handler: ast.ExceptHandler) -> bool:
    exits = (ast.Return, ast.Break, ast.Continue)
    if isinstance(handler.body[-1], ast.Raise) and not any(
        isinstance(node, exits) for node in ast.walk(handler)
    ):
        return False
    if handler.type is None:
        return True
    return any(_name(n) in _BROAD for n in ast.walk(handler.type) if isinstance(n, ast.expr))


def _suppressors(tree: ast.Module) -> set[str]:
    names = {"suppress"}
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module == "contextlib":
            names.update(a.asname or a.name for a in node.names if a.name == "suppress")
    return names


def _suppresses(node: ast.AST, names: set[str]) -> bool:
    if isinstance(node, ast.ExceptHandler):
        return _broad_handler(node)
    if isinstance(node, ast.Call) and _name(node.func) in names:
        return any(_name(arg) in _BROAD for arg in node.args)
    return False


def _reasons(source: str) -> set[int]:
    comments = tokenize.generate_tokens(io.StringIO(source).readline)
    return {
        token.start[0]
        for token in comments
        if token.type == tokenize.COMMENT and _REASON.match(token.string)
    }


def diagnostics(source: str, *, path: Path | None = None) -> Iterator[tuple[int, str]]:
    """Yield one-based source lines and actionable lint messages."""
    tree = ast.parse(source)
    reasons = _reasons(source)
    if path is not None:
        yield from forbidden_imports(path, tree, reasons=reasons)
    yield from numeric_states(tree)
    names = _suppressors(tree)
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            yield from _function_checks(node)
        if not isinstance(node, ast.ExceptHandler | ast.Call) or not _suppresses(node, names):
            continue
        if node.lineno not in reasons and node.lineno - 1 not in reasons:
            yield node.lineno, "DN003 Narrow the exception or explain it with # lint-reason:"
    yield from typing_policy(tree, reasons=reasons, path=path)
    yield from structure_policy(tree, source, reasons=reasons, path=path)


def check_source(path: Path) -> int:
    """Print diagnostics and count blocking findings."""
    errors = 0
    try:
        with tokenize.open(path) as stream:
            source = stream.read()
        for line, message in diagnostics(source, path=path):
            print(f"{path}:{line}: {message}")
            errors += int(not message.startswith("warning"))
    except (SyntaxError, tokenize.TokenError, UnicodeError) as error:
        print(f"{path}: cannot parse Python source: {error}")
        return 1
    return errors
