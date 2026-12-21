"""Advisory checks for class size (DN016), module size (DN017), and tuple returns (DN019).

Emits non-blocking design-review warnings on non-test, non-benchmark Python
source files when a class accumulates too many methods/attributes/lines, a
module grows large enough to warrant Split Phase or Extract Module, or a
``src/`` function returns a fixed-length tuple with three or more elements.

Ruff's preview ``PLR0904`` counts only public methods and misses internal
orchestrators with many private helpers, and Ruff has no ``PLR0902`` attribute
limit. All rules here remain advisory (like ``DN001``) and support
``# lint-reason:`` justifications.
"""

import ast
from collections.abc import Iterator
from pathlib import Path
from typing import Final

MAX_CLASS_ATTRIBUTES: Final[int] = 12
MAX_CLASS_METHODS: Final[int] = 15
MAX_CLASS_LINES: Final[int] = 250
MAX_MODULE_LINES: Final[int] = 500
MAX_MODULE_FUNCTIONS: Final[int] = 20
MAX_RETURN_TUPLE_ARITY: Final[int] = 2

_SKIP_DIRS: Final[frozenset[str]] = frozenset({"tests", "benchmarks", "_cometbft"})
_SKIP_HEADER_LINES: Final[int] = 5
_TUPLE_NAMES: Final[frozenset[str]] = frozenset({"tuple", "Tuple"})


def _is_skipped_path(path: Path | None) -> bool:
    if path is None:
        return False
    return path.suffix == ".pyi" or bool(_SKIP_DIRS.intersection(path.parts))


def _has_def_reason(
    node: ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef, reasons: set[int]
) -> bool:
    first_line = node.decorator_list[0].lineno if node.decorator_list else node.lineno
    return any(line in reasons for line in range(first_line - 1, node.lineno + 1))


def _annotation_name(expr: ast.expr) -> str | None:
    if isinstance(expr, ast.Name):
        return expr.id
    if isinstance(expr, ast.Attribute):
        return expr.attr
    return None


def _wide_tuple_arity(expr: ast.expr) -> int | None:
    """Return the fixed tuple element count when ``expr`` contains a 3+ element tuple."""
    if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
        try:
            expr = ast.parse(expr.value, mode="eval").body
        except SyntaxError:
            return None
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.BitOr):
        left = _wide_tuple_arity(expr.left)
        return left if left is not None else _wide_tuple_arity(expr.right)
    if not isinstance(expr, ast.Subscript):
        return None
    name = _annotation_name(expr.value)
    if name in _TUPLE_NAMES and isinstance(expr.slice, ast.Tuple):
        elements = expr.slice.elts
        has_ellipsis = any(
            isinstance(elt, ast.Constant) and elt.value is Ellipsis for elt in elements
        )
        if not has_ellipsis and len(elements) > MAX_RETURN_TUPLE_ARITY:
            return len(elements)
    return None


def _is_tuple_return_scope(path: Path | None) -> bool:
    return path is None or path.is_relative_to(Path("src"))


def _has_module_reason(tree: ast.Module, reasons: set[int]) -> bool:
    limit = _SKIP_HEADER_LINES
    if tree.body:
        first = tree.body[0]
        is_docstring = (
            isinstance(first, ast.Expr)
            and isinstance(first.value, ast.Constant)
            and isinstance(first.value.value, str)
        )
        end = (first.end_lineno or first.lineno) if is_docstring else first.lineno
        limit = max(limit, end + 1)
    return any(1 <= line <= limit for line in reasons)


def _slots_count(stmt: ast.Assign) -> int:
    is_slots = any(isinstance(t, ast.Name) and t.id == "__slots__" for t in stmt.targets)
    if not is_slots:
        return 0
    match stmt.value:
        case ast.Tuple(elts=elts) | ast.List(elts=elts):
            return len(elts)
        case ast.Constant(value=str()):
            return 1
        case _:
            return 0


def _self_attr_names(node: ast.AST) -> Iterator[str]:
    match node:
        case ast.Assign(targets=targets):
            for target in targets:
                if (
                    isinstance(target, ast.Attribute)
                    and isinstance(target.value, ast.Name)
                    and target.value.id == "self"
                ):
                    yield target.attr
        case ast.AnnAssign(target=ast.Attribute(value=ast.Name(id="self"), attr=attr)):
            yield attr


def _collect_self_attrs(node: ast.AST, out: set[str]) -> None:
    """Collect `self.<attr>` targets within one method without descending into nested scopes."""
    for child in ast.iter_child_nodes(node):
        if isinstance(child, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            continue
        out.update(_self_attr_names(child))
        _collect_self_attrs(child, out)


def _class_metrics(node: ast.ClassDef) -> tuple[int, int, int]:
    """Return `(total_methods, attr_count, line_span)` for a class definition."""
    methods = 0
    ann_fields = 0
    slots = 0
    init_attrs: set[str] = set()
    for stmt in node.body:
        match stmt:
            case ast.FunctionDef(name="__init__"):
                methods += 1
                _collect_self_attrs(stmt, init_attrs)
            case ast.FunctionDef() | ast.AsyncFunctionDef():
                methods += 1
            case ast.AnnAssign(target=ast.Name()):
                ann_fields += 1
            case ast.Assign():
                slots = max(slots, _slots_count(stmt))
    span = (node.end_lineno or node.lineno) - node.lineno + 1
    return methods, max(slots, ann_fields, len(init_attrs)), span


def structure_policy(
    tree: ast.Module,
    source: str,
    *,
    reasons: set[int],
    path: Path | None = None,
) -> Iterator[tuple[int, str]]:
    """Yield advisory DN016 (class size), DN017 (module size), and DN019 (tuple return) warnings."""
    if _is_skipped_path(path):
        return
    line_count = len(source.splitlines())
    top_fns = sum(
        1 for stmt in tree.body if isinstance(stmt, ast.FunctionDef | ast.AsyncFunctionDef)
    )
    if (line_count > MAX_MODULE_LINES or top_fns > MAX_MODULE_FUNCTIONS) and not _has_module_reason(
        tree, reasons
    ):
        yield (
            1,
            f"warning DN017 module spans {line_count} lines with {top_fns} top-level functions "
            f"(aim for <={MAX_MODULE_LINES} lines, <={MAX_MODULE_FUNCTIONS} functions). "
            "Consider Split Phase or Extract Module (or justify with # lint-reason:).",
        )
    check_tuple_returns = _is_tuple_return_scope(path)
    if check_tuple_returns:
        yield from _wide_tuple_warnings(tree, reasons)
    for node in ast.walk(tree):
        if not isinstance(node, ast.ClassDef) or _has_def_reason(node, reasons):
            continue
        methods, attrs, span = _class_metrics(node)
        if methods > MAX_CLASS_METHODS or attrs > MAX_CLASS_ATTRIBUTES or span > MAX_CLASS_LINES:
            yield (
                node.lineno,
                f"warning DN016 {node.name} has {methods} methods, {attrs} attributes, "
                f"{span} lines (aim for <={MAX_CLASS_METHODS} methods, "
                f"<={MAX_CLASS_ATTRIBUTES} attrs, <={MAX_CLASS_LINES} lines). "
                "Consider Extract Class or Unit of Work for distinct state groups "
                "(or justify with # lint-reason:).",
            )


def _wide_tuple_warnings(tree: ast.Module, reasons: set[int]) -> Iterator[tuple[int, str]]:
    for node in ast.walk(tree):
        if not isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            continue
        if node.returns is None or _has_def_reason(node, reasons):
            continue
        arity = _wide_tuple_arity(node.returns)
        if arity is not None:
            yield (
                node.lineno,
                f"warning DN019 {node.name} returns a {arity}-tuple; "
                "prefer a frozen @dataclass(slots=True) or NamedTuple "
                "(or justify with # lint-reason:).",
            )
