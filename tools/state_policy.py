"""Require named states in Python traversal code, including the common 0 and 1 cases."""

import ast
from collections.abc import Iterator
from itertools import pairwise


def _state_table(expr: ast.expr) -> bool:
    match expr:
        case ast.Name(id=name) | ast.Attribute(attr=name):
            return name.split("_")[-1] in {"state", "states"}
        case _:
            return False


def _state_lookup(expr: ast.expr) -> bool:
    match expr:
        case ast.Subscript(value=table) | ast.Call(func=ast.Attribute(value=table, attr="get")):
            return _state_table(table)
        case _:
            return False


class _StateChecks(ast.NodeVisitor):
    """Track direct lookup results locally so a name like 'current' stays unambiguous."""

    def __init__(self) -> None:
        self.aliases: set[str] = set()
        self.lines: set[int] = set()

    def _scope(self, node: ast.AST) -> None:
        outer = self.aliases
        self.aliases = set()
        self.generic_visit(node)
        self.aliases = outer

    visit_FunctionDef = visit_AsyncFunctionDef = visit_ClassDef = visit_Lambda = _scope
    visit_ListComp = visit_SetComp = visit_DictComp = visit_GeneratorExp = _scope

    def _check(self, value: ast.expr) -> None:
        if isinstance(value, ast.UnaryOp) and isinstance(value.op, ast.USub | ast.UAdd):
            value = value.operand
        if isinstance(value, ast.Constant) and type(value.value) is int:
            self.lines.add(value.lineno)

    def visit_Name(self, node: ast.Name) -> None:
        if isinstance(node.ctx, ast.Store | ast.Del):
            self.aliases.discard(node.id)

    def visit_Assign(self, node: ast.Assign | ast.AnnAssign) -> None:
        self.generic_visit(node)
        if node.value is None:
            return
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        for target in targets:
            if _state_lookup(target):
                self._check(node.value)
            if isinstance(target, ast.Name) and _state_lookup(node.value):
                self.aliases.add(target.id)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        self.visit_Assign(node)

    def visit_Call(self, node: ast.Call) -> None:
        if _state_lookup(node) and len(node.args) == 2:
            self._check(node.args[1])
        self.generic_visit(node)

    def _is_state(self, expr: ast.expr) -> bool:
        return _state_lookup(expr) or (isinstance(expr, ast.Name) and expr.id in self.aliases)

    def visit_Compare(self, node: ast.Compare) -> None:
        pairs = pairwise([node.left, *node.comparators])
        for op, (left, right) in zip(node.ops, pairs, strict=True):
            if not isinstance(op, ast.Eq | ast.NotEq):
                continue
            if self._is_state(left):
                self._check(right)
            if self._is_state(right):
                self._check(left)
        self.generic_visit(node)


def numeric_states(tree: ast.Module) -> Iterator[tuple[int, str]]:
    """Report each affected line once, even when a lookup and a comparison share it."""
    checks = _StateChecks()
    checks.visit(tree)
    for line in sorted(checks.lines):
        yield line, "DN009 Replace the numeric state with an enum member or named constant"
