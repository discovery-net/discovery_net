"""Enforce static typing and structural pattern matching over inline runtime type checks.

Detects five anti-patterns in non-test Python source:
- DN010: Exact ``type(x)`` comparisons (``is``, ``is not``, ``==``, ``!=``, ``in``, ``not in``).
- DN011: Redundant ``isinstance()`` checks on already-statically-typed parameters or fields.
- DN012: Bare ``: object`` / ``: Any`` parameter erasure (outside dunders and ``*args``).
- DN013: Multi-branch ``isinstance()`` dispatch chains better expressed with ``match``.
- DN014: Two-argument ``getattr(obj, attr)`` or ``except AttributeError`` slot-probing.
- DN015: Nested ``match`` statements in the same function scope.

Each rule emits detailed guidance with examples on its first occurrence in a file and a
concise line-level message on subsequent occurrences. Genuine untrusted I/O deserialization
boundaries (JSON, disk, wire) may be documented explicitly with ``# lint-reason:``.
"""

import ast
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final

_EXACT_TYPE_OPS = (ast.Is, ast.IsNot, ast.Eq, ast.NotEq, ast.In, ast.NotIn)
_UNTYPED_HEADS: Final[frozenset[str]] = frozenset({"Any", "object"})
_CONFIG_SUFFIXES: Final[frozenset[str]] = frozenset({"config", "cfg", "settings", "options"})
_UNION_WRAPPERS: Final[frozenset[str]] = frozenset({"Union", "Optional"})
_SEQ_CONTAINERS: Final[frozenset[str]] = frozenset(
    {"list", "set", "frozenset", "Sequence", "MutableSequence", "Iterable", "Collection"}
)
_MAP_CONTAINERS: Final[frozenset[str]] = frozenset({"dict", "Mapping", "MutableMapping"})
_MIN_DISPATCH_BRANCHES: Final[int] = 3
_MAX_DISPATCH_TARGETS: Final[int] = 2

_GUIDANCE: Final[dict[str, str]] = {
    "DN010": (
        "Avoid exact `type(x)` comparisons — rely on static typing (`mypy --strict`) or `match`:\n"
        "  - Parameter contract check (`if type(budget) is not Budget: raise TypeError(...)`):\n"
        "    Delete it and rely on the static annotation (`budget: Budget`). Validate untrusted\n"
        "    data once at external I/O boundaries (JSON, disk, wire), not between typed calls.\n"
        "    Also drop tests that pass wrong types via `object.__new__` or `# type: ignore`.\n"
        "  - Closed union / ADT dispatch (`if type(r) is Checked: ... if type(r) is Rejected:`):\n"
        "    Use `match r:` with `case Checked(instance=inst): ...` (fields destructure cleanly\n"
        "    and `mypy` verifies exhaustiveness with `assert_never`).\n"
        "  - Python `bool`-is-an-`int` value guard (`if type(n) is not int:`):\n"
        "    Check `if isinstance(n, bool) or n <= 0:` (or justify with `# lint-reason:`)."
    ),
    "DN011": (
        "Remove redundant runtime `isinstance()` check on an already-typed value:\n"
        "  - `mypy --strict` already enforces static parameter and attribute annotations.\n"
        "    Bad:  `def run(budget: Budget): if not isinstance(budget, Budget): raise TypeError`\n"
        "    Good: `def run(budget: Budget): budget.charge(1)`\n"
        "  - Use `isinstance()` or `match` only to narrow a union (`A | B`, `T | None`), check\n"
        "    `isinstance(n, bool)` on an `int` value invariant, or decode untrusted external I/O\n"
        "    (document genuine untrusted boundaries with `# lint-reason:`)."
    ),
    "DN012": (
        "Do not erase a parameter's type to `object` / `Any` to justify runtime type checks:\n"
        "  - Bad:  `def _index(req: object): if not isinstance(req, VerificationRequest):`\n"
        "  - Good: `def _index(request: VerificationRequest): root = request.root`\n"
        "  - Only annotate a parameter as `object` at a genuine untrusted deserialization\n"
        "    boundary (e.g. `json.loads` output, wire/disk decoder) and explain the boundary\n"
        "    with `# lint-reason: ...` on the signature or preceding line."
    ),
    "DN013": (
        "Prefer structural `match` over multi-branch `isinstance()` dispatch:\n"
        "  - Bad:  `if isinstance(x, A): ... elif isinstance(x, B): ... elif isinstance(x, C):`\n"
        "  - Good:\n"
        "      match x:\n"
        "          case A(field=value): ...\n"
        "          case B(): ...\n"
        "          case C(): ...\n"
        "          case _: assert_never(x)\n"
        "  - `match` destructures fields directly and lets `mypy` check union exhaustiveness."
    ),
    "DN014": (
        "Avoid defensive slot-probing (`getattr(x, name)` / `except AttributeError`):\n"
        "  - Bad:  `read_slot(req, 'context')` or `try: src.content except AttributeError:`\n"
        "  - Good: access `request.context` / `src.content` directly, or destructure with\n"
        "    `match`. Do not guard internal functions against `object.__new__`.\n"
        "  - For legitimate dynamic attribute reflection, add `# lint-reason: ...`."
    ),
    "DN015": (
        "Avoid nested `match` statements — flatten into a tuple `match` or extract a helper:\n"
        "  - Matching two values together:\n"
        "      match a, b:\n"
        "          case Leaf(), Leaf(): ...\n"
        "          case Leaf(), Branch(): ...\n"
        "          case Branch(), Leaf(): ...\n"
        "          case Branch(), Branch(): ...\n"
        "          case _: raise AssertionError('unreachable')  # mypy skips tuple exhaustiveness\n"
        "  - If static `assert_never` on both axes is needed or the inner match is independent,\n"
        "    extract a small helper function instead of nesting `match`."
    ),
}

_SHORT: Final[dict[str, str]] = {
    "DN010": (
        "Avoid exact `type(x)` comparison; rely on static types, `match`, or `isinstance(x, bool)`"
    ),
    "DN011": (
        "Remove redundant `isinstance()` check on already-typed value; rely on `mypy --strict`"
    ),
    "DN012": (
        "Replace `: object`/`: Any` with concrete static type (or `# lint-reason:` at I/O boundary)"
    ),
    "DN013": "Replace multi-branch `isinstance()` dispatch with structural `match`",
    "DN014": (
        "Access attributes directly instead of `getattr()` / `except AttributeError`"
        " (or `# lint-reason:`)"
    ),
    "DN015": "Flatten nested `match` into a tuple `match a, b:` or extract a helper function",
}


def _is_test_path(path: Path | None) -> bool:
    return path is not None and "tests" in path.parts


def _has_reason(line: int, reasons: set[int]) -> bool:
    return line in reasons or (line - 1) in reasons


def _parse_annotation(expr: ast.expr) -> ast.expr | None:
    if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
        try:
            return ast.parse(expr.value, mode="eval").body
        except SyntaxError:
            return None
    return expr


def _dotted_name(expr: ast.expr) -> str | None:
    match expr:
        case ast.Name(id=name):
            return name
        case ast.Attribute(value=value, attr=attr):
            prefix = _dotted_name(value)
            return f"{prefix}.{attr}" if prefix else attr
        case _:
            return None


def _short_name(expr: ast.expr) -> str | None:
    match expr:
        case ast.Name(id=name) | ast.Attribute(attr=name):
            return name
        case _:
            return None


def _single_type_head(annotation: ast.expr | None) -> str | None:
    """Return the outer non-union type name, or None for unions / Any / object."""
    if annotation is None:
        return None
    parsed = _parse_annotation(annotation)
    match parsed:
        case ast.BinOp(op=ast.BitOr()):
            return None
        case ast.Subscript(value=base):
            head = _short_name(base)
        case ast.Name() | ast.Attribute():
            head = _short_name(parsed)
        case _:
            return None
    if head is None or head in _UNTYPED_HEADS or head in _UNION_WRAPPERS:
        return None
    return head


def _container_elem_types(annotation: ast.expr | None) -> tuple[str | None, str | None]:
    """Return `(elem_or_key_type, map_value_type)` for homogeneous typed containers."""
    if annotation is None:
        return None, None
    parsed = _parse_annotation(annotation)
    if not isinstance(parsed, ast.Subscript):
        return None, None
    head = _short_name(parsed.value)
    if head == "tuple" and isinstance(parsed.slice, ast.Tuple) and len(parsed.slice.elts) == 2:
        first, second = parsed.slice.elts
        if isinstance(second, ast.Constant) and second.value is Ellipsis:
            return _single_type_head(first), None
        return None, None
    if head in _SEQ_CONTAINERS:
        return _single_type_head(parsed.slice), None
    if (
        head in _MAP_CONTAINERS
        and isinstance(parsed.slice, ast.Tuple)
        and len(parsed.slice.elts) == 2
    ):
        return _single_type_head(parsed.slice.elts[0]), _single_type_head(parsed.slice.elts[1])
    return None, None


def _is_bare_untyped(annotation: ast.expr | None) -> bool:
    if annotation is None:
        return False
    parsed = _parse_annotation(annotation)
    return isinstance(parsed, ast.Name) and parsed.id in _UNTYPED_HEADS


def _is_single_arg_type_call(expr: ast.expr) -> bool:
    return (
        isinstance(expr, ast.Call)
        and isinstance(expr.func, ast.Name)
        and expr.func.id == "type"
        and len(expr.args) == 1
        and not expr.keywords
    )


def _isinstance_target(expr: ast.expr) -> tuple[str, str | None] | None:
    """Return `(target_key, single_type_name)` for an `isinstance(target, cls)` call."""
    if not (
        isinstance(expr, ast.Call)
        and isinstance(expr.func, ast.Name)
        and expr.func.id == "isinstance"
        and len(expr.args) == 2
        and not expr.keywords
    ):
        return None
    target = _dotted_name(expr.args[0])
    return (target, _short_name(expr.args[1])) if target is not None else None


def _isinstance_targets_in_test(test: ast.expr) -> frozenset[str]:
    """Return target variable names checked via positive `isinstance(...)` in a guard."""
    match test:
        case ast.Call():
            parsed = _isinstance_target(test)
            return frozenset({parsed[0]}) if parsed is not None else frozenset()
        case ast.BoolOp(op=ast.And(), values=values):
            parsed_all = [_isinstance_target(item) for item in values]
            return frozenset(item[0] for item in parsed_all if item is not None)
        case _:
            return frozenset()


def _compatible_dispatch(current: frozenset[str], nxt: frozenset[str]) -> bool:
    return bool(current and nxt and (current & nxt) and len(current | nxt) <= _MAX_DISPATCH_TARGETS)


def _is_dunder(name: str) -> bool:
    return len(name) > 4 and name.startswith("__") and name.endswith("__")


def _catches_attribute_error(handler: ast.ExceptHandler) -> bool:
    if handler.type is None:
        return False
    return any(
        _short_name(node) == "AttributeError"
        for node in ast.walk(handler.type)
        if isinstance(node, ast.expr)
    )


@dataclass(slots=True)
class _ScopeTypes:
    heads: dict[str, str] = field(default_factory=dict)
    elems: dict[str, tuple[str | None, str | None]] = field(default_factory=dict)

    def bind(self, name: str, annotation: ast.expr | None) -> None:
        head = _single_type_head(annotation)
        if head is not None:
            self.heads[name] = head
        else:
            self.heads.pop(name, None)
        pair = _container_elem_types(annotation)
        if pair != (None, None):
            self.elems[name] = pair
        else:
            self.elems.pop(name, None)

    def bind_head(self, name: str, head: str | None) -> None:
        if head is not None:
            self.heads[name] = head
        else:
            self.heads.pop(name, None)
        self.elems.pop(name, None)

    def discard(self, name: str) -> None:
        self.heads.pop(name, None)
        self.elems.pop(name, None)


@dataclass(slots=True)
class _Checker:
    reasons: set[int]
    findings: list[tuple[int, str, str]] = field(default_factory=list)
    _scopes: list[_ScopeTypes] = field(default_factory=list)
    _class_fields: list[_ScopeTypes] = field(default_factory=list)
    _seen_elif_ifs: set[int] = field(default_factory=set)
    _match_depth: int = 0

    def _add(self, line: int, code: str, detail: str = "") -> None:
        if not _has_reason(line, self.reasons):
            self.findings.append((line, code, detail))

    def _known_type(self, name: str) -> str | None:
        for scope in reversed(self._scopes):
            if name in scope.heads:
                return scope.heads[name]
        return None

    def _known_elems(self, name: str) -> tuple[str | None, str | None]:
        for scope in reversed(self._scopes):
            if name in scope.elems:
                return scope.elems[name]
        return None, None

    def _check_block_dispatch(self, body: list[ast.stmt]) -> None:
        run_targets: frozenset[str] = frozenset()
        run_start = 0
        run_count = 0
        for stmt in body:
            targets = (
                _isinstance_targets_in_test(stmt.test)
                if isinstance(stmt, ast.If) and not stmt.orelse
                else frozenset()
            )
            if _compatible_dispatch(run_targets, targets):
                run_targets = run_targets | targets
                run_count += 1
                continue
            if run_count >= _MIN_DISPATCH_BRANCHES:
                self._add(run_start, "DN013", ", ".join(sorted(run_targets)))
            run_targets = targets
            run_start = stmt.lineno if targets else 0
            run_count = 1 if targets else 0
        if run_count >= _MIN_DISPATCH_BRANCHES:
            self._add(run_start, "DN013", ", ".join(sorted(run_targets)))

    def _check_elif_dispatch(self, node: ast.If) -> None:
        if id(node) in self._seen_elif_ifs:
            return
        run_targets = _isinstance_targets_in_test(node.test)
        if not run_targets:
            return
        branches = 1
        current = node
        while len(current.orelse) == 1 and isinstance(current.orelse[0], ast.If):
            current = current.orelse[0]
            nxt = _isinstance_targets_in_test(current.test)
            if not _compatible_dispatch(run_targets, nxt):
                break
            self._seen_elif_ifs.add(id(current))
            run_targets = run_targets | nxt
            branches += 1
        if branches >= _MIN_DISPATCH_BRANCHES:
            self._add(node.lineno, "DN013", ", ".join(sorted(run_targets)))

    def _collect_class_fields(self, node: ast.ClassDef) -> _ScopeTypes:
        fields = _ScopeTypes()
        for stmt in node.body:
            if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
                fields.bind(f"self.{stmt.target.id}", stmt.annotation)
        return fields

    def _bind_loop_target(self, target: ast.expr, iter_expr: ast.expr) -> None:
        if not self._scopes:
            return
        scope = self._scopes[-1]
        match iter_expr:
            case ast.Call(func=ast.Attribute(value=owner, attr="items"), args=[], keywords=[]):
                owner_name = _dotted_name(owner)
                key_t, val_t = self._known_elems(owner_name) if owner_name else (None, None)
                if isinstance(target, ast.Tuple) and len(target.elts) == 2:
                    if isinstance(target.elts[0], ast.Name):
                        scope.bind_head(target.elts[0].id, key_t)
                    if isinstance(target.elts[1], ast.Name):
                        scope.bind_head(target.elts[1].id, val_t)
            case _:
                owner_name = _dotted_name(iter_expr)
                elem_t, _ = self._known_elems(owner_name) if owner_name else (None, None)
                if isinstance(target, ast.Name):
                    scope.bind_head(target.id, elem_t)

    def _walk_children(self, node: ast.AST) -> None:
        for child in ast.iter_child_nodes(node):
            self.walk(child)

    def _walk_function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        scope = _ScopeTypes()
        if self._class_fields:
            scope.heads.update(self._class_fields[-1].heads)
            scope.elems.update(self._class_fields[-1].elems)
        dunder = _is_dunder(node.name)
        def_has_reason = _has_reason(node.lineno, self.reasons)
        args = node.args
        for arg in (*args.posonlyargs, *args.args, *args.kwonlyargs):
            is_config = arg.arg.split("_")[-1] in _CONFIG_SUFFIXES
            if (
                not dunder
                and not def_has_reason
                and not is_config
                and _is_bare_untyped(arg.annotation)
            ):
                self._add(arg.lineno, "DN012", f"parameter '{arg.arg}'")
            scope.bind(arg.arg, arg.annotation)
        prev_match_depth = self._match_depth
        self._match_depth = 0
        self._scopes.append(scope)
        self._check_block_dispatch(node.body)
        self._walk_children(node)
        self._scopes.pop()
        self._match_depth = prev_match_depth

    def _check_compare(self, node: ast.Compare) -> None:
        operands = [node.left, *node.comparators]
        has_exact_type_cmp = any(
            isinstance(op, _EXACT_TYPE_OPS)
            and (
                _is_single_arg_type_call(operands[idx])
                or _is_single_arg_type_call(operands[idx + 1])
            )
            for idx, op in enumerate(node.ops)
        )
        if has_exact_type_cmp:
            self._add(node.lineno, "DN010")

    def _check_call(self, node: ast.Call) -> None:
        is_two_arg_getattr = (
            isinstance(node.func, ast.Name)
            and node.func.id == "getattr"
            and len(node.args) == 2
            and not node.keywords
        )
        if is_two_arg_getattr:
            self._add(node.lineno, "DN014")
        parsed = _isinstance_target(node)
        if parsed is not None:
            target, checked = parsed
            known = self._known_type(target)
            if known is not None and checked == known and checked != "bool":
                self._add(node.lineno, "DN011", f"'{target}' is already typed as '{known}'")

    def _check_stmt_blocks(self, node: ast.AST) -> None:
        match node:
            case ast.Module(body=body) | ast.While(body=body) | ast.With(body=body):
                self._check_block_dispatch(body)
            case ast.AsyncWith(body=body):
                self._check_block_dispatch(body)
            case ast.If(body=body, orelse=orelse):
                self._check_elif_dispatch(node)
                self._check_block_dispatch(body)
                self._check_block_dispatch(orelse)
            case ast.For(target=target, iter=iter_expr, body=body):
                self._bind_loop_target(target, iter_expr)
                self._check_block_dispatch(body)
            case ast.AsyncFor(target=target, iter=iter_expr, body=body):
                self._bind_loop_target(target, iter_expr)
                self._check_block_dispatch(body)
            case ast.Try(body=body, handlers=handlers, orelse=orelse, finalbody=finalbody):
                self._check_block_dispatch(body)
                self._check_block_dispatch(orelse)
                self._check_block_dispatch(finalbody)
                for handler in handlers:
                    self._check_block_dispatch(handler.body)
                    if _catches_attribute_error(handler):
                        self._add(handler.lineno, "DN014")

    def _update_scope_binding(self, node: ast.AST) -> None:
        if not self._scopes:
            return
        scope = self._scopes[-1]
        match node:
            case ast.AnnAssign(target=ast.Name(id=name), annotation=annotation):
                scope.bind(name, annotation)
            case ast.Assign(targets=targets):
                for target in targets:
                    if isinstance(target, ast.Name):
                        scope.discard(target.id)

    def _walk_match(self, node: ast.Match) -> None:
        if self._match_depth > 0:
            self._add(node.lineno, "DN015")
        self._match_depth += 1
        for case in node.cases:
            self._check_block_dispatch(case.body)
        self._walk_children(node)
        self._match_depth -= 1

    def walk(self, node: ast.AST) -> None:
        match node:
            case ast.ClassDef():
                prev_match_depth = self._match_depth
                self._match_depth = 0
                self._class_fields.append(self._collect_class_fields(node))
                self._walk_children(node)
                self._class_fields.pop()
                self._match_depth = prev_match_depth
                return
            case ast.FunctionDef() | ast.AsyncFunctionDef():
                self._walk_function(node)
                return
            case ast.Match():
                self._walk_match(node)
                return
            case ast.Compare():
                self._check_compare(node)
            case ast.Call():
                self._check_call(node)
            case _:
                self._check_stmt_blocks(node)
        self._walk_children(node)
        self._update_scope_binding(node)


def typing_policy(
    tree: ast.Module,
    *,
    reasons: set[int],
    path: Path | None = None,
) -> Iterator[tuple[int, str]]:
    """Yield one-based line numbers and actionable diagnostics for typing policy rules."""
    if _is_test_path(path):
        return
    checker = _Checker(reasons=reasons)
    checker.walk(tree)
    seen_codes: set[str] = set()
    reported: set[tuple[int, str]] = set()
    for line, code, detail in sorted(checker.findings):
        if (line, code) in reported:
            continue
        reported.add((line, code))
        suffix = f" ({detail})" if detail else ""
        text = _GUIDANCE[code] if code not in seen_codes else _SHORT[code]
        seen_codes.add(code)
        yield line, f"{code}{suffix} {text}"
