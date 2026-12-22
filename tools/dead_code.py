"""Label Vulture's unused definitions with project-specific review advice."""

import ast
import tokenize
from collections.abc import Mapping
from pathlib import Path

from vulture import Vulture  # type: ignore[import-untyped]

# Frameworks register these callables at definition time.
_REGISTERED = [
    "@pytest.fixture",
    "@field_validator",
    "@model_validator",
    "@field_serializer",
    "@model_serializer",
    "@strawberry.field",
]
_ENUMS = {"Enum", "IntEnum", "StrEnum", "Flag", "IntFlag"}
_CONFIG_SUFFIXES = ("Config", "Configuration", "Settings", "Options", "Policy")


def _name(expr: ast.expr) -> str:
    if isinstance(expr, ast.Name):
        return expr.id
    if isinstance(expr, ast.Attribute):
        return expr.attr
    if isinstance(expr, ast.Call):
        return _name(expr.func)
    if isinstance(expr, ast.Subscript):
        return _name(expr.value)
    return ""


def _class_rule(node: ast.ClassDef) -> str | None:
    if any(_name(base) in _ENUMS for base in node.bases):
        return "DN006"
    if node.name.endswith(_CONFIG_SUFFIXES):
        return "DN007"
    if any(_name(decorator) == "dataclass" for decorator in node.decorator_list):
        return "DN004"
    return None


def _member_names(stmt: ast.stmt, rule: str) -> list[str]:
    if (
        isinstance(stmt, ast.AnnAssign)
        and isinstance(stmt.target, ast.Name)
        and _name(stmt.annotation) not in {"ClassVar", "InitVar", "KW_ONLY"}
    ):
        return [stmt.target.id]
    if rule == "DN006" and isinstance(stmt, ast.Assign):
        return [target.id for target in stmt.targets if isinstance(target, ast.Name)]
    return []


def _members(path: Path) -> dict[tuple[int, str], tuple[str, str]]:
    """Map class declarations to diagnostics without importing any checked module."""
    with tokenize.open(path) as source:
        tree = ast.parse(source.read(), filename=str(path))
    members = {}
    for node in ast.walk(tree):
        if not isinstance(node, ast.ClassDef) or not (rule := _class_rule(node)):
            continue
        members.update(
            {
                (stmt.lineno, name): (rule, f"{node.name}.{name}")
                for stmt in node.body
                for name in _member_names(stmt, rule)
            }
        )
    return members


def check_unused(
    files: list[Path],
    *,
    allowed_lines: Mapping[Path, frozenset[int]] | None = None,
) -> int:
    """Scan selected files together. Only a failure of the analysis blocks lint."""
    selected = {path.resolve(): path for path in files}
    analyzer = Vulture(ignore_decorators=_REGISTERED)
    analyzer.scavenge(list(selected))
    if analyzer.exit_code:
        return 1

    members: dict[Path, dict[tuple[int, str], tuple[str, str]]] = {}
    for item in analyzer.get_unused_code(min_confidence=60):
        path = selected.get(item.filename)
        if path is None:
            continue
        if (
            allowed_lines is not None
            and path in allowed_lines
            and item.first_lineno not in allowed_lines[path]
        ):
            continue
        if item.typ == "variable" and path not in members:
            members[path] = _members(path)
        member = members.get(path, {}).get((item.first_lineno, item.name))
        if member and item.typ == "variable":
            label, name = member
            detail = f"no read of {name} found in selected files"
        elif item.typ in {"function", "method"} and item.name.startswith("_"):
            label = "DN005"
            detail = f"no reference to {item.name} found in selected files"
        else:
            label, detail = "Vulture", item.message
        print(f"{path}:{item.first_lineno}: warning {label} {detail} ({item.confidence}%)")
    return 0
