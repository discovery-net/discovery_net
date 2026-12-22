"""Check direct imports at the boundaries between Discovery Net layers."""

import ast
import sys
from collections.abc import Iterator
from importlib.util import resolve_name
from pathlib import Path

_ROOT = Path("src/discovery_net")
_APPLICATIONS = ("entrypoints", "inspector", "research", "graphql", "setup")
_FORBIDDEN = {
    "knowledge_graph": (*_APPLICATIONS, "node", "verification", "wire"),
    "wire": (*_APPLICATIONS, "node", "verification"),
    "ledger": (*_APPLICATIONS, "node", "verification"),
    "node": (*_APPLICATIONS, "verification"),
    "seeding": (
        *_APPLICATIONS,
        "indexing",
        "knowledge_graph",
        "ledger",
        "node",
        "query",
        "submission",
        "verification",
        "wire",
    ),
}
_VERIFICATION_ROOT = "discovery_net.verification"
_VERIFICATION_INTERNAL = (
    "models",
    "budget",
    "_lean_syntax",
    "planning",
    "checking",
    "evaluation",
    "storage",
    "lean",
    "runtime",
)
_VERIFICATION_ALLOWED: dict[str, tuple[str, ...]] = {
    "models": (),
    "budget": (),
    "_lean_syntax": ("models", "budget"),
    "checking.backends": ("models", "budget"),
    "planning": ("planning", "_lean_syntax", "models", "budget"),
    "checking": ("checking", "models", "budget"),
    "evaluation": ("evaluation", "models", "budget"),
    "storage": ("storage", "models", "budget", "checking.backends"),
    "lean": ("lean", "_lean_syntax", "models", "budget", "checking.backends"),
    "runtime": _VERIFICATION_INTERNAL,
    "__init__": ("models", "budget", "evaluation", "runtime"),
}


def _targets(node: ast.Import | ast.ImportFrom, package: str) -> Iterator[str]:
    if isinstance(node, ast.Import):
        yield from (alias.name for alias in node.names)
        return
    try:
        module = resolve_name("." * node.level + (node.module or ""), package)
    except ImportError:
        # An invalid relative import has no resolvable project target.
        return
    for alias in node.names:
        yield f"{module}.{alias.name}"


def _verification_component(relative: Path) -> str:
    rest = relative.parts[1:]
    if not rest:
        return ""
    if len(rest) == 1:
        return Path(rest[0]).stem
    if rest[0] == "checking" and Path(rest[1]).stem == "backends":
        return "checking.backends"
    return rest[0]


def _is_allowed_verification_target(target: str, prefixes: tuple[str, ...]) -> bool:
    if target.split(".", 1)[0] in sys.stdlib_module_names:
        return True
    return bool(prefixes) and (target + ".").startswith(prefixes)


def _verification_forbidden_imports(
    relative: Path, package: str, tree: ast.Module
) -> Iterator[tuple[int, str]]:
    component = _verification_component(relative)
    allowed = _VERIFICATION_ALLOWED.get(component, ())
    prefixes = tuple(f"{_VERIFICATION_ROOT}.{sub}." for sub in allowed)
    label = f"verification.{component}" if component else "verification"
    for node in ast.walk(tree):
        if not isinstance(node, ast.Import | ast.ImportFrom):
            continue
        yield from (
            (node.lineno, f"DN008 {label} must not import {target}")
            for target in _targets(node, package)
            if not _is_allowed_verification_target(target, prefixes)
        )


def _is_private_segment(segment: str) -> bool:
    return segment.startswith("_") and not (segment.startswith("__") and segment.endswith("__"))


def _cross_package_private_imports(
    layer: str,
    relative: Path,
    package: str,
    tree: ast.Module,
    reasons: set[int],
) -> Iterator[tuple[int, str]]:
    """Flag DN018 imports of private modules or symbols from another discovery_net subpackage."""
    if layer == "_cometbft" or len(relative.parts) < 2:
        return
    for node in ast.walk(tree):
        if not isinstance(node, ast.Import | ast.ImportFrom):
            continue
        if node.lineno in reasons or node.lineno - 1 in reasons:
            continue
        for target in _targets(node, package):
            parts = target.split(".")
            if len(parts) < 3 or parts[0] != "discovery_net" or parts[1] == layer:
                continue
            if any(_is_private_segment(segment) for segment in parts[2:]):
                yield (
                    node.lineno,
                    f"DN018 {layer} must not import private {target} from {parts[1]}; "
                    "export a public helper or justify with # lint-reason:",
                )


def forbidden_imports(
    path: Path,
    tree: ast.Module,
    *,
    reasons: set[int] | None = None,
) -> Iterator[tuple[int, str]]:
    """Resolve absolute and relative imports in source files, including local imports."""
    if not path.is_relative_to(_ROOT):
        return
    relative = path.relative_to(_ROOT)
    layer = relative.parts[0]
    package = ".".join(("discovery_net", *relative.parent.parts))
    yield from _cross_package_private_imports(layer, relative, package, tree, reasons or set())
    if layer == "verification":
        yield from _verification_forbidden_imports(relative, package, tree)
        return
    if layer not in _FORBIDDEN:
        return
    prefixes = tuple(f"discovery_net.{target}." for target in _FORBIDDEN[layer])
    for node in ast.walk(tree):
        if not isinstance(node, ast.Import | ast.ImportFrom):
            continue
        yield from (
            (node.lineno, f"DN008 {layer} must not import {target}")
            for target in _targets(node, package)
            if (target + ".").startswith(prefixes)
        )
