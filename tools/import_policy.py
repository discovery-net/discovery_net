"""Check direct imports at the boundaries between Discovery Net layers."""

import ast
import sys
from collections.abc import Iterator
from importlib.util import resolve_name
from pathlib import Path

_ROOT = Path("src/discovery_net")
_APPLICATIONS = ("entrypoints", "inspector", "research", "graphql")
_FORBIDDEN = {
    "knowledge_graph": (*_APPLICATIONS, "node", "verification", "verification_v2", "wire"),
    "wire": (*_APPLICATIONS, "node", "verification", "verification_v2"),
    "ledger": (*_APPLICATIONS, "node", "verification", "verification_v2"),
    "node": (*_APPLICATIONS, "verification", "verification_v2"),
    "verification_v2": (),
    "verification": (*_APPLICATIONS, "node.runtime", "node.process"),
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


def _standalone(node: ast.Import | ast.ImportFrom, target: str) -> bool:
    # Copying this directory to a new parent must preserve its import graph.
    if isinstance(node, ast.ImportFrom) and node.level:
        return target.startswith("discovery_net.verification_v2.")
    return target.partition(".")[0] in sys.stdlib_module_names


def forbidden_imports(path: Path, tree: ast.Module) -> Iterator[tuple[int, str]]:
    """Resolve absolute and relative imports in source files, including local imports."""
    if not path.is_relative_to(_ROOT):
        return
    relative = path.relative_to(_ROOT)
    layer = relative.parts[0]
    if layer not in _FORBIDDEN:
        return
    package = ".".join(("discovery_net", *relative.parent.parts))
    prefixes = tuple(f"discovery_net.{target}." for target in _FORBIDDEN[layer])
    for node in ast.walk(tree):
        if not isinstance(node, ast.Import | ast.ImportFrom):
            continue
        if layer == "verification_v2":
            yield from (
                (node.lineno, f"DN008 verification_v2 requires a local or stdlib import: {target}")
                for target in _targets(node, package)
                if not _standalone(node, target)
            )
            continue
        yield from (
            (node.lineno, f"DN008 {layer} must not import {target}")
            for target in _targets(node, package)
            if (target + ".").startswith(prefixes)
        )
