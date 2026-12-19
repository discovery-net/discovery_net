"""Reconstruct a trusted finite DAG in Lean 4.36 v2 format for bytewise comparison.

No reader, filesystem access, replay, imports, or evidence. The fixed specimens and
their independent interpretation live in tools/verification_v2_probe.
"""

from __future__ import annotations

from dataclasses import dataclass
from struct import pack

from .resources import Budget

REVISION = "611c117bfaf7b7ae1cfcf246ce6fba31e8f509e9"
ARRAY = 246
_STRING = 249
_ALIGNMENT = 65536
_HEADER = pack("<5sBB33s40s", b"olean", 2, 1, b"4.36.0", REVISION.encode())


class IncompleteCoverage(Exception):
    """Unsupported representation, incomplete comparison or exhausted structural limit."""


@dataclass(frozen=True, slots=True, eq=False)
class Node:
    """Trusted constructor or array. Object fields precede unboxed scalar words.

    Identity equality avoids recursively hashing a shared graph. The compactor
    separately maximizes sharing using exact encoded object equality.
    """

    tag: int
    fields: tuple[Node | str | int, ...] = ()
    words: tuple[int, ...] = ()


@dataclass(frozen=True, slots=True)
class Bounds:
    """Maximum native bytes, traversal nodes, object fields and longest object path."""

    size: int = 65536
    nodes: int = 4096
    edges: int = 8192
    depth: int = 64


@dataclass(slots=True)
class Traversal:
    """One cumulative charge record across all parts, including sidecars."""

    budget: Budget
    bounds: Bounds = Bounds()
    size: int = 0
    nodes: int = 0
    edges: int = 0
    depth: int = 0

    def visit(self, fields: int) -> None:
        self.budget.charge(1 + fields)
        self.nodes += 1
        self.edges += fields
        if self.nodes > self.bounds.nodes or self.edges > self.bounds.edges:
            raise IncompleteCoverage("node or edge limit")

    def account(self, size: int) -> None:
        self.budget.charge(size)
        self.size += size
        if self.size > self.bounds.size:
            raise IncompleteCoverage("byte limit")

    def path(self, depth: int) -> None:
        self.depth = max(self.depth, depth)
        if self.depth > min(64, self.bounds.depth):
            raise IncompleteCoverage("depth limit")


def _serialize(node: Node | str, pointers: tuple[int, ...]) -> bytes:
    if isinstance(node, str):
        raw = node.encode() + b"\0"
        header = pack("<IHBBQQQ", 0, 1, 0, _STRING, len(raw), len(raw), len(node))
        return header + raw + bytes(-len(raw) % 8)
    count = len(pointers)
    if node.tag == ARRAY and not node.words:
        return pack(f"<IHBBQQ{count}Q", 0, 1, 0, ARRAY, count, count, *pointers)
    size = 8 * (1 + count + len(node.words))
    if not (0 <= node.tag <= 243 and count < 256 and size < 65536):
        raise IncompleteCoverage("unsupported constructor")
    return pack(
        f"<IHBB{count + len(node.words)}Q", 0, size, count, node.tag, *pointers, *node.words
    )


class Region:
    """One module's ordered main/server/private parts OR a separate IR pair."""

    def __init__(self, base: int, traversal: Traversal) -> None:
        if base <= 0 or base % _ALIGNMENT:
            raise IncompleteCoverage("invalid mapping base")
        self._base = base
        self._traversal = traversal
        self._known: dict[Node | str, tuple[int, int]] = {}
        self._addresses: dict[bytes, int] = {}
        self._output = bytearray()

    def part(self, root: Node) -> bytes:
        """Emit a root and all newly reachable objects in postorder."""
        self._traversal.account(len(_HEADER) + 16)
        self._output = bytearray(_HEADER + pack("<QQ", self._base, 0))
        address, _ = self._emit(root, 1)
        self._output[88:96] = pack("<Q", address)
        self._base += (len(self._output) + _ALIGNMENT - 1) // _ALIGNMENT * _ALIGNMENT
        return bytes(self._output)

    def _emit(self, obj: Node | str | int, depth: int) -> tuple[int, int]:
        if isinstance(obj, int):
            if not 0 <= obj < 2**63:
                raise IncompleteCoverage("unsupported immediate")
            return (obj << 1) | 1, 0
        if obj in self._known:
            known, height = self._known[obj]
            self._traversal.path(depth + height - 1)
            return known, height
        self._traversal.path(depth)
        fields = obj.fields if isinstance(obj, Node) else ()
        self._traversal.visit(len(fields))
        children = tuple(self._emit(child, depth + 1) for child in fields)
        height = 1 + max((child[1] for child in children), default=0)
        data = _serialize(obj, tuple(child[0] for child in children))
        address = self._addresses.get(data)
        if address is None:
            self._traversal.account(len(data))
            address = self._base + len(self._output)
            self._addresses[data] = address
            self._output.extend(data)
        self._known[obj] = address, height
        return address, height
