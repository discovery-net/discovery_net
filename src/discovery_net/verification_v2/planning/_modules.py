"""Path validation, library policy, and persistent radix-trie scope indexing.

Maps canonical relative ``.lean`` source paths to Lean module names, enforces
library and reserved root policies, and maintains a persistent 16-way MSB radix
trie with ``shared_bitmap`` pruning for fast import lookups and collision checks.
"""

import re
from dataclasses import dataclass
from typing import Final, Literal, Self
from unicodedata import normalize

from ..budget import Budget
from ..models import Artifact, Ref, Source

type ModuleCause = Literal["invalid_artifact", "module_collision"]

MAX_REF_LEN: Final[int] = 512
_RADIX_BITS: Final[int] = 4
_RADIX_MASK: Final[int] = (1 << _RADIX_BITS) - 1
_MIN_ROOT_SHIFT: Final[int] = 12
_MIN_SHIFT_CAPACITY: Final[int] = 1 << (_MIN_ROOT_SHIFT + _RADIX_BITS)
_LONG_PATH_CHARGE_DIVISOR: Final[int] = 1024
_DEFAULT_LIBRARY_ROOTS: Final[frozenset[str]] = frozenset({"Init", "Std", "Mathlib"})
_TOOLCHAIN_LIBRARY_ROOTS: Final[dict[str, frozenset[str]]] = {}
_RESERVED_ROOTS: Final[frozenset[str]] = frozenset(
    {"init", "std", "lean", "lake", "mathlib", "discoveryverify"}
)
_SEGMENT_RE: Final = re.compile(r"[^\W\d][\w']*\Z")


class ModuleError(Exception):
    """Raised when a source path is invalid or two modules collide in scope."""

    __slots__ = ("cause",)

    def __init__(self, cause: ModuleCause) -> None:
        self.cause: ModuleCause = cause
        super().__init__(cause)


type _Node = _Leaf | _Branch


@dataclass(frozen=True, slots=True)
class _Leaf:
    fid: int
    module: str
    owner: Ref
    is_shared: bool


@dataclass(frozen=True, slots=True)
class _Branch:
    bitmap: int
    shared_bitmap: int
    children: tuple[_Node, ...]


@dataclass(frozen=True, slots=True)
class ModuleLayout:
    """Shared folded-module numbering and depth configuration for one context."""

    fids: dict[str, int]
    shared_names: frozenset[str]
    root_shift: int

    @staticmethod
    def _folded_source_path(src: Source, budget: Budget) -> str | None:
        path = src.path
        if len(path) > MAX_REF_LEN:
            budget.charge(len(path) // _LONG_PATH_CHARGE_DIVISOR)
        if not path.endswith(".lean") or "\x00" in path or "\\" in path or not is_valid_utf8(path):
            return None
        return folded_name(path[:-5].replace("/", "."))

    @classmethod
    def _collect_artifact_folded(cls, item: Artifact, budget: Budget) -> set[str]:
        names: set[str] = set()
        for src in item.sources:
            folded = cls._folded_source_path(src, budget)
            if folded is not None:
                names.add(folded)
        return names

    @staticmethod
    def _record_folded(names: set[str], fids: dict[str, int], shared_names: set[str]) -> None:
        for folded in names:
            if folded in fids:
                shared_names.add(folded)
            else:
                fids[folded] = len(fids)

    @classmethod
    def from_artifacts(cls, artifacts: tuple[Artifact, ...], *, budget: Budget) -> Self:
        """Builds folded-module numbering across ``artifacts`` with lazy path skipping."""
        fids: dict[str, int] = {}
        shared_names: set[str] = set()
        for item in artifacts:
            names = cls._collect_artifact_folded(item, budget)
            cls._record_folded(names, fids, shared_names)
        count = len(fids)
        if count <= _MIN_SHIFT_CAPACITY:
            root_shift = _MIN_ROOT_SHIFT
        else:
            root_shift = ((count - 1).bit_length() - 1) // _RADIX_BITS * _RADIX_BITS
        return cls(fids=fids, shared_names=frozenset(shared_names), root_shift=root_shift)


@dataclass(frozen=True, slots=True)
class ScopeHandle:
    """Persistent module-scope summary for a single artifact in a graph."""

    self_trie: _Node | None
    imp_strict: _Node | None
    imp_full: _Node | None
    open_imports: bool


def is_valid_utf8(text: str) -> bool:
    """Returns whether ``text`` encodes cleanly as UTF-8 (contains no lone surrogates)."""
    if text.isascii():
        return True
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def folded_name(text: str) -> str:
    """Returns canonical NFC case-folded identity for a module or path stem."""
    return text.lower() if text.isascii() else normalize("NFC", text.casefold())


def is_library_module(module: str, toolchain: str) -> bool:
    """Returns whether ``module`` belongs to an allowed toolchain library root."""
    root = module.partition(".")[0]
    roots = _TOOLCHAIN_LIBRARY_ROOTS.get(toolchain, _DEFAULT_LIBRARY_ROOTS)
    return root in roots


def is_reserved_root(root: str) -> bool:
    """Returns whether top-level segment ``root`` is reserved case-insensitively."""
    return root.casefold() in _RESERVED_ROOTS


def path_to_module(path: str) -> str:
    """Validates a relative ``.lean`` POSIX path and returns its Lean module name.

    Raises:
        ModuleError: With ``invalid_artifact`` if ``path`` violates POSIX, UTF-8,
            Lean identifier, or reserved-root rules.
    """
    if "\x00" in path or "\\" in path or not path.endswith(".lean") or not is_valid_utf8(path):
        raise ModuleError("invalid_artifact")
    stem = path[:-5]
    if not stem or "." in stem:
        raise ModuleError("invalid_artifact")
    segments = stem.split("/")
    for seg in segments:
        if not seg or seg == "_" or _SEGMENT_RE.match(seg) is None:
            raise ModuleError("invalid_artifact")
    if is_reserved_root(segments[0]):
        raise ModuleError("invalid_artifact")
    return ".".join(segments)


def index_artifact_modules(sources: tuple[Source, ...]) -> tuple[dict[str, Source], dict[str, str]]:
    """Validates all source paths in one artifact and rejects intra-artifact collisions.

    Returns ``(module_to_source, module_to_folded)``.

    Raises:
        ModuleError: With ``invalid_artifact`` for bad paths/sources or
            ``module_collision`` when two files share a folded module name.
    """
    mod_to_src: dict[str, Source] = {}
    mod_to_folded: dict[str, str] = {}
    seen_folded: set[str] = set()
    for src in sources:
        mod = path_to_module(src.path)
        folded = folded_name(mod)
        if folded in seen_folded:
            raise ModuleError("module_collision")
        seen_folded.add(folded)
        mod_to_src[mod] = src
        mod_to_folded[mod] = folded
    return mod_to_src, mod_to_folded


def _is_shared(node: _Node) -> bool:
    return node.is_shared if isinstance(node, _Leaf) else node.shared_bitmap != 0


def _merge_two_leaves(a: _Leaf, b: _Leaf, shift: int) -> _Node:
    if a.fid == b.fid:
        if a.owner != b.owner:
            raise ModuleError("module_collision")
        return a
    return _split_leaves(a, b, shift)


def _split_leaves(a: _Leaf, b: _Leaf, shift: int) -> _Branch:
    na = (a.fid >> shift) & _RADIX_MASK
    nb = (b.fid >> shift) & _RADIX_MASK
    if na == nb:
        child = _split_leaves(a, b, shift - _RADIX_BITS)
        bit = 1 << na
        return _Branch(bit, bit if child.shared_bitmap else 0, (child,))
    ba = 1 << na
    bb = 1 << nb
    sbit = (ba if a.is_shared else 0) | (bb if b.is_shared else 0)
    children: tuple[_Node, ...] = (a, b) if na < nb else (b, a)
    return _Branch(ba | bb, sbit, children)


def _insert_leaf(node: _Node | None, leaf: _Leaf, shift: int) -> _Node:
    if node is None:
        return leaf
    if isinstance(node, _Leaf):
        return _merge_two_leaves(node, leaf, shift)
    bit = 1 << ((leaf.fid >> shift) & _RADIX_MASK)
    idx = (node.bitmap & (bit - 1)).bit_count()
    if node.bitmap & bit:
        old_child = node.children[idx]
        new_child = _insert_leaf(old_child, leaf, shift - _RADIX_BITS)
        if new_child is old_child:
            return node
        children = (*node.children[:idx], new_child, *node.children[idx + 1 :])
        sbit = node.shared_bitmap | (bit if _is_shared(new_child) else 0)
        return _Branch(node.bitmap, sbit, children)
    children = (*node.children[:idx], leaf, *node.children[idx:])
    sbit = node.shared_bitmap | (bit if leaf.is_shared else 0)
    return _Branch(node.bitmap | bit, sbit, children)


def build_self_trie(
    mod_to_folded: dict[str, str],
    owner: Ref,
    layout: ModuleLayout,
    *,
    budget: Budget,
) -> _Node | None:
    """Builds a persistent trie containing one artifact's validated modules."""
    root: _Node | None = None
    fids = layout.fids
    shared = layout.shared_names
    root_shift = layout.root_shift
    budget.charge(1 + len(mod_to_folded))
    for mod, folded in mod_to_folded.items():
        leaf = _Leaf(fids[folded], mod, owner, folded in shared)
        root = _insert_leaf(root, leaf, root_shift)
    return root


def _merge_branches(a: _Branch, b: _Branch, shift: int, budget: Budget) -> _Branch:
    combined = a.bitmap | b.bitmap
    children: list[_Node] = []
    shared = 0
    ia = 0
    ib = 0
    rem = combined
    while rem:
        bit = rem & -rem
        rem ^= bit
        in_a = bool(a.bitmap & bit)
        in_b = bool(b.bitmap & bit)
        if in_a and in_b:
            child = _merge_nodes(a.children[ia], b.children[ib], shift - _RADIX_BITS, budget)
            ia += 1
            ib += 1
        elif in_a:
            child = a.children[ia]
            ia += 1
        else:
            child = b.children[ib]
            ib += 1
        children.append(child)
        if _is_shared(child):
            shared |= bit
    if combined == a.bitmap and all(c is ac for c, ac in zip(children, a.children, strict=True)):
        return a
    if combined == b.bitmap and all(c is bc for c, bc in zip(children, b.children, strict=True)):
        return b
    return _Branch(combined, shared, tuple(children))


def _merge_nodes(a: _Node, b: _Node, shift: int, budget: Budget) -> _Node:
    if a is b:
        return a
    budget.charge(1)
    if isinstance(a, _Leaf):
        return _merge_two_leaves(a, b, shift) if isinstance(b, _Leaf) else _insert_leaf(b, a, shift)
    if isinstance(b, _Leaf):
        return _insert_leaf(a, b, shift)
    return _merge_branches(a, b, shift, budget)


def merge_tries(
    a: _Node | None,
    b: _Node | None,
    shift: int,
    budget: Budget,
) -> _Node | None:
    """Merges two persistent scope tries, deduplicating same-owner entries.

    Raises:
        ModuleError: With ``module_collision`` when both tries hold the same
            folded module name under different owners.
    """
    if a is None:
        return b
    if b is None or a is b:
        return a
    return _merge_nodes(a, b, shift, budget)


def _check_leaf_against_branch(leaf: _Leaf, branch: _Branch, shift: int, budget: Budget) -> None:
    if not leaf.is_shared:
        return
    bit = 1 << ((leaf.fid >> shift) & _RADIX_MASK)
    if not (branch.shared_bitmap & bit):
        return
    budget.charge(1)
    idx = (branch.bitmap & (bit - 1)).bit_count()
    _check_nodes(leaf, branch.children[idx], shift - _RADIX_BITS, budget)


def _check_branches(a: _Branch, b: _Branch, shift: int, budget: Budget) -> None:
    overlap = a.shared_bitmap & b.shared_bitmap
    if not overlap:
        return
    budget.charge(1)
    while overlap:
        bit = overlap & -overlap
        overlap ^= bit
        ia = (a.bitmap & (bit - 1)).bit_count()
        ib = (b.bitmap & (bit - 1)).bit_count()
        _check_nodes(a.children[ia], b.children[ib], shift - _RADIX_BITS, budget)


def _check_nodes(a: _Node, b: _Node, shift: int, budget: Budget) -> None:
    if a is b:
        return
    match a, b:
        case _Leaf(), _Leaf():
            if a.fid == b.fid and a.owner != b.owner:
                raise ModuleError("module_collision")
        case _Leaf(), _Branch():
            _check_leaf_against_branch(a, b, shift, budget)
        case _Branch(), _Leaf():
            _check_leaf_against_branch(b, a, shift, budget)
        case _Branch(), _Branch():
            _check_branches(a, b, shift, budget)


def check_compatible(
    a: _Node | None,
    b: _Node | None,
    shift: int,
    budget: Budget,
) -> None:
    """Verifies two scope tries share no folded module name across distinct owners.

    Raises:
        ModuleError: With ``module_collision`` on any cross-owner name collision.
    """
    if a is None or b is None or a is b:
        return
    _check_nodes(a, b, shift, budget)


def has_module(node: _Node | None, layout: ModuleLayout, mod_name: str) -> bool:
    """Returns whether ``node`` contains an exact case-sensitive ``mod_name`` entry."""
    if node is None:
        return False
    fid = layout.fids.get(folded_name(mod_name))
    if fid is None:
        return False
    shift = layout.root_shift
    while isinstance(node, _Branch):
        bit = 1 << ((fid >> shift) & _RADIX_MASK)
        if not (node.bitmap & bit):
            return False
        node = node.children[(node.bitmap & (bit - 1)).bit_count()]
        shift -= _RADIX_BITS
    return node.fid == fid and node.module == mod_name
