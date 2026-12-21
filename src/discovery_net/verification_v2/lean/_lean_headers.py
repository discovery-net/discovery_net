"""Pure budgeted Lean 4.36 module header scanner for direct imports.

Parses leading ``module``, ``prelude``, and ``import`` directives (including
``public``/``private``, ``meta``, and ``import all`` modifiers) while skipping
ASCII whitespace, line comments, and arbitrarily nested block comments under a
caller-supplied ``Budget``. Malformed headers return an empty tuple so the Lean
compiler rejects invalid syntax as ``compile_failed``.
"""

import re
from enum import StrEnum
from typing import Final, Literal

from ..budget import Budget
from ..models import Source

_TRIVIA_RE: Final = re.compile(r"[ \t\r\n]+|--[^\r\n]*")
_COMMENT_RE: Final = re.compile(r"/-|-/")
_WORD_RE: Final = re.compile(r"[^\W\d][\w']*")
_MOD_RE: Final = re.compile(r"[^\W\d][\w']*(?:\.[^\W\d][\w']*)*")
_HEADER_KEYWORDS: Final[frozenset[str]] = frozenset(
    {"module", "prelude", "public", "private", "meta", "import", "all"}
)
_BAD_SEGMENTS: Final[frozenset[str]] = frozenset({"_", "import"})
_CHARGE_BATCH: Final[int] = 32


class _HeaderPhase(StrEnum):
    START = "start"
    AFTER_MODULE = "after_module"
    AFTER_PRELUDE = "after_prelude"
    IMPORTS = "imports"
    AFTER_VISIBILITY = "after_visibility"
    AFTER_META = "after_meta"
    IMPORT_TARGET = "import_target"
    IMPORT_ALL_TARGET = "import_all_target"


_VIS_OK: Final[frozenset[_HeaderPhase]] = frozenset(
    {
        _HeaderPhase.START,
        _HeaderPhase.AFTER_MODULE,
        _HeaderPhase.AFTER_PRELUDE,
        _HeaderPhase.IMPORTS,
    }
)
_META_OK: Final[frozenset[_HeaderPhase]] = _VIS_OK | {_HeaderPhase.AFTER_VISIBILITY}


def _is_boundary(text: str, pos: int) -> bool:
    return pos >= len(text) or text[pos] in " \t\r\n" or text.startswith(("--", "/-"), pos)


def _skip_block_comment(text: str, pos: int, budget: Budget) -> int | None:
    pos += 2
    depth, pending = 1, 1
    while depth > 0:
        match = _COMMENT_RE.search(text, pos)
        if match is None:
            budget.charge(pending)
            return None
        depth += 1 if match.group(0) == "/-" else -1
        pos, pending = match.end(), pending + 1
        if pending >= _CHARGE_BATCH:
            budget.charge(pending)
            pending = 0
    if pending:
        budget.charge(pending)
    return pos


def _skip_trivia(text: str, pos: int, budget: Budget) -> int | None:
    limit = len(text)
    while pos < limit:
        match = _TRIVIA_RE.match(text, pos)
        if match is not None:
            pos = match.end()
            continue
        if not text.startswith("/-", pos):
            return pos
        next_pos = _skip_block_comment(text, pos, budget)
        if next_pos is None:
            return None
        pos = next_pos
    return pos


def _read_import_target(
    text: str, pos: int, phase: _HeaderPhase, found: dict[str, None]
) -> tuple[_HeaderPhase, int] | Literal["invalid"]:
    match = _MOD_RE.match(text, pos)
    if match is None or not _is_boundary(text, match.end()):
        return "invalid"
    token, end = match.group(0), match.end()
    if phase is _HeaderPhase.IMPORT_TARGET and token == "all":
        return _HeaderPhase.IMPORT_ALL_TARGET, end
    if token in _HEADER_KEYWORDS or any(seg in _BAD_SEGMENTS for seg in token.split(".")):
        return "invalid"
    found[token] = None
    return _HeaderPhase.IMPORTS, end


def _read_header_keyword(
    text: str, pos: int, phase: _HeaderPhase
) -> tuple[_HeaderPhase, int] | Literal["done", "invalid"]:
    match = _WORD_RE.match(text, pos)
    if match is None or match.group(0) not in _HEADER_KEYWORDS:
        return "done"
    token, end = match.group(0), match.end()
    if not _is_boundary(text, end):
        return "invalid"
    if token == "import":
        return _HeaderPhase.IMPORT_TARGET, end
    if token == "module" and phase is _HeaderPhase.START:
        return _HeaderPhase.AFTER_MODULE, end
    if token == "prelude" and phase in (_HeaderPhase.START, _HeaderPhase.AFTER_MODULE):
        return _HeaderPhase.AFTER_PRELUDE, end
    if token in ("public", "private") and phase in _VIS_OK:
        return _HeaderPhase.AFTER_VISIBILITY, end
    if token == "meta" and phase in _META_OK:
        return _HeaderPhase.AFTER_META, end
    return "invalid"


def _scan_header_text(text: str, budget: Budget) -> tuple[str, ...]:
    phase, pos, limit, pending = _HeaderPhase.START, 0, len(text), 0
    found: dict[str, None] = {}
    while True:
        next_pos = _skip_trivia(text, pos, budget)
        if next_pos is None:
            return ()
        pos = next_pos
        if pos >= limit:
            break
        if text[pos] == "\u00ab" or text[pos].isspace():
            return ()
        step = (
            _read_import_target(text, pos, phase, found)
            if phase in (_HeaderPhase.IMPORT_TARGET, _HeaderPhase.IMPORT_ALL_TARGET)
            else _read_header_keyword(text, pos, phase)
        )
        if step == "done":
            break
        if step == "invalid":
            return ()
        phase, pos = step
        pending += 1
        if pending >= _CHARGE_BATCH:
            budget.charge(pending)
            pending = 0
    if pending:
        budget.charge(pending)
    if phase in (_HeaderPhase.IMPORT_TARGET, _HeaderPhase.IMPORT_ALL_TARGET):
        return ()
    return tuple(found)


def extract_all_imports(source: Source, *, budget: Budget) -> tuple[str, ...]:
    """Extracts all unique ordered module names imported in one Lean 4.36 source header."""
    raw = source.content
    budget.charge(1 + len(raw) // 1024)
    with budget.reserve(4 * len(raw) + 256):
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            return ()
        if "\x00" in text:
            return ()
        if text.startswith("\ufeff"):
            text = text[1:]
        return () if "\ufeff" in text else _scan_header_text(text, budget)


def extract_mathlib_imports(sources: tuple[Source, ...], *, budget: Budget) -> tuple[str, ...]:
    """Extracts unique ordered ``Mathlib`` / ``Mathlib.*`` imports from Lean 4.36 headers."""
    found: dict[str, None] = {}
    for src in sources:
        found.update(
            dict.fromkeys(
                mod
                for mod in extract_all_imports(src, budget=budget)
                if mod == "Mathlib" or mod.startswith("Mathlib.")
            )
        )
    return tuple(found)
