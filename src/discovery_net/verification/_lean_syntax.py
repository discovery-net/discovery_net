"""Shared stdlib-only Lean 4.36 syntax, path hygiene, and header import scanner.

Owns canonical reserved top-level roots, filename length and segment guards,
and the single-pass budgeted Lean 4.36 header scanner shared by ``planning``
and ``lean``. Depends only on the Python standard library, ``models``, and
``budget``.
"""

import re
from enum import StrEnum
from typing import Final, Literal

from .budget import Budget
from .models import Source

type HeaderCause = Literal["invalid_artifact", "unsupported_import"]

MAX_LEAN_FILENAME_BYTES: Final[int] = 232
RESERVED_ROOTS: Final[frozenset[str]] = frozenset(
    {"init", "std", "lean", "lake", "mathlib", "discoveryverify"}
)
DISALLOWED_SEGMENTS: Final[frozenset[str]] = frozenset({"_", "_root_"})
SEGMENT_RE: Final = re.compile(r"[^\W\d][\w']*\Z")

# Lean treats a bare CR inside a line comment as text until the next LF.
_TRIVIA_RE: Final = re.compile(r"[ \t\r\n]+|--[^\n]*")
_COMMENT_RE: Final = re.compile(r"/-|-/")
_WORD_RE: Final = re.compile(r"[^\W\d][\w']*")
_MOD_RE: Final = re.compile(r"[^\W\d][\w']*(?:\.[^\W\d][\w']*)*")
_HEADER_KEYWORDS: Final[frozenset[str]] = frozenset(
    {"module", "prelude", "public", "private", "meta", "import", "all"}
)
_BAD_IMPORT_SEGMENTS: Final[frozenset[str]] = DISALLOWED_SEGMENTS | {"import"}
_CHARGE_BATCH: Final[int] = 32


class HeaderError(Exception):
    """Raised when a Lean source file fails decoding or header import syntax."""

    __slots__ = ("cause",)

    def __init__(self, cause: HeaderCause) -> None:
        self.cause: HeaderCause = cause
        super().__init__(cause)


class _Phase(StrEnum):
    START = "start"
    AFTER_MODULE = "after_module"
    AFTER_PRELUDE = "after_prelude"
    IMPORTS = "imports"
    AFTER_VISIBILITY = "after_visibility"
    AFTER_META = "after_meta"
    IMPORT_TARGET = "import_target"
    IMPORT_ALL_TARGET = "import_all_target"


_VISIBILITY_ALLOWED: Final[frozenset[_Phase]] = frozenset(
    {_Phase.START, _Phase.AFTER_MODULE, _Phase.AFTER_PRELUDE, _Phase.IMPORTS}
)
_META_ALLOWED: Final[frozenset[_Phase]] = _VISIBILITY_ALLOWED | {_Phase.AFTER_VISIBILITY}


def is_valid_utf8(text: str) -> bool:
    """Returns whether ``text`` encodes cleanly as UTF-8 (contains no lone surrogates)."""
    if text.isascii():
        return True
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def is_valid_module_segment(segment: str) -> bool:
    """Returns whether ``segment`` is an allowed Lean module path/name segment."""
    return (
        bool(segment)
        and segment not in DISALLOWED_SEGMENTS
        and SEGMENT_RE.match(segment) is not None
    )


def is_valid_lean_filename(path: str) -> bool:
    """Returns whether ``path``'s filename fits within ``MAX_LEAN_FILENAME_BYTES`` UTF-8 bytes."""
    filename = path.rsplit("/", 1)[-1]
    return len(filename.encode("utf-8")) <= MAX_LEAN_FILENAME_BYTES


def _is_boundary(text: str, pos: int) -> bool:
    if pos >= len(text):
        return True
    ch = text[pos]
    return ch in " \t\r\n" or text.startswith("--", pos) or text.startswith("/-", pos)


def _skip_block_comment(text: str, pos: int, budget: Budget) -> int:
    pos += 2
    depth = 1
    pending = 1
    while depth > 0:
        match = _COMMENT_RE.search(text, pos)
        if match is None:
            budget.charge(pending)
            raise HeaderError("unsupported_import")
        depth += 1 if match.group(0) == "/-" else -1
        pos = match.end()
        pending += 1
        if pending >= _CHARGE_BATCH:
            budget.charge(pending)
            pending = 0
    if pending:
        budget.charge(pending)
    return pos


def _skip_trivia(text: str, pos: int, budget: Budget) -> int:
    limit = len(text)
    while pos < limit:
        match = _TRIVIA_RE.match(text, pos)
        if match is not None:
            pos = match.end()
            continue
        if text.startswith("/-", pos):
            pos = _skip_block_comment(text, pos, budget)
            continue
        break
    return pos


def _advance_keyword(phase: _Phase, token: str) -> _Phase:
    if token == "import":
        return _Phase.IMPORT_TARGET
    if token == "module" and phase is _Phase.START:
        return _Phase.AFTER_MODULE
    if token == "prelude" and phase in (_Phase.START, _Phase.AFTER_MODULE):
        return _Phase.AFTER_PRELUDE
    if token in ("public", "private") and phase in _VISIBILITY_ALLOWED:
        return _Phase.AFTER_VISIBILITY
    if token == "meta" and phase in _META_ALLOWED:
        return _Phase.AFTER_META
    raise HeaderError("unsupported_import")


def _read_header_step(text: str, pos: int, phase: _Phase) -> tuple[_Phase, int] | None:
    match = _WORD_RE.match(text, pos)
    if match is None:
        return None
    token = match.group(0)
    if token not in _HEADER_KEYWORDS:
        return None
    end = match.end()
    if not _is_boundary(text, end):
        raise HeaderError("unsupported_import")
    return _advance_keyword(phase, token), end


def _read_import_target(text: str, pos: int, phase: _Phase) -> tuple[_Phase, int, str]:
    match = _MOD_RE.match(text, pos)
    if match is None or not _is_boundary(text, match.end()):
        raise HeaderError("unsupported_import")
    token = match.group(0)
    end = match.end()
    if phase is _Phase.IMPORT_TARGET and token == "all":
        return _Phase.IMPORT_ALL_TARGET, end, ""
    if token in _HEADER_KEYWORDS:
        raise HeaderError("unsupported_import")
    if any(seg in _BAD_IMPORT_SEGMENTS for seg in token.split(".")):
        raise HeaderError("unsupported_import")
    return _Phase.IMPORTS, end, token


def _step_header(
    text: str,
    pos: int,
    phase: _Phase,
    imports: dict[str, None],
) -> tuple[_Phase, int] | None:
    if text[pos] == "\u00ab" or text[pos].isspace():
        raise HeaderError("unsupported_import")
    if phase in (_Phase.IMPORT_TARGET, _Phase.IMPORT_ALL_TARGET):
        next_phase, next_pos, mod = _read_import_target(text, pos, phase)
        if mod:
            imports[mod] = None
        return next_phase, next_pos
    return _read_header_step(text, pos, phase)


def _scan_header(text: str, budget: Budget) -> tuple[str, ...]:
    phase = _Phase.START
    pos = 0
    limit = len(text)
    imports: dict[str, None] = {}
    pending = 0
    while True:
        pos = _skip_trivia(text, pos, budget)
        if pos >= limit:
            break
        step = _step_header(text, pos, phase, imports)
        if step is None:
            break
        phase, pos = step
        pending += 1
        if pending >= _CHARGE_BATCH:
            budget.charge(pending)
            pending = 0
    if pending:
        budget.charge(pending)
    if phase in (_Phase.IMPORT_TARGET, _Phase.IMPORT_ALL_TARGET):
        raise HeaderError("unsupported_import")
    return tuple(imports)


def extract_imports(source: Source, *, budget: Budget) -> tuple[str, ...]:
    """Extracts ordered unique module names imported in a Lean 4.36 source header.

    Raises:
        HeaderError: If ``source.content`` is not valid UTF-8, contains NUL,
            or has unsupported Lean header syntax.
        BudgetExceeded: If ``budget`` is exhausted while decoding or scanning.
    """
    raw = source.content
    budget.charge(1 + len(raw) // 1024)
    with budget.reserve(4 * len(raw) + 256):
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as err:
            raise HeaderError("invalid_artifact") from err
        if "\x00" in text:
            raise HeaderError("invalid_artifact")
        if text.startswith("\ufeff"):
            text = text[1:]
        if "\ufeff" in text:
            raise HeaderError("unsupported_import")
        return _scan_header(text, budget)
