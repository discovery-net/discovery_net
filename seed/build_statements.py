"""Deterministic offline builder for Google DeepMind formal-conjectures seed packs.

Reads a local checkout of ``google-deepmind/formal-conjectures`` and writes
license-isolated statement packs plus deterministic ``map-*-msc2020-l1`` edge
packs derived from ``@[AMS NN]`` tags. Every statement node embeds inline
``files: [{path, content}]`` and a ``SeedLeanSpec`` pinned to
``leanprover/lean4:v4.36.0`` (no network access required).

Usage:
    PYTHONPATH=src python seed/build_statements.py \
        --fc-repo /path/to/formal-conjectures \
        --retrieved-at 2026-12-21
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
from collections import Counter
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path

from discovery_net.seeding.models import (
    MAX_SEED_FILES_TOTAL_BYTES,
    MAX_SEED_LEAN_FILENAME_BYTES,
    LogicalId,
    SeedEdge,
    SeedLeanSpec,
    SeedManifest,
    SeedNode,
    SeedSource,
    SeedSourceFile,
)

FC_REPO_URL = "https://github.com/google-deepmind/formal-conjectures"
DEFAULT_TOOLCHAIN = "leanprover/lean4:v4.36.0"
_CC_BY_SA_DIRS = frozenset({"Wikipedia", "Mathoverflow", "OEIS"})
_ARXIV_DIRS = frozenset({"Arxiv"})
_IDENT_CHAR_RE = re.compile(r"[A-Za-z0-9_]")
_ATTR_CAT_RE = re.compile(r"\bcategory\s+(research\s+(?:open|solved)|test|API|textbook)\b")
_ATTR_AMS_RE = re.compile(r"\bAMS\s+([\d\s]+)")
_ATTR_QUESTION_RE = re.compile(r"\bquestion\b")
_ATTR_PROOF_RE = re.compile(r'formal_proof\s+using\s+lean4\s+at\s+"([^"]+)"')
_LEAN_NAME_SEG = r"(?:«[^»]+»|[A-Za-z_][A-Za-z0-9_']*)"
_LEAN_NAME_PATTERN = rf"(?:{_LEAN_NAME_SEG}(?:\.{_LEAN_NAME_SEG})*)"
_DECL_HEAD_RE = re.compile(
    r"^(?:(?:noncomputable|private|protected|public|meta|scoped|local)\s+)*"
    r"(theorem|lemma|def|abbrev|structure|inductive|class|instance|example)\s+"
    rf"({_LEAN_NAME_PATTERN})?"
)
_NS_OPEN_RE = re.compile(rf"^(namespace|section)\b(?:\s+({_LEAN_NAME_PATTERN}))?")
_NS_END_RE = re.compile(rf"^end\b(?:\s+({_LEAN_NAME_PATTERN}))?")
_VALID_DECL_SEG_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_']*\Z")
_INLINE_EXPANSIONS: dict[tuple[str, str], tuple[str, str, str]] = {
    (
        "FormalConjectures/Millennium/RiemannHypothesis.lean",
        "RiemannHypothesis.riemannHypothesis",
    ): (
        "FormalConjectures/RiemannHypothesis.lean",
        "FormalConjectures.RiemannHypothesis.riemann_hypothesis",
        "import Mathlib.NumberTheory.LSeries.RiemannZeta\n\n"
        "namespace FormalConjectures.RiemannHypothesis\n\n"
        "theorem riemann_hypothesis :\n"
        "    ∀ (s : ℂ),\n"  # noqa: RUF001
        "      riemannZeta s = 0 →\n"
        "      ¬(∃ n : ℕ, s = -2 * (n + 1)) →\n"  # noqa: RUF001
        "      s ≠ 1 →\n"
        "      s.re = 1 / 2 := by\n"
        "  sorry\n\n"
        "end FormalConjectures.RiemannHypothesis\n",
    ),
}

_LICENSE_TEXTS: dict[str, tuple[str, str]] = {
    "formal-conjectures": (
        "Apache-2.0 AND CC-BY-4.0\n\n"
        "Software/Lean code: Apache License, Version 2.0.\n"
        "https://www.apache.org/licenses/LICENSE-2.0\n\n"
        "Other materials/documentation: Creative Commons Attribution 4.0 International.\n"
        "https://creativecommons.org/licenses/by/4.0/legalcode\n",
        "Formal Conjectures (non-SA subset) Seed Pack\n\n"
        "Extracted from google-deepmind/formal-conjectures excluding Wikipedia/,\n"
        "Mathoverflow/, OEIS/ (CC-BY-SA-4.0), and Arxiv/ (per-paper licenses).\n"
        "Software is licensed under Apache-2.0; documentation/other materials are\n"
        "licensed under CC-BY-4.0. Individual source citations appear in each node body.\n",
    ),
    "formal-conjectures-cc-by-sa": (
        "Apache-2.0 AND CC-BY-SA-4.0\n\n"
        "This directory is excluded from the repository's Apache-2.0-only grant.\n"
        "Lean software code: Apache-2.0 (https://www.apache.org/licenses/LICENSE-2.0).\n"
        "Third-party prose/problem statements (Wikipedia, MathOverflow, OEIS):\n"
        "Creative Commons Attribution-ShareAlike 4.0 International (CC-BY-SA-4.0).\n"
        "https://creativecommons.org/licenses/by-sa/4.0/legalcode\n",
        "Formal Conjectures (CC-BY-SA-4.0 subset) Seed Pack\n\n"
        "Contains statements sourced from Wikipedia/, Mathoverflow/, and OEIS/ in\n"
        "google-deepmind/formal-conjectures. Individual source URLs appear in each node.\n",
    ),
    "formal-conjectures-arxiv": (
        "Apache-2.0 AND CC-BY-4.0\n\n"
        "Lean code: Apache-2.0 (https://www.apache.org/licenses/LICENSE-2.0).\n"
        "Metadata/notes: CC-BY-4.0 (https://creativecommons.org/licenses/by/4.0/legalcode).\n"
        "Third-party arXiv papers referenced by URL retain their individual per-paper\n"
        "licenses as indicated at the URL inside each node body.\n",
        "Formal Conjectures (arXiv subset) Seed Pack\n\n"
        "Isolated opt-in pack containing statements from FormalConjectures/Arxiv/.\n"
        "Each node links to its upstream arXiv paper URL for per-paper license terms.\n",
    ),
}


@dataclass(frozen=True, slots=True)
class _DeclRecord:
    logical_id: LogicalId
    category: str
    is_question: bool
    ams_codes: tuple[int, ...]
    formal_proofs: tuple[str, ...]
    doc: str
    qualified_name: str
    rel_path: str
    lean_entrypoint: str
    lean_declaration: str
    lean_content: str
    module_title: str
    module_refs: tuple[str, ...]
    bucket: str


@dataclass(frozen=True, slots=True)
class _Command:
    text: str
    start: int
    end: int


def _skip_line_comment(text: str, pos: int) -> int:
    nl = text.find("\n", pos)
    return len(text) if nl == -1 else nl + 1


def _skip_block_comment(text: str, pos: int) -> int:
    depth = 1
    idx = pos + 2
    length = len(text)
    while idx < length and depth > 0:
        if text[idx : idx + 2] == "/-":
            depth += 1
            idx += 2
        elif text[idx : idx + 2] == "-/":
            depth -= 1
            idx += 2
        else:
            idx += 1
    return idx


def _skip_string(text: str, pos: int) -> int:
    idx = pos + 1
    length = len(text)
    while idx < length:
        ch = text[idx]
        if ch == "\\":
            idx += 2
            continue
        if ch == '"':
            return idx + 1
        idx += 1
    return length


class _ScanState:
    __slots__ = ("in_attr", "in_block", "in_str")

    def __init__(self) -> None:
        self.in_block = 0
        self.in_attr = 0
        self.in_str = False

    def at_top(self) -> bool:
        return self.in_block == 0 and self.in_attr == 0 and not self.in_str

    def advance_line(self, line: str) -> None:
        i = 0
        n = len(line)
        while i < n:
            i = self._advance_one(line, i)

    def _advance_one(self, line: str, i: int) -> int:
        if self.in_str:
            if line[i] == "\\":
                return i + 2
            self.in_str = line[i] != '"'
            return i + 1
        if self.in_block > 0:
            return self._advance_block(line, i)
        if line[i : i + 2] == "--":
            return len(line)
        if line[i : i + 2] == "/-":
            self.in_block += 1
            return i + 2
        if line[i] == '"':
            self.in_str = True
            return i + 1
        return self._advance_attr(line, i)

    def _advance_block(self, line: str, i: int) -> int:
        pair = line[i : i + 2]
        if pair == "/-":
            self.in_block += 1
            return i + 2
        if pair == "-/":
            self.in_block -= 1
            return i + 2
        return i + 1

    def _advance_attr(self, line: str, i: int) -> int:
        if line[i : i + 2] == "@[":
            self.in_attr += 1
            return i + 2
        if self.in_attr > 0 and line[i] == "[":
            self.in_attr += 1
        elif self.in_attr > 0 and line[i] == "]":
            self.in_attr -= 1
        return i + 1


def _starts_new_command(line: str) -> bool:
    stripped = line.lstrip()
    if not stripped or line[0].isspace():
        return False
    prefixes = ("/-", "@[", "module", "public ", "import ", "open ")
    kw_prefixes = ("variable ", "set_option ", "namespace ", "section ", "end")
    if stripped.startswith(prefixes) or stripped.startswith(kw_prefixes):
        return True
    return bool(_DECL_HEAD_RE.match(stripped))


def _is_attachable_prefix(chunk_text: str) -> bool:
    stripped = chunk_text.strip()
    if not stripped:
        return False
    if stripped.startswith("/--") and stripped.endswith("-/"):
        return True
    if stripped.startswith("@[") and stripped.endswith("]"):
        return "public section" not in stripped
    return bool(stripped.startswith("set_option ") and stripped.endswith(" in"))


def _attach_prefixes(text: str, raw_chunks: list[_Command]) -> list[_Command]:
    commands: list[_Command] = []
    pending_start: int | None = None
    for chunk in raw_chunks:
        if _is_attachable_prefix(chunk.text):
            if pending_start is None:
                pending_start = chunk.start
            continue
        start = pending_start if pending_start is not None else chunk.start
        pending_start = None
        commands.append(_Command(text[start : chunk.end], start, chunk.end))
    if pending_start is not None:
        commands.append(_Command(text[pending_start:], pending_start, len(text)))
    return commands


def _split_lean_commands(text: str) -> list[_Command]:
    """Splits a Lean file into top-level command spans (docs, attrs, and `in` attached)."""
    lines = text.splitlines(keepends=True)
    raw_chunks: list[_Command] = []
    state = _ScanState()
    offset = 0
    cur_start: int | None = None
    for line in lines:
        if state.at_top() and _starts_new_command(line) and cur_start is not None:
            raw_chunks.append(_Command(text[cur_start:offset], cur_start, offset))
            cur_start = offset
        elif cur_start is None and line.strip():
            cur_start = offset
        state.advance_line(line)
        offset += len(line)
    if cur_start is not None:
        raw_chunks.append(_Command(text[cur_start:], cur_start, len(text)))
    return _attach_prefixes(text, raw_chunks)


def _skip_attr_block(text: str, start: int) -> int:
    depth = 1
    j = start + 2
    length = len(text)
    while j < length and depth > 0:
        if text[j] == '"':
            j = _skip_string(text, j)
            continue
        if text[j] == "[":
            depth += 1
        elif text[j] == "]":
            depth -= 1
        j += 1
    return j


def _extract_attr_and_code(cmd_text: str) -> tuple[str, str, str]:
    """Returns (docstrings, attr_blocks_joined, code_without_doc_or_attrs)."""
    docs: list[str] = []
    attrs: list[str] = []
    code_parts: list[str] = []
    idx = 0
    length = len(cmd_text)
    while idx < length:
        if cmd_text[idx : idx + 3] == "/--":
            end = _skip_block_comment(cmd_text, idx)
            docs.append(cmd_text[idx + 3 : end - 2].strip())
            idx = end
        elif cmd_text[idx : idx + 2] == "/-":
            idx = _skip_block_comment(cmd_text, idx)
        elif cmd_text[idx : idx + 2] == "--":
            idx = _skip_line_comment(cmd_text, idx)
        elif cmd_text[idx : idx + 2] == "@[":
            end = _skip_attr_block(cmd_text, idx)
            attrs.append(cmd_text[idx + 2 : end - 1])
            idx = end
        elif cmd_text[idx] == '"':
            end = _skip_string(cmd_text, idx)
            code_parts.append(cmd_text[idx:end])
            idx = end
        else:
            code_parts.append(cmd_text[idx])
            idx += 1
    return "\n\n".join(docs), ", ".join(attrs), "".join(code_parts).strip()


def _parse_module_doc(text: str) -> tuple[str, tuple[str, ...]]:
    match = re.search(r"/-!(.*?)-/", text, re.S)
    if not match:
        return "", ()
    body = match.group(1)
    title_match = re.search(r"^#\s+(.+)$", body, re.M)
    title = title_match.group(1).strip() if title_match else ""
    ref_match = re.search(r"\*References?:\*\s*(.*)", body, re.S | re.I)
    refs: list[str] = []
    if ref_match:
        cur: list[str] = []
        for raw_line in ref_match.group(1).splitlines():
            stripped = raw_line.strip()
            if not stripped:
                continue
            if stripped.startswith(("- ", "* ")):
                if cur:
                    refs.append(" ".join(cur))
                cur = [stripped[2:].strip()]
            elif cur:
                cur.append(stripped)
            else:
                cur = [stripped]
        if cur:
            refs.append(" ".join(cur))
    return title, tuple(refs)


def _sanitize_lean_segment(raw: str) -> str:
    cleaned = "".join(ch if _IDENT_CHAR_RE.match(ch) else "_" for ch in raw).strip("_")
    if not cleaned:
        return "Item"
    if cleaned[0].isdigit() or cleaned in {"_", "_root_"}:
        return f"P{cleaned}"
    if cleaned.casefold() in {"init", "std", "lean", "lake", "mathlib", "discoveryverify"}:
        return f"FC_{cleaned}"
    return cleaned


def _make_lean_path(rel_path: str, qualified_name: str, *, disambiguate: bool = False) -> str:
    parts = list(Path(rel_path).with_suffix("").parts)
    safe_parts = [_sanitize_lean_segment(part) for part in parts]
    decl_part = _sanitize_lean_segment(qualified_name.replace(".", "_"))
    if disambiguate:
        digest = hashlib.sha256(qualified_name.encode("utf-8")).hexdigest()[:8]
        decl_part = f"{decl_part}_{digest}"
    filename = f"{decl_part}.lean"
    if len(filename.encode("utf-8")) > MAX_SEED_LEAN_FILENAME_BYTES:
        max_stem = MAX_SEED_LEAN_FILENAME_BYTES - len(".lean") - 9
        digest = hashlib.sha256(qualified_name.encode("utf-8")).hexdigest()[:8]
        filename = f"{decl_part[:max_stem]}_{digest}.lean"
    return "/".join([*safe_parts, filename])


def _is_fc_only_command(code: str, attr_text: str) -> bool:
    stripped = code.strip()
    if not stripped:
        return True
    if stripped == "module" or stripped == "public section":
        return True
    if "expose" in attr_text and not stripped.strip():
        return True
    if re.match(r"^(?:public\s+)?import\s+FormalConjecturesUtil\b", stripped):
        return True
    return bool(re.match(r"^set_option\s+linter\.style\.", stripped))


def _clean_preamble_cmd(cmd_text: str) -> str:
    """Strips FC-only attributes and linter options from non-target Lean commands."""
    _, attr_text, code = _extract_attr_and_code(cmd_text)
    if _is_fc_only_command(code, attr_text):
        return ""
    if "public section" in code and "expose" in attr_text:
        return ""
    cleaned = _strip_fc_attrs_from_target(cmd_text)
    return re.sub(r"^\s*public\s+import\s+", "import ", cleaned, flags=re.M)


def _strip_fc_attrs_from_target(cmd_text: str) -> str:
    """Removes FC-only attributes/linters while keeping the theorem statement and docstring."""
    out: list[str] = []
    idx = 0
    length = len(cmd_text)
    while idx < length:
        if cmd_text[idx : idx + 2] == "@[":
            depth = 1
            j = idx + 2
            while j < length and depth > 0:
                if cmd_text[j] == '"':
                    j = _skip_string(cmd_text, j)
                    continue
                if cmd_text[j] == "[":
                    depth += 1
                elif cmd_text[j] == "]":
                    depth -= 1
                j += 1
            block = cmd_text[idx + 2 : j - 1]
            if any(
                key in block for key in ("category ", "AMS ", "question", "formal_proof", "expose")
            ):
                idx = j
                while idx < length and cmd_text[idx] in " \t":
                    idx += 1
                if idx < length and cmd_text[idx] == "\n":
                    idx += 1
                continue
            out.append(cmd_text[idx:j])
            idx = j
            continue
        out.append(cmd_text[idx])
        idx += 1
    cleaned = "".join(out)
    cleaned = re.sub(r"^set_option\s+linter\.style\.[^\n]+\bin\s*\n?", "", cleaned, flags=re.M)
    cleaned = re.sub(r"^set_option\s+linter\.style\.[^\n]+\n?", "", cleaned, flags=re.M)
    return cleaned.strip()


def _strip_leading_set_options(code: str) -> str:
    return re.sub(r"^(?:\s*set_option\s+[^\n]+\bin\s*)+", "", code).lstrip()


def _human_title(qualified_name: str, module_title: str, sibling_count: int) -> str:
    leaf = qualified_name.rsplit(".", maxsplit=1)[-1].replace("_", " ").strip()
    if module_title and (sibling_count == 1 or leaf.casefold() == module_title.casefold()):
        return module_title
    if module_title:
        return f"{module_title}: {leaf}" if leaf else module_title
    return leaf[:1].upper() + leaf[1:] if leaf else qualified_name


def _format_body(rec: _DeclRecord, commit_sha: str, license_label: str) -> str:
    lines: list[str] = []
    if rec.doc:
        lines.append(rec.doc)
        lines.append("")
    else:
        lines.append(f"Formal mathematical statement `{rec.qualified_name}`.")
        lines.append("")
    lines.append(f"Upstream declaration: `{rec.qualified_name}` (`{rec.rel_path}`).")
    cat_note = rec.category + (" (question)" if rec.is_question else "")
    lines.append(f"Upstream category: {cat_note} (external upstream label at import; unverified).")
    if rec.formal_proofs:
        lines.append("Upstream formal proof link(s) (external; not verified on chain):")
        for url in rec.formal_proofs:
            lines.append(f"- {url}")
    if rec.module_refs:
        lines.append("")
        lines.append("### References")
        for ref in rec.module_refs:
            lines.append(f"- {ref}")
    lines.append("")
    lines.append(
        f"Source: google-deepmind/formal-conjectures (`{rec.rel_path}` at "
        f"[upstream]({FC_REPO_URL}/blob/{commit_sha}/{rec.rel_path})), {license_label}."
    )
    lines.append("")
    lines.append(f"Seed ID: {rec.logical_id}")
    return "\n".join(lines)


def _bucket_for_rel(rel_path: str) -> str:
    sub = Path(rel_path).parts[1]
    if sub in _CC_BY_SA_DIRS:
        return "formal-conjectures-cc-by-sa"
    if sub in _ARXIV_DIRS:
        return "formal-conjectures-arxiv"
    return "formal-conjectures"


def _license_for_bucket(bucket: str) -> str:
    if bucket == "formal-conjectures-cc-by-sa":
        return "Apache-2.0 AND CC-BY-SA-4.0"
    return "Apache-2.0 AND CC-BY-4.0"


def _extract_target_entry(
    idx: int,
    cmd_text: str,
    ns_stack: list[tuple[str, str]],
    stats: Counter[str],
) -> tuple[int, str, str, str, bool, tuple[int, ...], tuple[str, ...], str] | None:
    doc, attr_text, raw_code = _extract_attr_and_code(cmd_text)
    code = _strip_leading_set_options(raw_code)
    if m_open := _NS_OPEN_RE.match(code):
        ns_stack.append((m_open.group(1), (m_open.group(2) or "").strip()))
        return None
    if _NS_END_RE.match(code):
        if ns_stack:
            ns_stack.pop()
        return None
    cat_match = _ATTR_CAT_RE.search(attr_text)
    if not cat_match or not cat_match.group(1).startswith("research "):
        return None
    decl_match = _DECL_HEAD_RE.match(code)
    if not decl_match or decl_match.group(1) not in {"theorem", "lemma"}:
        stats["skipped_non_theorem_research"] += 1
        return None
    raw_name = decl_match.group(2)
    if not raw_name:
        stats["skipped_unnamed_decl"] += 1
        return None
    ns_prefix = [name for kind, name in ns_stack if kind == "namespace" and name]
    qualified = ".".join([*ns_prefix, raw_name])
    ams_match = _ATTR_AMS_RE.search(attr_text)
    ams_codes = tuple(sorted({int(tok) for tok in ams_match.group(1).split()})) if ams_match else ()
    if not ams_codes:
        stats["skipped_missing_ams"] += 1
        return None
    proofs = tuple(_ATTR_PROOF_RE.findall(attr_text))
    return (
        idx,
        qualified,
        doc,
        cat_match.group(1),
        bool(_ATTR_QUESTION_RE.search(attr_text)),
        ams_codes,
        proofs,
        cmd_text,
    )


def _render_target_lean(
    rel_path: str,
    qualified: str,
    raw_cmd: str,
    idx: int,
    preamble_by_idx: dict[int, str],
) -> tuple[str, str, str]:
    override = _INLINE_EXPANSIONS.get((rel_path, qualified))
    if override is not None:
        return override
    entrypoint = _make_lean_path(rel_path, qualified)
    parts = ["import Mathlib"]
    open_stack: list[tuple[str, str]] = []
    for p_idx in sorted(preamble_by_idx):
        if p_idx >= idx:
            continue
        piece = preamble_by_idx[p_idx]
        parts.append(piece)
        _, _, p_code = _extract_attr_and_code(piece)
        if mo := _NS_OPEN_RE.match(p_code):
            open_stack.append((mo.group(1), mo.group(2) or ""))
        elif _NS_END_RE.match(p_code) and open_stack:
            open_stack.pop()
    parts.append(_strip_fc_attrs_from_target(raw_cmd))
    for _, ns_name in reversed(open_stack):
        parts.append(f"end {ns_name}" if ns_name else "end")
    return entrypoint, qualified, "\n\n".join(part for part in parts if part.strip()) + "\n"


def _file_skip_reason(text: str) -> str | None:
    if re.search(r"^(?:public\s+)?import\s+FormalConjectures\.", text, re.M):
        return "skipped_cross_fc_import"
    if re.search(r"^(?:public\s+)?import\s+FormalConjecturesForMathlib\.", text, re.M):
        return "skipped_explicit_fcm_import"
    if any(
        "sorry" in m.group(0)
        for m in re.finditer(r"def\s+[A-Za-z0-9_.'«»]*\.answer[^\n]*(?:\n[^\n]*){0,4}", text)
    ):
        return "skipped_answer_sorry_file"
    return None


def _has_code_sorry(raw_code: str) -> bool:
    code = re.sub(r"/--?[\s\S]*?-/", "", raw_code)
    code = re.sub(r"--.*", "", code)
    return bool(re.search(r"\bsorry\b", code))


def _collect_preamble(commands: list[_Command], target_indices: set[int]) -> dict[int, str]:
    preamble_by_idx: dict[int, str] = {}
    for idx, cmd in enumerate(commands):
        if idx in target_indices:
            continue
        _, _, raw_code = _extract_attr_and_code(cmd.text)
        decl_match = _DECL_HEAD_RE.match(_strip_leading_set_options(raw_code))
        if decl_match and decl_match.group(1) == "example":
            continue
        if decl_match and decl_match.group(1) in {"theorem", "lemma"} and _has_code_sorry(raw_code):
            continue
        if cleaned := _clean_preamble_cmd(cmd.text):
            preamble_by_idx[idx] = cleaned
    return preamble_by_idx


def _invalid_decl_name(decl_name: str) -> bool:
    return any(
        seg in {"_", "_root_"} or _VALID_DECL_SEG_RE.fullmatch(seg) is None
        for seg in decl_name.split(".")
    )


def _process_file(
    path: Path,
    fc_root: Path,
    stats: Counter[str],
) -> list[_DeclRecord]:
    rel_path = path.relative_to(fc_root).as_posix()
    text = path.read_text(encoding="utf-8")
    if (reason := _file_skip_reason(text)) is not None:
        stats[reason] += 1
        return []

    module_title, module_refs = _parse_module_doc(text)
    commands = _split_lean_commands(text)
    ns_stack: list[tuple[str, str]] = []
    targets = [
        entry
        for idx, cmd in enumerate(commands)
        if (entry := _extract_target_entry(idx, cmd.text, ns_stack, stats)) is not None
    ]
    if not targets:
        return []

    preamble_by_idx = _collect_preamble(commands, {t[0] for t in targets})
    stem_id = ".".join(Path(rel_path).with_suffix("").parts[1:])
    bucket = _bucket_for_rel(rel_path)
    records: list[_DeclRecord] = []
    for idx, qualified, doc, category, is_q, ams_codes, proofs, raw_cmd in targets:
        entrypoint, decl_name, content = _render_target_lean(
            rel_path, qualified, raw_cmd, idx, preamble_by_idx
        )
        if len(content.encode("utf-8")) > MAX_SEED_FILES_TOTAL_BYTES:
            stats["skipped_oversize_lean"] += 1
            continue
        if _invalid_decl_name(decl_name):
            stats["skipped_invalid_decl_name"] += 1
            continue
        records.append(
            _DeclRecord(
                logical_id=LogicalId(f"fc:{stem_id}:{qualified}"),
                category=category,
                is_question=is_q,
                ams_codes=ams_codes,
                formal_proofs=proofs,
                doc=doc,
                qualified_name=qualified,
                rel_path=rel_path,
                lean_entrypoint=entrypoint,
                lean_declaration=decl_name,
                lean_content=content,
                module_title=module_title,
                module_refs=module_refs,
                bucket=bucket,
            )
        )
        stats[f"included:{bucket}"] += 1
    return records


def _write_pack(
    pack_dir: Path,
    manifest: SeedManifest,
    nodes: list[SeedNode],
    edges: list[SeedEdge],
    license_text: str,
    notice_text: str,
) -> None:
    pack_dir.mkdir(parents=True, exist_ok=True)
    (pack_dir / "manifest.json").write_text(
        json.dumps(manifest.model_dump(mode="json"), indent=2) + "\n",
        encoding="utf-8",
    )
    (pack_dir / "LICENSE").write_text(license_text, encoding="utf-8")
    (pack_dir / "NOTICE").write_text(notice_text, encoding="utf-8")
    sorted_nodes = sorted(nodes, key=lambda n: n.logical_id)
    sorted_edges = sorted(edges, key=lambda e: (e.from_id, e.to_id, e.kind))
    (pack_dir / "nodes.jsonl").write_text(
        "".join(
            json.dumps(n.model_dump(mode="json"), ensure_ascii=False) + "\n" for n in sorted_nodes
        ),
        encoding="utf-8",
    )
    (pack_dir / "edges.jsonl").write_text(
        "".join(
            json.dumps(e.model_dump(mode="json"), ensure_ascii=False) + "\n" for e in sorted_edges
        ),
        encoding="utf-8",
    )


def _git_head_sha(repo: Path) -> str:
    return subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()


def build_packs(fc_repo: Path, packs_root: Path, retrieved_at: str) -> Counter[str]:
    commit_sha = _git_head_sha(fc_repo)
    stats: Counter[str] = Counter()
    by_bucket: dict[str, list[_DeclRecord]] = {
        "formal-conjectures": [],
        "formal-conjectures-cc-by-sa": [],
        "formal-conjectures-arxiv": [],
    }
    sibling_counts: Counter[str] = Counter()
    all_records: list[_DeclRecord] = []
    for lean_file in sorted((fc_repo / "FormalConjectures").rglob("*.lean")):
        recs = _process_file(lean_file, fc_repo, stats)
        all_records.extend(recs)
        sibling_counts[lean_file.relative_to(fc_repo).as_posix()] += len(recs)

    seen_ids: set[LogicalId] = set()
    used_entrypoints: set[str] = set()
    for rec in all_records:
        if rec.logical_id in seen_ids:
            stats["skipped_duplicate_id"] += 1
            continue
        seen_ids.add(rec.logical_id)
        if rec.lean_entrypoint.casefold() in used_entrypoints:
            new_ep = _make_lean_path(rec.rel_path, rec.qualified_name, disambiguate=True)
            rec = replace(rec, lean_entrypoint=new_ep)
        used_entrypoints.add(rec.lean_entrypoint.casefold())
        by_bucket[rec.bucket].append(rec)

    source = SeedSource(repo_url=FC_REPO_URL, commit_sha=commit_sha, retrieved_at=retrieved_at)
    map_names = {
        "formal-conjectures": "map-fc-msc2020-l1",
        "formal-conjectures-cc-by-sa": "map-fc-sa-msc2020-l1",
        "formal-conjectures-arxiv": "map-fc-arxiv-msc2020-l1",
    }
    for bucket, recs in by_bucket.items():
        license_label = _license_for_bucket(bucket)
        nodes: list[SeedNode] = []
        edges: list[SeedEdge] = []
        for rec in recs:
            # Strip commit_sha from body so manifest-only bumps don't churn unchanged rows.
            body = _format_body(rec, commit_sha, license_label).replace(
                f"/blob/{commit_sha}/", "/blob/main/"
            )
            nodes.append(
                SeedNode(
                    logical_id=rec.logical_id,
                    title=_human_title(
                        rec.qualified_name, rec.module_title, sibling_counts[rec.rel_path]
                    ),
                    body=body,
                    kind="claim",
                    files=(SeedSourceFile(path=rec.lean_entrypoint, content=rec.lean_content),),
                    lean=SeedLeanSpec(
                        toolchain=DEFAULT_TOOLCHAIN,
                        role="statement",
                        entrypoint=rec.lean_entrypoint,
                        declaration=rec.lean_declaration,
                        dependencies=(),
                    ),
                )
            )
            for code in rec.ams_codes:
                edges.append(
                    SeedEdge(
                        from_id=rec.logical_id,
                        to_id=LogicalId(f"msc2020:{code:02d}-XX"),
                        kind="about",
                    )
                )

        lic_text, notice_text = _LICENSE_TEXTS[bucket]
        _write_pack(
            packs_root / bucket,
            SeedManifest(
                schema_version=1,
                pack_id=bucket,
                license=license_label,
                depends_on=(),
                source=source,
            ),
            nodes,
            [],
            lic_text,
            notice_text,
        )
        map_id = map_names[bucket]
        _write_pack(
            packs_root / map_id,
            SeedManifest(
                schema_version=1,
                pack_id=map_id,
                license=license_label,
                depends_on=(bucket, "msc2020-l1"),
                source=source,
            ),
            [],
            edges,
            lic_text,
            f"MSC2020 L1 mapping pack ({map_id})\n\n"
            f"Derived deterministically from @[AMS NN] attributes in {bucket}.\n"
            "Depends on msc2020-l1 (CC-BY-NC-SA-4.0).\n",
        )
    return stats


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--fc-repo", type=Path, required=True, help="Local formal-conjectures checkout"
    )
    parser.add_argument(
        "--packs-root",
        type=Path,
        default=Path(__file__).resolve().parent / "packs",
        help="Destination seed/packs directory",
    )
    parser.add_argument(
        "--retrieved-at",
        default=datetime.now(UTC).date().isoformat(),
        help="ISO-8601 retrieval date (YYYY-MM-DD)",
    )
    args = parser.parse_args()
    stats = build_packs(args.fc_repo, args.packs_root, args.retrieved_at)
    for key, value in sorted(stats.items()):
        print(f"{key}: {value}")


if __name__ == "__main__":
    main()
