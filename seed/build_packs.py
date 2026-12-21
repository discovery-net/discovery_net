"""Build versioned, reproducible taxonomy seed packs under ``seed/packs/``.

Generates:
- ``arxiv-math`` (CC0 1.0): 32 official arXiv ``math.*`` categories (verbatim
  descriptions from ``https://arxiv.org/category_taxonomy`` with cross-archive aliases).
- ``msc2020-l1`` (CC BY-NC-SA 4.0): 63 ``NN-XX`` top-level areas.
- ``msc2020-l2`` (CC BY-NC-SA 4.0): 534 ``NNAxx`` subareas (depends on ``msc2020-l1``).
- ``msc2020-l3`` (CC BY-NC-SA 4.0): 5,503 ``NNANN`` leaf areas (depends on ``msc2020-l2``).

Usage:
    python seed/build_packs.py --msc-csv /path/to/MSC_2020.csv
"""

import argparse
import csv
import html
import io
import re
import urllib.request
from pathlib import Path

from discovery_net.seeding import LogicalId, SeedEdge, SeedManifest, SeedNode, SeedPack

_ARXIV_URL = "https://arxiv.org/category_taxonomy"
_MSC_CODE_RE = re.compile(r"\b\d{2}(?:-XX|[A-Z]xx|[A-Z]\d{2})\b")
_CURLY_RE = re.compile(r"\\\{(.*?)(?:\\\}|$)")
_BRACKET_RE = re.compile(r"\[([^\]]+)\]")
_INLINE_MATH_RE = re.compile(r"\\\((.*?)\\\)")
_ARXIV_BLOCK_RE = re.compile(
    r"<h4[^>]*>\s*([a-z-]+\.?[A-Za-z-]*)\s*<span>\(([^)]+)\)</span>\s*</h4>"
    r"\s*</div>\s*<div[^>]*>\s*<p>(.*?)</p>",
    re.S,
)
_ALIAS_LINE_RE = re.compile(r"^([a-z-]+\.?[A-Za-z-]+) is an alias for ([a-z-]+\.?[A-Za-z-]+)\.\s*")
_CODE_LIST_RE = re.compile(r"^(?:\d{2}(?:-XX|[A-Z]xx|[A-Z]\d{2})(?:\s*,\s*)?)+$")

_TEX_REPLACEMENTS = (
    (r"\mathbb{C}", "\u2102"),
    (r"\mathbb{N}", "\u2115"),
    (r"\mathbb{Q}", "\u211a"),
    (r"\mathbb{R}", "\u211d"),
    (r"\mathbb{Z}", "\u2124"),
    (r"\Gamma", "Γ"),
    (r"\Omega", "Ω"),
    (r"\chi", "χ"),
    (r"\delta", "δ"),
    (r"\dots", "…"),
    (r"\gamma", "\u03b3"),
    (r"\varepsilon", "ε"),
    (r"\phi", "φ"),
    (r"\pi", "π"),
    (r"\sigma", "\u03c3"),
    (r"\zeta", "ζ"),
    (r"\ge", "≥"),
    (r"\leq", "≤"),
    (r"\ne", "≠"),
    (r"\infty", "∞"),
    (r"\partial", "∂"),
    (r"\subset", "⊂"),
)

_CC0_LICENSE = """CC0 1.0 Universal (Public Domain Dedication)

Descriptive metadata from the arXiv Category Taxonomy is made available by arXiv
under CC0 1.0 Universal:
https://creativecommons.org/publicdomain/zero/1.0/
"""

_ARXIV_NOTICE = """arXiv Category Taxonomy
Source: https://arxiv.org/category_taxonomy
License: CC0 1.0 Universal (https://info.arxiv.org/help/api/tou.html)
"""

_MSC_LICENSE = """Creative Commons Attribution-NonCommercial-ShareAlike 4.0 International
(CC BY-NC-SA 4.0)

This seed pack directory is EXCLUDED from the repository's Apache-2.0 license.
It is derived from the Mathematics Subject Classification 2020 (MSC2020) and is
distributed under CC BY-NC-SA 4.0:
https://creativecommons.org/licenses/by-nc-sa/4.0/
"""

_MSC_NOTICE = """Mathematics Subject Classification 2020 (MSC2020)
Source: https://msc2020.org/MSC_2020.csv
Publishers: Mathematical Reviews (American Mathematical Society) and zbMATH
License: CC BY-NC-SA 4.0 (https://creativecommons.org/licenses/by-nc-sa/4.0/)

Changes from the source CSV:
- Decoded from Windows-1252 to UTF-8.
- Converted inline TeX in titles to plain Unicode and disambiguated NNA99 catch-all
  titles with " (other)".
- Formatted classification metadata and parsed {For ..., see ...} / [...] directives
  as Markdown bullet lists with expanded MSC code labels from the same table.
- Added "Seed ID:" footer lines.
- Excluded the 503 NN-NN publication-form classes (not mathematical areas).
"""


def _parent_msc_code(code: str) -> str | None:
    if re.fullmatch(r"\d{2}-XX", code):
        return None
    if re.fullmatch(r"\d{2}[A-Z]xx", code):
        return f"{code[:2]}-XX"
    if re.fullmatch(r"\d{2}[A-Z]\d{2}", code):
        return f"{code[:3]}xx"
    raise ValueError(f"Unrecognized MSC code: {code!r}")


def _msc_level_label(code: str) -> str:
    if re.fullmatch(r"\d{2}-XX", code):
        return "Top-level area (MSC2020 level 1)"
    if re.fullmatch(r"\d{2}[A-Z]xx", code):
        return "Subarea (MSC2020 level 2)"
    return "Subject (MSC2020 level 3)"


def _plain_math(text: str) -> str:
    def render_inner(match: re.Match[str]) -> str:
        inner = match.group(1)
        inner = re.sub(r"\\(?:mbox|mathrm|mathcal|mathbb)\{([^{}]+)\}", r"\1", inner)
        inner = re.sub(r"\\overline\{([^{}]+)\}", "\\1\u0304", inner)
        inner = re.sub(r"\\overline\s*(\\[a-zA-Z]+)", "\\1\u0304", inner)
        inner = inner.replace("^*", "*")
        for src, dst in _TEX_REPLACEMENTS:
            inner = inner.replace(src, dst)
        return re.sub(r"\s+", " ", inner.replace("{", "").replace("}", "")).strip()

    return _INLINE_MATH_RE.sub(render_inner, text)


def _msc_title(code: str, text: str) -> str:
    clean = _plain_math(text)
    if re.fullmatch(r"\d{2}[A-Z]99", code):
        return f"{clean} (other)"
    return clean


def _format_ref_bullets(items: list[str], labels: dict[str, str], *, self_code: str) -> list[str]:
    bullets: list[str] = []
    for item in items:
        if _CODE_LIST_RE.fullmatch(item):
            for ref in _MSC_CODE_RE.findall(item):
                if ref != self_code and ref in labels:
                    bullets.append(f"- `{ref}` — {labels[ref]}")
                else:
                    bullets.append(f"- `{ref}`")
        else:
            expanded = _MSC_CODE_RE.sub(
                lambda m: (
                    f"`{m.group(0)}` ({labels[m.group(0)]})"
                    if m.group(0) != self_code and m.group(0) in labels
                    else f"`{m.group(0)}`"
                ),
                item,
            )
            bullets.append(f"- {expanded}")
    return bullets


def _parse_directives(description: str) -> tuple[str, dict[str, list[str]]]:
    directives: dict[str, list[str]] = {
        "Scope exclusions": [],
        "See mainly": [],
        "See also": [],
        "Classification notes": [],
    }

    def take_curly(match: re.Match[str]) -> str:
        directives["Scope exclusions"].append(match.group(1).strip())
        return ""

    def take_bracket(match: re.Match[str]) -> str:
        text = match.group(1).strip()
        if text.startswith("See mainly "):
            directives["See mainly"].append(text.removeprefix("See mainly ").strip())
        elif text.startswith("See also "):
            directives["See also"].append(text.removeprefix("See also ").strip())
        else:
            directives["Classification notes"].append(text)
        return ""

    stripped = _CURLY_RE.sub(take_curly, description)
    stripped = _BRACKET_RE.sub(take_bracket, stripped)
    return re.sub(r"\s+", " ", stripped).strip(), directives


def _msc_lead_prose(code: str, prose: str, title: str, labels: dict[str, str]) -> str:
    parent = _parent_msc_code(code)
    if re.fullmatch(r"\d{2}[A-Z]99", code) and parent is not None:
        return f"None of the above, but in section {parent} ({_plain_math(labels[parent])})."
    plain_prose = _plain_math(prose)
    if plain_prose != title:
        return plain_prose
    if parent is None:
        return f"Top-level section {code} of the Mathematics Subject Classification (MSC2020)."
    return f"Classification {code} in {parent} ({_plain_math(labels[parent])}) of MSC2020."


def _format_msc_body(
    code: str,
    title: str,
    description: str,
    labels: dict[str, str],
    plain_labels: dict[str, str],
) -> str:
    prose, directives = _parse_directives(description)
    parent = _parent_msc_code(code)
    meta = [
        f"- **Classification:** `{code}`",
        f"- **Level:** {_msc_level_label(code)}",
    ]
    if parent is not None:
        meta.append(f"- **Parent:** `{parent}` — {plain_labels[parent]}")
    meta.extend(
        (
            "- **Dataset:** MSC2020 (Mathematical Reviews / AMS & zbMATH)",
            "- **License:** CC BY-NC-SA 4.0",
        )
    )
    sections = [_msc_lead_prose(code, prose, title, labels)]
    if "\\(" in prose:
        meta.insert(0, f"- **Formal title:** {prose}")
    sections.append("\n".join(meta))
    for heading, items in directives.items():
        if items:
            bullets = _format_ref_bullets(items, plain_labels, self_code=code)
            sections.append(f"### {heading}\n\n" + "\n".join(bullets))
    sections.append(f"Seed ID: msc2020:{code}")
    return "\n\n".join(sections)


def _build_msc_layer(
    pack_id: str,
    pattern: str,
    depends_on: tuple[str, ...],
    rows: list[dict[str, str]],
    labels: dict[str, str],
    plain_labels: dict[str, str],
) -> SeedPack:
    selected = sorted(
        (row for row in rows if re.fullmatch(pattern, row["code"])), key=lambda r: r["code"]
    )
    nodes: list[SeedNode] = []
    edges: list[SeedEdge] = []
    for row in selected:
        code = row["code"]
        title = _msc_title(code, row["text"])
        nodes.append(
            SeedNode(
                logical_id=LogicalId(f"msc2020:{code}"),
                title=title,
                body=_format_msc_body(code, title, row["description"], labels, plain_labels),
            )
        )
        if (parent := _parent_msc_code(code)) is not None:
            edges.append(
                SeedEdge(
                    from_id=LogicalId(f"msc2020:{code}"),
                    to_id=LogicalId(f"msc2020:{parent}"),
                )
            )
    return SeedPack(
        manifest=SeedManifest(
            schema_version=1,
            pack_id=pack_id,
            license="CC-BY-NC-SA-4.0",
            depends_on=depends_on,
        ),
        nodes=tuple(nodes),
        edges=tuple(edges),
    )


def _build_msc_packs(csv_path: Path) -> list[SeedPack]:
    raw = csv_path.read_bytes().decode("cp1252")
    rows = [
        row
        for row in csv.DictReader(io.StringIO(raw), delimiter="\t")
        if not re.fullmatch(r"\d{2}-\d{2}", row["code"])
    ]
    labels = {row["code"]: row["text"] for row in rows}
    plain_labels = {code: _plain_math(text) for code, text in labels.items()}
    return [
        _build_msc_layer("msc2020-l1", r"\d{2}-XX", (), rows, labels, plain_labels),
        _build_msc_layer(
            "msc2020-l2", r"\d{2}[A-Z]xx", ("msc2020-l1",), rows, labels, plain_labels
        ),
        _build_msc_layer(
            "msc2020-l3", r"\d{2}[A-Z]\d{2}", ("msc2020-l2",), rows, labels, plain_labels
        ),
    ]


def _fetch_arxiv_pack() -> SeedPack:
    request = urllib.request.Request(
        _ARXIV_URL, headers={"User-Agent": "discovery-net-seed-builder/1.0"}
    )
    page = urllib.request.urlopen(request, timeout=30).read().decode("utf-8")
    aliases: dict[str, set[str]] = {}
    math_rows: list[tuple[str, str, str]] = []
    for code, name, desc in _ARXIV_BLOCK_RE.findall(page):
        clean_name = html.unescape(name).strip()
        clean_desc = re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", "", desc))).strip()
        if match := _ALIAS_LINE_RE.match(clean_desc):
            src, dst = match.group(1), match.group(2)
            aliases.setdefault(src, set()).add(dst)
            aliases.setdefault(dst, set()).add(src)
            clean_desc = clean_desc[match.end() :].strip()
        if code.startswith("math."):
            math_rows.append((code, clean_name, clean_desc))

    nodes: list[SeedNode] = []
    for code, name, desc in sorted(math_rows):
        lead = desc if desc.endswith(".") else f"{desc}."
        meta = [f"- **Classification:** `{code}`"]
        if alias_list := sorted(aliases.get(code, ())):
            meta.append(
                f"- **Cross-archive alias:** {', '.join(f'`{alias}`' for alias in alias_list)}"
            )
        meta.extend(
            (
                "- **Dataset:** arXiv Category Taxonomy",
                "- **License:** CC0 1.0",
            )
        )
        nodes.append(
            SeedNode(
                logical_id=LogicalId(f"arxiv:{code}"),
                title=name,
                body="\n\n".join((lead, "\n".join(meta), f"Seed ID: arxiv:{code}")),
            )
        )
    return SeedPack(
        manifest=SeedManifest(
            schema_version=1,
            pack_id="arxiv-math",
            license="CC0-1.0",
        ),
        nodes=tuple(nodes),
        edges=(),
    )


def _write_pack(packs_root: Path, pack: SeedPack, *, license_text: str, notice_text: str) -> None:
    target = packs_root / pack.manifest.pack_id
    target.mkdir(parents=True, exist_ok=True)
    (target / "LICENSE").write_text(license_text, encoding="utf-8")
    (target / "NOTICE").write_text(notice_text, encoding="utf-8")
    (target / "manifest.json").write_text(
        pack.manifest.model_dump_json(indent=2) + "\n", encoding="utf-8"
    )
    (target / "nodes.jsonl").write_text(
        "".join(node.model_dump_json() + "\n" for node in pack.nodes), encoding="utf-8"
    )
    (target / "edges.jsonl").write_text(
        "".join(edge.model_dump_json() + "\n" for edge in pack.edges), encoding="utf-8"
    )


def main() -> None:
    """Build selected seed packs into ``--output`` (default ``seed/packs``)."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--msc-csv", type=Path, help="Path to official MSC_2020.csv (cp1252 TSV)")
    parser.add_argument("--skip-arxiv", action="store_true", help="Do not fetch arXiv taxonomy")
    parser.add_argument(
        "--output",
        type=Path,
        default=Path(__file__).resolve().parent / "packs",
    )
    args = parser.parse_args()
    if not args.skip_arxiv:
        arxiv_pack = _fetch_arxiv_pack()
        _write_pack(args.output, arxiv_pack, license_text=_CC0_LICENSE, notice_text=_ARXIV_NOTICE)
        print(f"wrote {arxiv_pack.manifest.pack_id}: {len(arxiv_pack.nodes)} nodes")
    if args.msc_csv is not None:
        for pack in _build_msc_packs(args.msc_csv):
            _write_pack(args.output, pack, license_text=_MSC_LICENSE, notice_text=_MSC_NOTICE)
            print(
                f"wrote {pack.manifest.pack_id}: {len(pack.nodes)} nodes, {len(pack.edges)} edges"
            )


if __name__ == "__main__":
    main()
