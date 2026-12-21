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
_ARXIV_BLOCK_RE = re.compile(
    r"<h4[^>]*>\s*([a-z-]+\.?[A-Za-z-]*)\s*<span>\(([^)]+)\)</span>\s*</h4>"
    r"\s*</div>\s*<div[^>]*>\s*<p>(.*?)</p>",
    re.S,
)
_ALIAS_LINE_RE = re.compile(r"^([a-z-]+\.?[A-Za-z-]+) is an alias for ([a-z-]+\.?[A-Za-z-]+)\.\s*")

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
- Prefixed titles with "<code> · " and disambiguated NNA99 catch-all titles with " (other)".
- Parsed {For ..., see ...} and [...] directives into plain Markdown lines and appended
  MSC code labels from the same table.
- Added "Source:" and "Seed ID:" footer lines.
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


def _expand_msc_refs(text: str, labels: dict[str, str], *, self_code: str) -> str:
    def replace(match: re.Match[str]) -> str:
        code = match.group(0)
        if code == self_code or code not in labels:
            return code
        return f"{code} ({labels[code]})"

    return _MSC_CODE_RE.sub(replace, text)


def _format_msc_body(code: str, description: str, labels: dict[str, str]) -> str:
    exclusions: list[str] = []
    see_mainly: list[str] = []
    see_also: list[str] = []
    notes: list[str] = []

    def take_curly(match: re.Match[str]) -> str:
        exclusions.append(match.group(1).strip())
        return ""

    def take_bracket(match: re.Match[str]) -> str:
        text = match.group(1).strip()
        if text.startswith("See mainly "):
            see_mainly.append(text.removeprefix("See mainly ").strip())
        elif text.startswith("See also "):
            see_also.append(text.removeprefix("See also ").strip())
        else:
            notes.append(text)
        return ""

    stripped = _CURLY_RE.sub(take_curly, description)
    stripped = _BRACKET_RE.sub(take_bracket, stripped)
    prose = re.sub(r"\s+", " ", stripped).strip()
    if re.fullmatch(r"\d{2}[A-Z]99", code):
        prose = f"{prose.rstrip('.')} ({code[:3]}xx)."

    paragraphs = [prose]
    directive_lines: list[str] = []
    for label_name, items in (
        ("Scope exclusions", exclusions),
        ("See mainly", see_mainly),
        ("See also", see_also),
        ("Classification notes", notes),
    ):
        if items:
            expanded = "; ".join(_expand_msc_refs(item, labels, self_code=code) for item in items)
            directive_lines.append(f"**{label_name}:** {expanded}")
    if directive_lines:
        paragraphs.append("\n".join(directive_lines))
    paragraphs.append(
        "Source: MSC2020, Mathematical Reviews (AMS) and zbMATH — CC BY-NC-SA 4.0.\n"
        f"Seed ID: msc2020:{code}"
    )
    return "\n\n".join(paragraphs)


def _msc_title(code: str, text: str) -> str:
    if re.fullmatch(r"\d{2}[A-Z]99", code):
        return f"{code} · {text} (other)"
    return f"{code} · {text}"


def _build_msc_packs(csv_path: Path) -> list[SeedPack]:
    raw = csv_path.read_bytes().decode("cp1252")
    rows = [
        row
        for row in csv.DictReader(io.StringIO(raw), delimiter="\t")
        if not re.fullmatch(r"\d{2}-\d{2}", row["code"])
    ]
    labels = {row["code"]: row["text"] for row in rows}
    specs = (
        ("msc2020-l1", r"\d{2}-XX", ()),
        ("msc2020-l2", r"\d{2}[A-Z]xx", ("msc2020-l1",)),
        ("msc2020-l3", r"\d{2}[A-Z]\d{2}", ("msc2020-l2",)),
    )
    packs: list[SeedPack] = []
    for pack_id, pattern, depends_on in specs:
        selected = sorted(
            (row for row in rows if re.fullmatch(pattern, row["code"])), key=lambda r: r["code"]
        )
        nodes = tuple(
            SeedNode(
                logical_id=LogicalId(f"msc2020:{row['code']}"),
                title=_msc_title(row["code"], row["text"]),
                body=_format_msc_body(row["code"], row["description"], labels),
            )
            for row in selected
        )
        edges = tuple(
            SeedEdge(
                from_id=LogicalId(f"msc2020:{row['code']}"),
                to_id=LogicalId(f"msc2020:{parent}"),
            )
            for row in selected
            if (parent := _parent_msc_code(row["code"])) is not None
        )
        packs.append(
            SeedPack(
                manifest=SeedManifest(
                    schema_version=1,
                    pack_id=pack_id,
                    license="CC-BY-NC-SA-4.0",
                    depends_on=depends_on,
                ),
                nodes=nodes,
                edges=edges,
            )
        )
    return packs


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
        paragraphs = [desc]
        alias_list = sorted(aliases.get(code, ()))
        if alias_list:
            paragraphs.append(f"**Cross-archive alias:** {', '.join(alias_list)}")
        paragraphs.append(f"Source: arXiv Category Taxonomy — CC0 1.0.\nSeed ID: arxiv:{code}")
        nodes.append(
            SeedNode(
                logical_id=LogicalId(f"arxiv:{code}"),
                title=f"{code} · {name}",
                body="\n\n".join(paragraphs),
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
