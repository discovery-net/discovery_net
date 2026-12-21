# Seed Packs

Opt-in, versioned taxonomy seed packs for bootstrapping a fresh or existing
Discovery Net knowledge graph (Issue #71).

## Available packs (no default)

Leaving seeding unset starts an empty graph. Choose packs explicitly:

| Pack | License | Nodes | Edges | `depends_on` |
|---|---|---:|---:|---|
| `arxiv-math` | CC0 1.0 | 32 | 0 | `[]` |
| `msc2020-l1` | CC BY-NC-SA 4.0 | 63 | 0 | `[]` |
| `msc2020-l2` | CC BY-NC-SA 4.0 | 534 | 534 | `["msc2020-l1"]` |
| `msc2020-l3` | CC BY-NC-SA 4.0 | 5,503 | 5,503 | `["msc2020-l2"]` |

## Title and body encoding

- **Titles** are plain human-readable names without classification prefixes
  (e.g. `Graph theory`, `Combinatorics`, `K-theory`). Inline TeX in MSC2020
  titles is converted to Unicode so headings render cleanly, and all 534
  MSC2020 `NNA99` catch-all nodes add ` (other)` (e.g. `Graph theory (other)`).
- **Bodies** start with plain prose (compatible with the Inspector's Explore
  preview, which renders paragraph 1 without `markdown-it`), followed by a
  Markdown metadata list:
  - `- **Classification:** \`05Cxx\`` (or \`math.NA\`)
  - `- **Level:** ...` and `- **Parent:** ...` (MSC2020)
  - `- **Formal title:** ...` (only when the MSC2020 label contains `\(...\)`,
    preserving KaTeX rendering in the body)
  - `- **Cross-archive alias:** ...` (arXiv, when present)
  - `- **Dataset:** ...` and `- **License:** ...`
- **Directive sections** (`### Scope exclusions`, `### See mainly`,
  `### See also`, `### Classification notes`) appear as bullet lists only when
  present in MSC2020, expanding referenced codes to `` `<code>` `` + label.
- **Footer:** an anchored final `Seed ID: <scheme>:<code>` line so idempotent
  loaders can match committed areas without protocol changes.

## License isolation

Code in this repository is Apache-2.0. The `seed/packs/msc2020-*/` directories
are **excluded from the Apache-2.0 grant** and governed by **CC BY-NC-SA 4.0**
(see each directory's `LICENSE` and `NOTICE`; Mathematical Reviews/AMS and
zbMATH). `/seed` is excluded from `sdist` builds in `pyproject.toml`, and
`src/discovery_net/seeding` stays excluded from wheel/sdist builds until the
CLI lands.

`src/discovery_net/inspector/seed.py` is strictly the inspector's `--demo`
fixture and is unrelated to packs in this directory.

## Rebuilding

```sh
PYTHONPATH=src python seed/build_packs.py --msc-csv /path/to/MSC_2020.csv
```
