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
- **Bodies** avoid repeating graph edges (`Parent`), implied hierarchy (`Level`),
  or redundant `Seed ID:` footers:
  - **MSC2020:** starts with `MSC2020 classification <code>.` (or the catch-all
    note on `NNA99`), adds `**Formal title:** \(...\)` only when the source label
    contains TeX math, adds `### Scope exclusions` / `### See mainly` /
    `### See also` / `### Classification notes` bullet lists only when present,
    and ends with `Source: MSC2020 (Mathematical Reviews / AMS & zbMATH), CC BY-NC-SA 4.0.`
  - **arXiv:** starts with the verbatim scope description, adds
    `**Cross-archive alias:**` only when official, and ends with
    ``Source: arXiv Category Taxonomy (`math.XX`), CC0 1.0.``
- **Idempotency key:** loaders match existing `mathematical_area` nodes directly
  from the embedded classification identifier (no separate `Seed ID:` line).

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
