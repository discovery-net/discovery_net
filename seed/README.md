# Seed Packs

Opt-in, versioned taxonomy, statement, and mapping seed packs for bootstrapping
a fresh or existing Discovery Net knowledge graph (Issue #71).

## Available packs (no default)

Leaving seeding unset starts an empty graph. Choose packs explicitly:

| Pack | License | Nodes | Edges | `depends_on` |
|---|---|---:|---:|---|
| `arxiv-math` | `CC0-1.0` | 32 | 0 | `[]` |
| `msc2020-l1` | `CC-BY-NC-SA-4.0` | 63 | 0 | `[]` |
| `msc2020-l2` | `CC-BY-NC-SA-4.0` | 534 | 534 | `["msc2020-l1"]` |
| `msc2020-l3` | `CC-BY-NC-SA-4.0` | 5,503 | 5,503 | `["msc2020-l2"]` |
| `formal-conjectures` | `Apache-2.0 AND CC-BY-4.0` | 1,844 | 0 | `[]` |
| `formal-conjectures-cc-by-sa` | `Apache-2.0 AND CC-BY-SA-4.0` | 938 | 0 | `[]` |
| `formal-conjectures-arxiv` | `Apache-2.0 AND CC-BY-4.0` | 2 | 0 | `[]` |
| `map-fc-msc2020-l1` | `Apache-2.0 AND CC-BY-4.0` | 0 | 2,366 | `["formal-conjectures", "msc2020-l1"]` |
| `map-fc-sa-msc2020-l1` | `Apache-2.0 AND CC-BY-SA-4.0` | 0 | 1,121 | `["formal-conjectures-cc-by-sa", "msc2020-l1"]` |
| `map-fc-arxiv-msc2020-l1` | `Apache-2.0 AND CC-BY-4.0` | 0 | 2 | `["formal-conjectures-arxiv", "msc2020-l1"]` |

*(Formal Conjectures packs are extracted from `google-deepmind/formal-conjectures`
commit `3858303ed9cd3f4860976abdb24055fbfd8fadd3`, retrieved `2026-12-21`.)*

## Title and body encoding

- **Taxonomy titles** are plain human-readable names without classification
  prefixes (e.g. `Graph theory`, `Combinatorics`, `K-theory`). Inline TeX in
  MSC2020 titles is converted to Unicode, and all 534 MSC2020 `NNA99` catch-all
  nodes add ` (other)`.
- **Taxonomy bodies** avoid repeating graph edges (`Parent`), implied hierarchy
  (`Level`), or redundant `Seed ID:` footers:
  - **MSC2020:** starts with `MSC2020 classification <code>.`, adds
    `**Formal title:** \(...\)` when the source label contains TeX math, adds
    optional `### Scope exclusions` / `### See mainly` / `### See also` /
    `### Classification notes`, and ends with
    `Source: MSC2020 (Mathematical Reviews / AMS & zbMATH), CC BY-NC-SA 4.0.`
  - **arXiv:** starts with the verbatim scope description, adds optional
    `**Cross-archive alias:**`, and ends with
    ``Source: arXiv Category Taxonomy (`math.XX`), CC0 1.0.``
- **Statement nodes** (`kind: "claim"`) embed inline `files: [{path, content}]`
  and a `SeedLeanSpec` (`role: "statement"`, `toolchain: "leanprover/lean4:v4.36.0"`).
  Normative Lean code lives exclusively in `files`. Titles convert inline TeX
  to plain Unicode (matching MSC2020) and drop generic plural/redundant suffixes;
  `body` starts with `**Formal title:**` when the upstream heading had TeX or
  backticks, normalizes quoted OEIS attributions into Markdown blockquotes,
  includes preceding context docstrings when prose references them, adds a
  formalized-negation callout on negated disproofs, and ends with
  `### References`, `### Provenance` (pinned commit link, labeled external
  proof links, and upstream declaration), and a trailing
  `Seed ID: <logical_id>` line used for signer-scoped idempotency matching.
- **Inline vs. imported statements:** concise statements may expand the full
  proposition inline (e.g. `RiemannHypothesis` writes out `∀ (s : ℂ), ...`
  explicitly while importing `Mathlib.NumberTheory.LSeries.RiemannZeta` for `ℂ`
  and `riemannZeta`), whereas long statements keep their imported definitions.

## License isolation

Code in this repository is Apache-2.0. Individual seed packs carry isolated
`LICENSE` and `NOTICE` files:

- `seed/packs/msc2020-*/`: **CC BY-NC-SA 4.0** (excluded from Apache-2.0).
- `seed/packs/formal-conjectures/`: **Apache-2.0 AND CC-BY-4.0** (excludes
  `Wikipedia/`, `Mathoverflow/`, `OEIS/`, and `Arxiv/`).
- `seed/packs/formal-conjectures-cc-by-sa/`: **Apache-2.0 AND CC-BY-SA-4.0**
  (`Wikipedia/`, `Mathoverflow/`, `OEIS/`, including `CollatzConjecture`).
- `seed/packs/formal-conjectures-arxiv/`: **Apache-2.0 AND CC-BY-4.0**
  (`Arxiv/`; individual cited papers retain per-paper URL licenses).
- `seed/packs/map-*-msc2020-l1/`: edge-only `about` mapping packs derived
  deterministically from `@[AMS NN]` attributes. Because `msc2020-l1` is
  `CC-BY-NC-SA-4.0`, isolating mappings prevents statement packs from depending
  on `CC-BY-NC-SA-4.0`. No `arxiv-math` mapping pack is fabricated because
  upstream carries no official `math.XX` taxonomy tags.

`/seed` is excluded from `sdist` builds in `pyproject.toml`, while the
protocol-agnostic `discovery_net.seeding` library ships in the package to power
`discovery-net seed` and `discovery-net init`. `src/discovery_net/inspector/seed.py`
is strictly the inspector's `--demo` fixture and is unrelated to packs in this
directory.

## Formal Conjectures verification note

- Upstream `google-deepmind/formal-conjectures` targets `leanprover/lean4:v4.35.0`
  and `FormalConjecturesUtil` (which re-exports `Mathlib` and
  `FormalConjecturesForMathlib`). The builder strips FC-only linters/attributes,
  replaces `public import FormalConjecturesUtil` with `import Mathlib` (or a
  curated narrower module such as `Mathlib.NumberTheory.LSeries.RiemannZeta`),
  and drops sibling `theorem`/`lemma` declarations so no unrelated `sorry`s leak
  into a `claim` artifact.
- Files with cross-FC imports (83), `sorry`-bearing `def *.answer` stubs (193),
  non-theorem `research` declarations (6), French-quoted/invalid Lean
  declaration names (280, mostly `Arxiv/«NNNN.NNNNN»` namespaces), or duplicate
  logical IDs (6) are skipped cleanly and counted in builder output.
- **Verified `v4.36.0` subset:** All 2,784 committed statements passed
  elaboration against `leanprover/lean4:v4.36.0` + pinned Mathlib `v4.36.0`
  (`fc4f59e577feb1a4956671bc04ac18aaaf8cd842`) with `autoImplicit=false` and
  `relaxedAutoImplicit=false`, confirmed their declared constant exists, and
  passed a soundness filter rejecting `decide +kernel`, `native_decide`,
  `Lean.ofReduceBool`, `Lean.trustCompiler`, `unsafe`, `partial`, `opaque`,
  `axiom`, and extra `sorry`s (1,693 compile errors — mostly implicit
  `FormalConjecturesForMathlib` helpers — 64 `missing_decl`, 26 `decide +kernel`
  skipped, and 149 dropped by the soundness/extra-`sorry` filter).
- Run `discovery-net verify --lean-binary <v4.36.0-lean> --mathlib-root ./mathlib4`
  for full per-artifact OS-sandboxed kernel replay (`RiemannHypothesis`,
  `CollatzConjecture`, `lagarias_criterion`, and `twin_primes` spot-checked
  live as `well_formed`, plus wrong proof vs `RiemannHypothesis` as `failed`).

## Citations

- MSC2020: Mathematical Reviews / AMS & zbMATH, CC BY-NC-SA 4.0.
- arXiv Category Taxonomy: `https://arxiv.org/category_taxonomy`, CC0 1.0.
- Formal Conjectures: The Formal Conjectures Authors (2025),
  `https://github.com/google-deepmind/formal-conjectures`; Firsching et al.
  (2026), `https://arxiv.org/abs/2605.13171v1`.

## Rebuilding

```sh
PYTHONPATH=src python seed/build_packs.py --msc-csv /path/to/MSC_2020.csv
PYTHONPATH=src python seed/build_statements.py \
  --fc-repo /path/to/formal-conjectures \
  --retrieved-at 2026-12-21
```
