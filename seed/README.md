# Seed Packs

This directory will hold opt-in, versioned seed packs for bootstrapping a fresh
or existing Discovery Net knowledge graph (see Issue #71).

## Conventions

- **No default pack.** Leaving seeding unset starts an empty graph; packs are
  explicit opt-in choices (for example `arxiv-math`, `msc2020-l1`, `msc2020-l2`,
  or `msc2020-l3`).
- **Composable deltas.** Layered packs declare `depends_on` in their manifest
  instead of duplicating ancestor records (for example `msc2020-l2` depends on
  `msc2020-l1`, and `msc2020-l3` depends on `msc2020-l2`).
- **Per-pack license isolation.** Code in this repository is Apache-2.0. Any
  pack whose upstream taxonomy carries a different license (such as MSC2020
  under **CC BY-NC-SA 4.0**, Mathematical Reviews/AMS and zbMATH) lives in its
  own pack directory with its own `LICENSE` and `NOTICE` file, explicitly
  excluded from the repository's Apache-2.0 grant.
- **Excluded from Python distributions.** `/seed` is excluded from `sdist`
  builds in `pyproject.toml`, and `src/discovery_net/seeding` remains excluded
  from wheel/sdist builds until the loader and CLI land.
- **Demo fixture separation.** `src/discovery_net/inspector/seed.py` is strictly
  the inspector's `--demo` fixture and is unrelated to packs placed here.

No taxonomy data or loader CLI is included yet; the draft models and `SeedTarget`
protocol live in `src/discovery_net/seeding/`.
