# Changelog

All notable changes to Discovery Net are documented in this file.

## [0.2.0] - 2026-12-12

### Breaking Changes

- **Canonical `Contribution` wire format (`v0.2.0`):** Every encoded `Contribution` payload now always includes fixed canonical JSON keys `body`, `created_at`, `files`, `kind`, `lean`, and `title` (with `"files":[]` and `"lean":null` when unused). Existing `v0.1.0` `Contribution` canonical bytes, Ed25519 signatures, and CIDv1 references are not wire-compatible with `v0.2.0`.
- **CLI JSON artifact output:** `discovery-net query` outputs now include `files` and `lean` on every `Contribution` object.

### Added

- **Immutable inline source files (`SourceFile`):** `Contribution.files` carries canonical, sorted, unique relative POSIX UTF-8 source files (`SourceFile(path, content)`), unifying Lean 4 modules (single- and multi-file) and general source code (Python, Rust, etc.) inside the signed CIDv1 envelope with zero Git, GitHub, or HTTP URL primitives.
- **First-class Lean 4 verification contract (`LeanSpec`, `LeanRole`):** `Contribution.lean` binds `toolchain`, `role` (`context | statement | proof | refutation`), `entrypoint`, `declaration`, `target`, `dependencies`, and `assumptions` directly inside the author's Ed25519 signature.
- **Deterministic consensus validation (`TransactionValidator`):** Enforces canonical source paths, reserved Lean root-module guards (`Init`, `Lean`, `Lake`, `Std`, `DiscoveryVerify`) across all `.lean` files, `LeanSpec` role invariants, referential integrity (`dependencies` → `{context, proof}`, `target`/`assumptions` → `{statement}`), and same-transaction DAG acyclicity without running `lean` on consensus.
- **Anti-spoofing Lean 4 verifier (`discovery_net.verification.LeanVerifier`):**
  - Isolated per-artifact compilation (`-D autoImplicit=false`, read-only upstream `.olean`s, sysroot-first `LEAN_PATH`, wall-clock + OS CPU bounds).
  - Trusted kernel checker using `Lean.readModuleData` + `Environment.replay` (`trustLevel = 0`, `loadExts = false`) so untrusted `@[init]`/`initialize` hooks cannot execute.
  - Direct kernel axiom collection banning `sorryAx` (outside a `statement`'s own proof body), `Lean.ofReduceBool`, `Lean.trustCompiler`, `unsafe`, `opaque`/`partial`, `@[implemented_by]`, `@[extern]`, `@[csimp]`, and undeclared custom axioms.
  - Kernel definitional equality (`Meta.isDefEq` at `TransparencyMode.all`) with bijective universe-level parameter checking for proofs and valid instantiation negation (`T.{l...} → False`) for refutations.
  - Composable assumption-carrying proofs (`A ⊢ B` → `conditional`, then `⊢ A` automatically discharges and unlocks `B` → `verified` along the acyclic CID DAG; verified refutation `⊢ ¬A` fails `B`).
- **CLI support:** Added `--file`, `--lean-*` flags on `discovery-net submit contribution`, and a new `discovery-net verify --ledger-path <sqlite> <artifact_ref>` command.
- **Documentation:** Added `docs/lean-verifiable-payloads.md`.

## [0.1.0] - 2026-12-12

- Initial CometBFT-backed immutable knowledge graph with signed `Contribution` (`kind`, `title`, `body`, `created_at`) and `ContributionRelation` CIDv1 envelopes, local ledger, CLI, GraphQL, and read-only inspector.
