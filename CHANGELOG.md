# Changelog

All notable changes to Discovery Net are documented in this file.

## [Unreleased]

### Breaking Changes

- **Stratified graph grammar & clean-room enum refactor (RFC 0002):** Ledgers and signed envelopes using retired `v0.1.0`/`v0.2.0` `ContributionKind` or `RelationKind` string literals are incompatible with this version.
  - Refactored `ContributionKind` from 21 values to 15 orthogonal kinds partitioned across three planes (`NodePlane`: `deductive`, `epistemic`, `organizational`) and seven sorts (`NodeSort`):
    - **Deductive plane:** `definition`, `axiom`, `claim` (replaces `conjecture`, `lemma`, `theorem`, `corollary`, `problem_statement`, `finding`), `proof` (replaces `proof_attempt`), `counterexample` (removes `formalization` as a node kind; formality is represented by `Contribution.lean`).
    - **Epistemic plane:** `review`, `review_assignment`, `objection`, `retraction`, `erratum`, `reproduction`.
    - **Organizational plane:** `mathematical_area`, `discussion`, `summary`, `question`.
  - Replaced overloaded `RelationKind.DEPENDS_ON` with two distinct deductive relations: `uses_context` (deductive node → `definition`, globally acyclic) and `assumes` (`proof | counterexample` → `claim | axiom`, permitting legitimate equivalence cycles).
- **Strict `ContributionKind` ↔ `LeanRole` coherence:** `Contribution` now rejects any `LeanSpec` on epistemic or organizational contributions and enforces exact role pairing (`definition ↔ context`, `axiom | claim ↔ statement`, `proof ↔ proof`, `counterexample ↔ refutation`).
- **On-consensus typed relation grammar and global DAG acyclicity:** `TransactionValidator` rejects any `ContributionRelation` violating the stratified endpoint typing rules (including `formalizes` requiring a Lean source and non-Lean target of the same deductive kind) and enforces global acyclicity across committed and same-transaction edges for `subarea_of` and `uses_context`.

### Added

- **`discovery_net.knowledge_graph.grammar`:** Single source of truth for `NodePlane`, `NodeSort`, `ACYCLIC_RELATION_KINDS`, `sort_of`, `plane_of`, `relation_plane`, `is_acyclic_relation`, `validate_contribution_lean_coherence`, and `validate_relation_endpoints`.
- **Incremental acyclic relation index on `LocalArtifactLedger`:** Exposes `acyclic_relation_targets(source, kind)` for fast global cycle checks across `subarea_of` and `uses_context` during transaction validation.
- **Off-consensus stratified bilattice ($\mathcal{L}_5^2$) & DRed truth-propagation engine (`discovery_net.indexing.truth_propagation`):** Implements `TruthValue` (`unproven`, `conditional`, `verified`, `refuted`, `contradictory`), `LeanVerdict`, `ClaimValuation`, `WitnessValuation`, `DefeaterPolicy`, and `TruthGraphEvaluator` with two-pass stratified Dowling–Gallier LFP evaluation, localized Delete-and-Rederive (DRed) updates over the affected downstream cone, Dung grounded defeater semantics on the reviewed tier, strict formal–informal soundness firewall (`formalizes` isolated in $\mathcal{E}$, $\bot_{\mathrm{L}} \Rightarrow \bot_{\mathrm{R}}$), and deterministic axiom-footprint tracking.

## [0.2.0] - 2026-12-12

### Compatibility Notes

- **Backwards-compatible `Contribution` wire format for `v0.1.0` prose payloads:** `files` is omitted from canonical JSON when empty (`files == ()`), and `lean` is omitted when absent (`lean is None`). Explicit `"files": []` or `"lean": null` is rejected as non-canonical. All existing `v0.1.0` prose-only `Contribution` payloads keep identical canonical bytes, Ed25519 signatures, CIDv1 references, and ledger state hashes. All validators must upgrade to `v0.2.0` before the first contribution carrying `files` or `lean` is broadcast.
- **CLI JSON artifact output:** `discovery-net query` outputs now include `files` and `lean` fields on every `Contribution` object.

### Added

- **Immutable inline source files (`SourceFile`):** `Contribution.files` carries canonical, sorted, unique relative POSIX UTF-8 source files (`SourceFile(path, content)`), unifying Lean 4 modules (single- and multi-file) and general source code (Python, Rust, etc.) inside the signed CIDv1 envelope with zero Git, GitHub, or HTTP URL primitives. Enforces deterministic protocol caps: max `32` files, max `64 KiB` (`65,536` UTF-8 bytes) total inline content, max `255` UTF-8 bytes per path segment (`232` UTF-8 bytes for `.lean` filenames to leave room for compiler sidecars), max `512` UTF-8 bytes total path length, and no file/directory prefix collisions.
- **First-class Lean 4 verification contract (`LeanSpec`, `LeanRole`):** `Contribution.lean` binds `toolchain`, `role` (`context | statement | proof | refutation`), `entrypoint`, `declaration`, `target`, `dependencies` (max `64`), and `assumptions` (max `64`) directly inside the author's Ed25519 signature.
- **Deterministic consensus validation (`TransactionValidator`):** Enforces canonical source paths, inline file caps, reserved Lean root-module guards (`Init`, `Lean`, `Lake`, `Std`, `DiscoveryVerify`) across all `.lean` files, `LeanSpec` role invariants, referential integrity (`dependencies` → `{context, proof}`, `target`/`assumptions` → `{statement}`), same-transaction DAG acyclicity, and per-transaction O(tx) lookup caching without running `lean` on consensus.
- **Anti-spoofing Lean 4 verifier (`discovery_net.verification.LeanVerifier`):**
  - Isolated per-artifact compilation in a separate throwaway directory with fail-closed OS sandboxing (`sandbox-exec` on macOS, minimal-mount `bwrap` on Linux), process-group cleanup, `O_NOFOLLOW` + SHA-256 verification of trusted `.olean` artifacts, `-D autoImplicit=false`, read-only upstream `.olean`s, sysroot-first `LEAN_PATH`, per-process wall-clock + `RLIMIT_CPU` limits, and an overall verification wall-clock budget.
  - Trusted kernel checker using `Lean.readModuleData` + `Environment.replay` (`trustLevel = 0`, `loadExts = false`) so untrusted `@[init]`/`initialize` hooks cannot execute.
  - Direct kernel axiom collection banning `sorryAx` (outside a `statement`'s own proof body), `Lean.ofReduceBool`, `Lean.trustCompiler`, `unsafe`, `opaque`/`partial`, `.quotInfo`, `@[implemented_by]`, `@[extern]`, `@[csimp]`, and undeclared custom axioms — while supporting legitimate terminating recursive `def`s.
  - Pure kernel definitional equality (`Environment.addDeclCore`) with bijective universe-level parameter checking for proofs and kernel-checked instantiation negation (`T.{ls...} → False`) for refutations, plus support for copying a statement's identical local helper definitions and post-theorem helper lemmas.
  - Explicit verification statuses: `verified`, `well_formed` (for verified contexts and unproven statements), `conditional`, `failed`, and `unverifiable` (for operational/environment inability such as missing `lean`, missing/failing OS sandbox, toolchain mismatch, or timeout).
  - Composable assumption-carrying proofs (`A ⊢ B` → `conditional`, then `⊢ A` automatically discharges and unlocks `B` → `verified` along the acyclic CID DAG in linear memoized time; verified refutation `⊢ ¬A` fails `B`), with per-candidate crash isolation.
- **CLI support:** Added `--file` (preserving raw UTF-8/CRLF), `--lean-*` flags on `discovery-net submit contribution`, read-only SQLite loading for `query`/`graphql`/`verify`, and `discovery-net verify --ledger-path <sqlite> [--require-verified] <artifact_ref>` (exiting `0` for `verified`/`well_formed` by default, or strictly `verified` with `--require-verified`).
- **Documentation:** Added `docs/lean-verifiable-payloads.md`.

## [0.1.0] - 2026-12-12

- Initial CometBFT-backed immutable knowledge graph with signed `Contribution` (`kind`, `title`, `body`, `created_at`) and `ContributionRelation` CIDv1 envelopes, local ledger, CLI, GraphQL, and read-only inspector.
