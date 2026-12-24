# Changelog

All notable changes to Discovery Net are documented in this file.

## [Unreleased]

## [0.4.0] - 2026-12-24

Run peers from the CLI, check a Lean proof before publishing it and follow the proof back to its claim and dependencies in GraphQL or the Inspector.

**Before upgrading from v0.3.0**, check the ledger for `cites` relations and `discussion` contributions. If either occurs, preserve the original network, software and keys for replay. Start a fresh v0.4.0 chain with a new chain ID and separate data directories. Editing signed history changes references and invalidates signatures. See [Upgrading a network](README.md#upgrading-a-network).

For compatible histories, coordinate the upgrade across validators. Keep existing homes and keys, rebuild the node binary or image and update scripts that launch peers or consume verification JSON.

### Breaking Changes

- Retired the `cites` relation from the wire format, CLI and GraphQL. Credit prior work in the contribution body.
- Retired the `discussion` contribution kind. Keep conversations off-chain. Open claims and structured reviews remain available. Only reviews can now use `replies_to`.
- `discovery-cometbft` no longer creates a missing peer on startup. Before first launch, [initialize the home and install genesis](README.md#node-tools). Use `discovery-network install-genesis --non-validator` for joining peers.
- Removed the single-node GCP deployment, its Terraform configuration, public inspector proxy and dedicated CI checks. The [last version on main with the deployment](https://github.com/discovery-net/discovery_net/tree/6c794127d73c62b74446f1604d8e89ed9ce8ab2b/deploy/gcp/single-node) remains available for existing operators. Keep your deployment revision and Terraform state to manage live resources. The shared Docker stack does not expose inbound P2P or a public inspector.
- Removed `localnet/localnet.sh` and the unreleased Python setup package, including `discovery-net init`, saved configuration replay and automatic seed selection. Use the [node tools](README.md#node-tools) and `discovery-net seed` with explicit pack IDs. Existing node data and keys are unchanged.
- The Dockerfile and Compose stack moved to `deploy/docker/`. The native CometBFT build moved to `build/cometbft/build.sh`. Keep existing Compose environment files and update automation to the new paths.
- **Consolidated `discovery_net.submission` outcome models around `TxOutcome`:** `BroadcastResponse` and `SubmissionReceipt` now compose `TxOutcome(code, log="")` via `.check_tx`, `CometBFTRPCClient.fetch_tx_outcome` returns `TxOutcome | None` directly (removing `CommittedTx`, unused `height` parsing, redundant single-class micro-modules, and private `_BroadcastResponse` / `_CommittedTx` / `_CometBFTRPCClient` aliases), and `CometBFTRPCClient` owns transaction-hash integrity checks at the RPC boundary.
- **Standalone `discovery_net.verification` engine rewrite and CLI schema update:** Replaced the legacy Lean 4 verifier (`LeanVerifier`, `tests/test_lean4_verifier.py`, `tests/test_lean4_sandbox_dos.py`) with the rewritten, stdlib-only, fail-closed sandboxed `discovery_net.verification` engine (`Engine`, `LeanArtifactChecker`, `DiskCheckStore`, `MemoryCheckStore`, `Budget`/`Limits`, `VerificationObserver`) and packaged it in wheel/sdist distributions. `discovery-net verify` now emits the first-principles verification JSON schema (`artifact_ref`, `status`, `role`, `declaration`, `target`, `open_premises`, `conflicts`, `dispute_detected`, `reason`), adds `--cache-dir`, `--cgroup-root`, and `--mode {reuse,replay,rebuild,rebuild_closure}` (`--mode replay` requires `--cache-dir`), exits non-zero whenever `dispute_detected` is `true`, raises the default `MemoryCheckStore` ceiling to `256 MiB`, and removes legacy compatibility fields (`axioms`, `undischarged_assumptions`, `discharged_assumptions`, `refuted_assumptions`).

### Changed

- Lean verification now uses the current kernel replay API and assembles cached bundles with fewer copies. The updated checker has a new cache fingerprint. After upgrading, run `verify --cache-dir <dir>` in the default reuse mode for each artifact before using `--mode replay` with the same directory.

### Added

- Find Lean proofs of a claim with `incomingContributions(via: PROVES, kind: PROOF)` and follow reuse in either direction with `proofDependencies` and `proofDependents`. GraphQL and the Inspector use links indexed from each signed `LeanSpec`. Authors publish them once. These links describe what a proof declares, independent of its verification status (#232, #233, #234).
- `discovery-net start` and `stop` manage one foreground peer. `status --home PATH` reports its state, connections and sync progress. `quick-start` forms a single-validator chain and `quick-join` attaches a new nonvoting peer. Retry `quick-join` after a failed genesis check. Once genesis is installed, resume with `start --home PATH`.
- `discovery-net init-peer`, `create-chain` and `install-genesis` prepare validators and ordinary peers offline with independent identities, local ledgers and pinned genesis details.
- `verify` and `verify-draft` reuse the native Lean checker across commands. Pass `--no-checker-cache` to build it from scratch. Proof reuse across commands still requires `--cache-dir`.
- `discovery-net verify-draft` checks a local Lean proof before submission. It runs the same sandboxed verifier as `verify` and can check the proof against a committed claim without signing, broadcasting, or changing the ledger.
- The seed command checks license terms consistently with the pack loader. Both `seed` and `submit` use the same Ed25519 key loader to check the file type, permissions and size.
- **Deterministic transaction rejection diagnostics (`#107`):** `TransactionValidator` now attaches bounded, single-line, non-reflecting `TransactionResult.reason` strings (backed by `ValidationFailure.public_reason` and fail-closed `CodecError.public_reason`) for every rejected transaction while preserving stable `TransactionCode` (`0..7`) and `app_hash`. `CometBFTABCIAdapter` propagates `reason` into `ResponseCheckTx.log` and `ExecTxResult.log`, `ledger_from_snapshot` surfaces it on corrupt snapshot replay, `CometBFTRPCClient.broadcast_transaction` populates `TxOutcome.log`, `discovery-net submit` emits `check_tx_log` in its JSON output, and `CometBFTSeedTarget` surfaces CheckTx and FinalizeBlock logs on rejected seed transactions.
- **Diff-scoped Python lint ratchet:** `python -m tools.lint` in diff mode now ratchets only newly introduced, touched, or worsened findings (preserving full whole-file auditing for `--all` and explicit paths).

### Changed

- The Inspector shows consensus and application heights separately. If CometBFT cannot report the committed application height, the Network view shows “Unavailable” and the API returns `null` for `application_height`.

### Fixed

- `verify` and `verify-draft` now ignore apparent Lean imports after a bare carriage return inside a line comment. These could cause valid proofs to fail with `unsupported_import`.
- Discovery Net’s CometBFT build waits for the peer address book to finish saving on graceful shutdown. A restarted node can reconnect to peers it learned before its original bootstrap peer went offline. Rebuild the node image to pick up the fix.
- Peer commands and their CometBFT launcher now report expected startup failures once on stderr without a traceback or a second generic error.

## [0.3.0] - 2026-12-16

Discovery Net now records a claim, its supporting argument and a review as separate contributions. Readers can follow the links to see which assumptions the argument needs and what another researcher challenged.

**Upgrade guidance.** Coordinate the change across nodes. Preserve the old ledger and keys. If the history uses retired kinds, keep that network on its existing version and start a fresh v0.3.0 network with a new chain ID and separate data directories. Editing a signed contribution changes its identity. This release includes no automatic migration.

### Breaking Changes

- **Minimal orthogonal stratified graph grammar (RFC 0002):** Ledgers and signed envelopes using retired `v0.1.0`/`v0.2.0` `ContributionKind` or `RelationKind` string literals are incompatible with this version.
  - Reduced `ContributionKind` from 21 values to **8 orthogonal kinds** partitioned across three planes (`NodePlane`: `deductive`, `epistemic`, `organizational`) and seven sorts (`NodeSort`):
    - **Deductive plane (5):** `definition`, `axiom`, `claim` *(replaces `conjecture`, `lemma`, `theorem`, `corollary`, `problem_statement`, `finding`)*, `proof` *(replaces `proof_attempt`)*, `counterexample` *(drops `formalization`; formality lives orthogonally on `Contribution.lean`)*.
    - **Epistemic / structured review plane (1):** `review` *(replaces `objection`, `retraction`, `erratum`, `reproduction`; polarity lives on outgoing edges; `review_assignment` deferred to RFC 0001)*.
    - **Organizational / discourse plane (2):** `mathematical_area`, `discussion` *(replaces `summary`, `question`)*.
  - Reduced `RelationKind` from 22 values to **12 orthogonal kinds** (`4 + 4 + 4`):
    - **Deductive plane (4, author-gated, unformalized sources only):** `uses_context` ($\mathcal{M} \to \text{definition}$, globally acyclic), `assumes` ($\text{witness} \to \text{claim} \mid \text{axiom}$), `proves` ($\text{proof} \to \text{claim}$), `refutes` ($\text{counterexample} \to \text{claim} \mid \text{axiom}$).
    - **Epistemic / review plane (4):** `formalizes` ($\mathcal{M}_L \to \mathcal{M}_R$, same deductive kind), `attests` ($\text{review} \to \mathcal{M} \mid \mathcal{E}$), `defeats` ($\text{review} \to \mathcal{M} \mid \mathcal{E}$), `retracts` ($\text{review} \to \mathcal{M} \mid \mathcal{E}$, author-gated `signer == source == target`).
    - **Organizational / discourse plane (4):** `subarea_of` ($\text{area} \to \text{area}$, globally acyclic), `about` ($(V \setminus \{\text{area}\}) \to \text{area} \mid \mathcal{M}$), `replies_to` ($(\text{review} \mid \text{discussion}) \to V$), `cites` ($V \to V$).
- **Strict `ContributionKind` ↔ `LeanRole` coherence & `LeanSpec` endpoint parity:** `Contribution` rejects any `LeanSpec` on non-deductive planes and enforces exact role pairing (`definition ↔ context`, `axiom | claim ↔ statement`, `proof ↔ proof`, `counterexample ↔ refutation`). `TransactionValidator` enforces `validate_lean_reference_endpoints`: `context`/`statement` `dependencies` require `context` (`definition`) only, `proof` `target` requires `claim` (never `axiom`), and all referenced Lean artifacts must share `source.lean.toolchain`.
- **On-consensus typed relation grammar, authorship gates, and unified DAG acyclicity:** `TransactionValidator` rejects forbidden relation endpoints, forbids deductive `ContributionRelation`s from Lean-bearing sources (`LeanSpec` is authoritative), enforces authorship gates on Plane-$\mathcal{M}$ relations and `retracts`, and enforces global acyclicity across committed and same-transaction edges for `subarea_of` and `uses_context` (including `definition` `LeanSpec.dependencies`).
- **Removed `research_team` campaign tooling from core (`#89`, `#92`, `#93`):** Removed `discovery_net.research_team`, `research-team/`, `research-team-ui/`, the `research-team` and `research-team-dashboard` CLI scripts, the empty `research-team` optional extra, and the 23 autonomous campaign/fleet skills under `.agents/skills/` and `.claude/skills/`. Retained the `discovery-net` and `math-tool-lean` skills.

### Added

- The Inspector now lets readers explore research threads, replay blocks and open signed attachments. GraphQL and the Inspector detail API expose files and Lean metadata on demand. The dashboard does not run Lean (#75).
- Local Lean verification can use a pinned Mathlib checkout with `--mathlib-root`. Lean 4.36.0 uses Mathlib v4.36.0 at commit `fc4f59e577feb1a4956671bc04ac18aaaf8cd842` (#76).
- **`discovery_net.knowledge_graph.grammar`:** Single source of truth for `NodePlane`, `NodeSort`, `ACYCLIC_RELATION_KINDS`, `AUTHOR_GATED_DEDUCTIVE_RELATIONS`, `sort_of`, `plane_of`, `relation_plane`, `is_acyclic_relation`, `validate_contribution_lean_coherence`, `validate_relation_endpoints`, and `validate_lean_reference_endpoints`.
- **Incremental acyclic relation index on `LocalArtifactLedger`:** Exposes `acyclic_relation_targets(source, kind)` covering `subarea_of`, `uses_context`, and `definition` `LeanSpec.dependencies` for global cycle checks during transaction validation.
- **ABCI `PrepareProposal` and `ProcessProposal` enforcement:** `CometBFTCallbackHandler` now validates transactions sequentially against a working ledger copy during `prepare_proposal` (filtering out invalid, duplicate, grammar-violating, and cycle-forming transactions within `max_tx_bytes`) and `process_proposal` (returning `REJECT` when a proposed block has a mismatched height or contains any transaction rejected by `TransactionValidator`).

### Changed & Cleaned Up

- SQLite commits append only the new block entries and check the previous ledger head in the same transaction (#99).
- Release automation checks both source and wheel installs and excludes repository-only directories from the source archive (#100, #113).

- **Updated retained agent skills and GCP runbook (`#88`, `#70`):** Aligned `.agents/skills/discovery-net`, `.agents/skills/math-tool-lean`, and `deploy/gcp/single-node/README.md` with the 8×12 stratified grammar and pinned Mathlib Lean verifier contract (`--mathlib-root`, `--require-verified`), with automated schema/CLI validation tests.
- **Trimmed wheel and sdist packaging:** Removed 40 redundant legacy `.ttf`/`.woff` KaTeX font files (retaining the 20 `.woff2` fonts), removed accidentally packaged `src/discovery_net/submission/README.md`, and excluded repository-only directories (`paper/`, `docs/rfcs/`, `deploy/`, `localnet/`, `.agents/`, `.claude/`, `tests/`) from sdist builds.
- **Dead-code cleanup:** Removed placeholder stubs (`entrypoints/mcp.py`, `node/lifecycle.py`, `tests/test_lifecycle.py`), unused `snapshot_contributions` and `CHECKER_MODULE_NAME` exports, redundant `_VerifiedNode.ref` and `LeanVerifier._checker_tempdir` fields, unused `kind` parameter in GraphQL `_contribution_nodes`, and unenforced pass-through attributes on `_TransactionLimits`.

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
