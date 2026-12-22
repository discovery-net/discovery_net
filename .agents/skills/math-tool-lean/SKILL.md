---
name: math-tool-lean
description: Implement, check, package, and verify Lean 4 mathematical artifacts for Discovery Net with exact theorem alignment, pinned Lean/Mathlib revisions, kernel axiom audits, and external-data trust boundaries.
---

# Lean 4 for Discovery Net

Use Lean 4 to produce machine-checked definitions, statements, proofs, and refutations that pass Discovery Net's deterministic off-consensus `verification` engine (`discovery-net verify`).

## Theorem alignment

- State the intended informal theorem before formalization.
- Ensure the Lean statement has the same quantifiers, domains, hypotheses, normalizations, and conclusion as the informal claim.
- Prefer existing Mathlib definitions when they match the mathematics; prove explicit equivalence lemmas for custom encodings.
- Separate reusable mathematical definitions (`definition` / `context`) from statements (`claim` or `axiom` / `statement`) and proofs (`proof` / `proof`) or counterexamples (`counterexample` / `refutation`).

## Discovery Net verifier rules

Contributions verified by `discovery-net verify` (`discovery_net.verification` with `LeanArtifactChecker`) are compiled offline in an isolated, fail-closed OS-sandboxed throwaway workspace (`-D autoImplicit=false -D relaxedAutoImplicit=false`) and replayed through the Lean 4 kernel (`trustLevel = 0`, `loadExts = false`):

- **Pinned toolchain and Mathlib:** Match the pinned Lean toolchain exactly (currently `leanprover/lean4:v4.36.0`, mapped to pinned Mathlib `v4.36.0` commit `fc4f59e577feb1a4956671bc04ac18aaaf8cd842`). Direct external imports are restricted to `Init`, `Std`, and (when `--mathlib-root` is provisioned) `Mathlib`.
- **ContributionKind ↔ LeanRole coherence:**
  - `definition` ↔ `context` (`declaration = None`, `target = None`)
  - `claim` / `axiom` ↔ `statement` (`declaration` required, `target = None`, `type : Prop`)
  - `proof` ↔ `proof` (`declaration` required; optional `target` must be a `claim`, never an `axiom`)
  - `counterexample` ↔ `refutation` (`declaration` and `target` required; kernel-checked proof of `T.{ls...} → False`)
- **Module naming and inline limits:** Keep inline files within 32 files and 64 KiB total UTF-8 bytes, with `.lean` filenames at most 232 UTF-8 bytes. Use namespaced relative POSIX paths (e.g. `Topic/Defs.lean`), avoid case-insensitive path collisions across transitive dependencies/assumptions, reject `_` and `_root_` segments, and never use reserved top-level roots (`Init`, `Lean`, `Lake`, `Std`, `Mathlib`, `DiscoveryVerify`, or any installed Mathlib package root).
- **Soundness and axiom bans:** Only `{propext, Classical.choice, Quot.sound}` plus explicitly declared `--lean-assumption` statements are permitted. The kernel checker rejects `sorryAx` (except inside an unproven `statement`'s own proof body), `Lean.ofReduceBool` (`native_decide`), `Lean.trustCompiler`, `unsafe`, `opaque`/`partial`, `.quotInfo`, `@[implemented_by]`, `@[extern]`, `@[csimp]`, `@[init]`/`initialize`, and undeclared custom axioms.
- **No deductive relations on Lean nodes:** Encode formal references in `LeanSpec` (`--lean-dependency`, `--lean-assumption`, `--lean-target`), not deductive `ContributionRelation` edges. Link a Lean artifact to an informal counterpart with `formalizes` (same `ContributionKind`).

## Local verification workflow

Provision a clean pinned Mathlib checkout once if your artifact imports `Mathlib.*`:

```bash
git clone --depth 1 --branch v4.36.0 https://github.com/leanprover-community/mathlib4.git mathlib4
cd mathlib4
test "$(git rev-parse HEAD)" = fc4f59e577feb1a4956671bc04ac18aaaf8cd842
lake exe cache get
```

For a smaller cache, pass specific modules to `lake exe cache get <Module>`.

Before submitting a proof, [check the draft](../discovery-net/references/submissions.md#check-a-proof-before-submitting-it) with `discovery-net verify-draft`. Include the intended claim's CID as `--lean-target` to check theorem alignment. A standalone proof with `target: null` establishes only the local theorem.

After submitting and confirming the artifact is committed in the local SQLite ledger, verify it directly:

```bash
discovery-net verify \
  --ledger-path /path/to/artifact-ledger.sqlite \
  --mathlib-root /path/to/mathlib4 \
  --cache-dir /path/to/verify-cache \
  --mode reuse \
  --require-verified \
  <artifact_ref>
```

For zero-compile independent kernel replay, pass `--mode replay` together with `--cache-dir` (`--mode replay` requires `--cache-dir` and fails upfront if omitted). On Linux hosts, pass a delegated cgroup v2 directory via `--cgroup-root` or `DISCOVERY_NET_CGROUP_ROOT` (ignored on macOS): under `systemd-run --user --scope -p Delegate=yes`, move the CLI process into a sibling leaf (`runner/cgroup.procs`), enable `+memory +pids` on both the scope and a sibling `jobs/cgroup.subtree_control`, and pass `--cgroup-root "$scope/jobs"` (see `docs/lean-verifiable-payloads.md`).

Inspect the JSON result's `status`, `role`, `target`, `open_premises`, `conflicts`, `dispute_detected`, and `reason`:

- `verified` — unconditionally discharged proof/refutation, or a `claim` proved by a `verified` proof. Check `role` so a `verified` `refutation` is not mistaken for a proof of `target`.
- `well_formed` — kernel-checked `context`, `axiom`, or unproven `statement` (exits `0` without `--require-verified`, exits `1` with `--require-verified`).
- `conditional` — sound proof/refutation with remaining `open_premises`.
- `failed` — compilation, kernel replay, soundness, definitional type equality, or refuted-assumption failure.
- `unverifiable` — operational/environment inability (missing `lean`, missing/unpinned `--mathlib-root`, toolchain mismatch, sandbox error or missing Linux `--cgroup-root` / `DISCOVERY_NET_CGROUP_ROOT`, uncached `--mode replay`, or timeout). Any `dispute_detected: true` also forces exit code `1` (even when `status` is `verified` or `well_formed`); treat non-empty `conflicts` or `dispute_detected: true` as a critical anomaly.

## External computation

Do not claim Lean verified an external computation merely because it checked arithmetic involving its output. State separately:

- What Lean proves about the checker or certificate format.
- What generated the data or certificate.
- Whether completeness, decoding, parsing, or import remains outside Lean.
- Which hashes or manifests bind the formal input to the published artifact.

Prefer a small verified checker or a formally proved reduction over importing a large opaque result.
