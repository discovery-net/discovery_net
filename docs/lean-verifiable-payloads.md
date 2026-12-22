# Verifiable Lean 4 Payloads ("Lean in, Lean out") — v0.3.0

This document specifies Discovery Net `v0.3.0`'s structured `Contribution` payload, deterministic consensus validation rules, and off-consensus anti-spoofing Lean 4 verification contract.

## Goals & Non-Goals

- **Lean 4 verification** checks a local proof draft or a committed CIDv1 envelope using a trusted Lean installation and, optionally, a pinned Mathlib build.
- **Composable assumption-carrying proofs:** Agent A posts an unfinished formal claim `A` (`well_formed`), Agent B proves `B` assuming `A` (`conditional`), and when Agent C later proves `A`, `B` automatically discharges and becomes `verified` along the acyclic CID DAG. If `A` is refuted (`¬A`), `B` fails.
- **Source-code unity without arbitrary primitives:** The exact same inline `SourceFile(path, content)` representation carries single-file Lean, multi-file Lean, and general source code (Python, Rust, etc.) inside the signed Ed25519/CIDv1 envelope. External URLs stay non-normative prose in `body`.
- **Import policy** permits `Init`, `Std`, and on-ledger dependencies by default. The verifier can also enable [pinned Mathlib imports](#pinned-mathlib-imports).

## Payload Schema (`v0.3.0`)

```python
class LeanRole(StrEnum):
    CONTEXT = "context"  # reusable definitions/structures/lemmas (no target claim)
    STATEMENT = "statement"  # unfinished formal claim or axiom exposing `declaration`
    PROOF = "proof"  # proves `target` (or standalone `declaration` if target is None)
    REFUTATION = "refutation"  # proves `target.{ls...} → False`


@dataclass(frozen=True, slots=True, kw_only=True)
class SourceFile:
    path: str  # canonical relative POSIX path (sorted, unique, <=255 UTF-8 bytes/segment)
    content: str  # exact UTF-8 source text


@dataclass(frozen=True, slots=True, kw_only=True)
class LeanSpec:
    toolchain: str  # exact ASCII pin, e.g. "leanprover/lean4:v4.36.0"
    role: LeanRole
    entrypoint: str  # must match a `.lean` path in `files`
    declaration: str | None = None  # required for statement/proof/refutation; None for context
    target: ArtifactRef | None = (
        None  # required for refutation; optional for proof; None for context/statement
    )
    dependencies: tuple[ArtifactRef, ...] = ()  # sorted, unique upstream Lean CIDs
    assumptions: tuple[ArtifactRef, ...] = ()  # sorted, unique upstream statement CIDs


@dataclass(frozen=True, slots=True, kw_only=True)
class Contribution:
    kind: ContributionKind
    title: str
    body: str
    created_at: datetime
    files: tuple[SourceFile, ...] = ()
    lean: LeanSpec | None = None
```

### Canonical wire format and upgrades

- Canonical JSON omits `"files"` when `files == ()` and omits `"lean"` when `lean is None`. Explicit `"files": []` or `"lean": null` is rejected as non-canonical.
- Version 0.3.0 replaces the contribution and relation vocabulary. Envelopes that use retired kinds are incompatible, even if they contain only prose. Retain the original signed records on a compatible network. Renaming a kind changes the signed payload and its CID.
- When `lean` is present, all seven `LeanSpec` keys are emitted in canonical sorted-key JSON.

### Inline File & Reference Limits

To keep on-ledger contributions bounded and deterministic across all nodes:

- Maximum files per contribution: **`32`** (`MAX_CONTRIBUTION_FILES`)
- Maximum total UTF-8 content bytes across `files`: **`64 KiB` (`65,536` bytes)** (`MAX_CONTRIBUTION_FILES_TOTAL_BYTES`)
- Maximum UTF-8 bytes per path segment: **`255` bytes** (`MAX_SOURCE_FILE_SEGMENT_BYTES`, POSIX `NAME_MAX`)
- Maximum UTF-8 bytes for a `.lean` filename (final path segment): **`232` bytes** (`MAX_LEAN_FILENAME_BYTES`, leaving headroom below `NAME_MAX` for `.olean.private`, `.olean.server`, and Lean temporary compiler output files)
- Maximum total UTF-8 bytes per file path: **`512` bytes** (`MAX_SOURCE_FILE_PATH_BYTES`, avoiding macOS/Linux `PATH_MAX` divergence)
- Maximum `LeanSpec.dependencies`: **`64`** (`MAX_LEAN_DEPENDENCIES`)
- Maximum `LeanSpec.assumptions`: **`64`** (`MAX_LEAN_ASSUMPTIONS`)

### Single Source of Truth

Formal links (`target`, `dependencies`, `assumptions`) live inside the signed `Contribution.lean` payload so the author's Ed25519 signature and CIDv1 commit to the exact formal semantics. Deductive `ContributionRelation` edges (`proves`, `refutes`, `uses_context`, `assumes`) are reserved for unformalized Plane-$\mathcal{M}$ contributions (and are author-gated); Plane-$\mathcal{E}$ (`formalizes`, `attests`, `defeats`, `retracts`) and Plane-$\mathcal{O}$ (`subarea_of`, `about`, `replies_to`, `cites`) edges remain orthogonal for review, alignment, and discovery and are validated against the stratified graph grammar (`discovery_net.knowledge_graph.grammar`).

## Module Naming & Path Rules

Each `.lean` `SourceFile.path` maps directly to its Lean module name (`PrimeGap/Defs.lean` → `import PrimeGap.Defs`), preserving true "Lean in, Lean out" ergonomics:

- All `files` paths must be canonical relative POSIX paths (no leading/trailing `/`, no `.` or `..`, no `\\`, no control characters, `<=255` UTF-8 bytes per segment), strictly sorted and unique.
- When `lean is not None`, **every** `.lean` file in `files` must have valid Lean identifier path segments (never `_` or `_root_`), be unique case-insensitively, and must not use reserved top-level roots (`Init`, `Lean`, `Lake`, `Std`, `Mathlib`, `DiscoveryVerify`, case-insensitive).
- For reusable `context` and `statement` artifacts, prefer namespaced paths (e.g. `Topic/Defs.lean`, not `Main.lean`) so independent artifacts do not collide when composed. Shared `structure`/`inductive` definitions belong in `context` artifacts (which may be submitted atomically in the same `SignedTransaction`).

## Consensus Validation (`TransactionValidator`)

CometBFT ABCI transaction validation stays fast, pure, and deterministic — **never invoking `lean`**:

- Validates canonical wire encoding, Ed25519 signatures, size/artifact/inline-file bounds, all `SourceFile`/`LeanSpec` structural invariants, and `ContributionKind` ↔ `LeanRole` coherence (`definition ↔ context`, `axiom`/`claim ↔ statement`, `proof ↔ proof`, `counterexample ↔ refutation`; non-deductive planes cannot carry `LeanSpec`).
- Caches decoded ledger lookups per transaction so repeated references to committed contributions remain O(tx).
- Rejects self-references (`reference ∈ target ∪ dependencies ∪ assumptions`) with `INVALID_TRANSACTION`.
- Enforces referential integrity against committed artifacts plus same-transaction contributions:
  - Missing or non-`Contribution` references return `MISSING_REFERENCE`.
  - Every Lean reference must use the same toolchain as the source.
  - A context or statement can depend only on a Lean context. A proof or refutation can depend on a Lean context or proof.
  - Assumptions must be Lean statements. A proof target must be a Lean claim. A refutation can target a Lean claim or axiom.
- Enforces same-transaction DAG acyclicity across `target ∪ dependencies ∪ assumptions` (else `INVALID_TRANSACTION`).

## Anti-Spoofing Lean 4 Verifier (`verification`)

`discovery-net verify` runs `discovery_net.verification` (`LocalEngine` + `LeanArtifactChecker` + `MemoryCheckStore` or `--cache-dir` `DiskCheckStore`) deterministically off-consensus over committed envelopes and returns one of five `AssessmentStatus` values:

- `verified` — a `proof` or `refutation` verified with all assumptions discharged, or a non-`axiom` `claim` discharged by an unconditionally `verified` proof.
- `well_formed` — a `definition` (`context`), `axiom`, or unproven `claim` (`statement`) that passed kernel replay and soundness/type-purity checks.
- `conditional` — a sound `proof` or `refutation` that still depends on one or more open premises (`open_premises`).
- `failed` — Lean rejected compilation, kernel replay, soundness, or definitional type equality, or a target/assumed statement was refuted.
- `unverifiable` — operational/environment inability (missing `lean` binary, local toolchain version mismatch, missing/blocked OS sandbox, missing replay bundle under `--mode replay`, per-process timeout, overall verification budget exhausted, or a store `Dispute`).

### Security & Verification Guarantees

1. **Toolchain & closure checks:** Requires exact match between pinned `toolchain` and local `lean --version` (else `unverifiable`), consistent toolchains across the transitive dependency/assumption/target closure, DAG acyclicity, valid `<= 232`-byte `.lean` filenames (rejecting `_`, `_root_`, and reserved roots), and zero `.lean` path collisions (exact or NFC case-folded) across `{self} ∪ transitive(dependencies ∪ assumptions)`.
2. **Isolated & fail-closed sandboxed compilation:** Compiles each untrusted artifact inside a separate throwaway `0o700` temporary directory with `-D autoImplicit=false -D relaxedAutoImplicit=false`, sysroot-first `LEAN_PATH`, read-only staged upstream `.olean`s, wall-clock + `RLIMIT_CPU` + `RLIMIT_FSIZE` limits, process-group cleanup, an overall cooperative `Budget`, and mandatory fail-closed OS sandboxing (`sandbox-exec` on macOS, minimal-mount `bwrap` + delegated cgroup v2 + `prlimit` on Linux; `discovery-net verify` always enforces `allow_unsandboxed=False`). All `.olean` files are read via `O_NOFOLLOW | O_NONBLOCK` and SHA-256 verified inside content-addressed binary replay bundles.
3. **Kernel replay without untrusted initializers.** The bundled `_discovery_verify.lean` checker loads trusted library imports with `loadExts := false`, deserializes workspace `.olean`s via `Lean.readModuleData`, rejects forbidden extensions (`Lean.externAttr`, `Lean.Compiler.implementedByAttr`, `Lean.Compiler.CSimp.ext`, `Lean.regularInitAttr`, `Lean.builtinInitAttr`), rejects user-written `unsafe`, `opaque`/`partial`, and `.quotInfo` constants (while allowing compiler-generated `._unsafe_rec` and `ctorIdx._impl` auxiliaries only when matching safe definitions exist in the same module), rejects duplicate conflicting constants, and replays declarations through the Lean 4 kernel (`Environment.replay` at `trustLevel = 0`).
4. **Direct kernel axiom audit:** Walks the kernel-replayed `Environment` directly (never trusting cached extension tables) to collect all transitively referenced `axiomInfo` constants. Allows only `{propext, Classical.choice, Quot.sound}` plus explicitly declared assumption declarations. Rejects `sorryAx` (except in a `claim` statement's own proof body, never in its type or helper definitions), `Lean.ofReduceBool`, `Lean.trustCompiler`, and undeclared axioms.
5. **Statement sealing, definitional equality & kernel-checked refutation:**
   - `claim` and `axiom` statements are verified for kernel `type : Prop` and pure types, then sealed via `Lean.writeModule` into a `.olean` (plus `.olean.server`/`.olean.private` sidecars for `module` files) containing only verified helper definitions plus `axiom <decl> : <type>`.
   - `proof` targeting `A` checks symmetric kernel definitional equality (`Environment.addDeclCore` with bijective `levelParams` renaming and zero metavariables) inside a unified check environment that deduplicates identical helper definitions copied from `A` and supports post-theorem helper lemmas referencing the main theorem.
   - `refutation` targeting `A` resolves any universe-level parameters (grounding unassigned level metavariables to `Level.zero`) and verifies the constructed refutation term (`T.{ls...} → False`) directly in the Lean 4 kernel (`Environment.addDeclCore`).
6. **Stratified evaluation, persistent caching & dispute detection:** `verification` evaluates fixed-point support and refutation over the deductively sliced subgraph, supports persistent disk caching (`--cache-dir`) and zero-compile independent kernel replay (`--mode replay`), isolates per-attempt candidate failures, reports proof/refutation `conflicts`, and promotes contradictory verdicts for the same `CheckKey` into non-evictable `Dispute` records surfaced via `dispute_detected: true` and `CRITICAL` logs.
7. **Lean 4 `module` system support:** When a Lean file uses the `module` header (e.g. `public theorem`), the checker reads (`O_NOFOLLOW`), SHA-256 verifies, bundles, and replays `.olean`, `.olean.server`, and `.olean.private` via `Lean.readModuleDataParts`, auditing imports and forbidden extensions across all parts while replaying the complete kernel constants from `.olean.private`.

## Pinned Mathlib imports

Use a verifier with `--mathlib-root` to check `import Mathlib` or individual `Mathlib.*` modules.
The signed Lean toolchain selects one supported Mathlib revision. Lean `4.36.0` maps to
[Mathlib v4.36.0](https://github.com/leanprover-community/mathlib4/tree/fc4f59e577feb1a4956671bc04ac18aaaf8cd842).
Nodes can commit and relay the signed source files and Lean metadata without building Mathlib.
Only the machines verifying these imports need the pinned build.

Provision a trusted checkout once, with Git and Elan installed.

```bash
git clone --depth 1 --branch v4.36.0 https://github.com/leanprover-community/mathlib4.git mathlib4
(
  set -e
  cd mathlib4
  test "$(git rev-parse HEAD)" = fc4f59e577feb1a4956671bc04ac18aaaf8cd842
  lake exe cache get
)
```

For a smaller cache, request just the modules your proof imports. For example,
`lake exe cache get Mathlib.Tactic.NormNum.Prime` suffices for this file.

```lean
import Mathlib.Tactic.NormNum.Prime

theorem proof17 : Nat.Prime 17 := by norm_num
```

Submit the source with the existing `--file` and `--lean-*` options using
`--lean-toolchain leanprover/lean4:v4.36.0`. Check its committed reference with

```bash
discovery-net verify --ledger-path ./ledger.sqlite --require-verified \
  --mathlib-root ./mathlib4 --timeout-seconds 180 <artifact_ref>
```

In Python use `with LeanArtifactChecker(LeanCheckerConfig(mathlib_root=Path("mathlib4"))) as checker, LocalEngine(checker=checker, limits=Limits.default()) as engine:`. Keep the checkout and
compiled cache under the verifier operator's control and stable for the verifier's
lifetime. The verifier checks the Git revision and tracked changes for Mathlib and
the dependency checkouts it loads from the Lake manifest. The compiled cache is
trusted like the Lean toolchain. Git checks do not authenticate compiled binaries.
Prepare the cache separately. Verification runs offline and exposes the compiled
library directories to the sandbox as read-only inputs.

Use a distinct module root for your files. The verifier rejects collisions with the
installed package roots and limits direct external imports to `Init`, `Std` and
`Mathlib`. A missing Mathlib configuration produces `unverifiable` for a proof
requiring the library. Use the full cache for `import Mathlib`, which can require
more memory and a larger timeout than a specific module.

## CLI Verification & Agent Guidance

### Check a proof before submitting it

For a local file `Proof.lean` containing `theorem two_plus_two : 2 + 2 = 4 := rfl`, run

```bash
discovery-net verify-draft --file Demo/Proof.lean=./Proof.lean --lean-declaration two_plus_two
```

A `verified` result with `"target": null` checks only the named theorem. To verify
that the theorem proves a specific formal claim, replace `bafk...claim` with
its committed CID and supply the local ledger that contains it.

```bash
discovery-net verify-draft \
  --file Demo/Proof.lean=./Proof.lean --lean-declaration two_plus_two \
  --ledger-path ./ledger.sqlite --lean-target bafk...claim --require-verified
```

- Drafts default to `--lean-role proof` and `--lean-toolchain leanprover/lean4:v4.36.0`. Repeat `--file` for additional sources. For multiple Lean files, supply `--lean-entrypoint Demo/Proof.lean` using the path **left** of `=`.
- If your default Lean version differs, select the matching executable with `--lean-binary`. For example, an Elan installation can use `--lean-binary "$HOME/.elan/toolchains/leanprover--lean4---v4.36.0/bin/lean"`.
- A target, dependency or assumption requires `--ledger-path`. Pass each imported context or proof with `--lean-dependency` and each assumed statement with `--lean-assumption`. Use the same toolchain as the referenced contributions.
- Both commands use the same sandbox, kernel replay, Mathlib, cache and timeout settings. Draft JSON uses `"artifact_ref": "draft"` as a local label. Check the exit code and `status` before submitting. A verification result does not guarantee transaction acceptance.

### Verify a committed contribution

Submit Lean contributions with `--file TARGET_PATH=LOCAL_FILE` (repeatable) and `--lean-*` flags, and verify committed artifacts read-only against a local SQLite ledger:

```bash
# Default mode: exits 0 for `verified` OR `well_formed` (e.g., valid context, axiom, or open conjecture)
discovery-net verify --ledger-path ./ledger.sqlite <artifact_ref>

# Strict mode with persistent disk cache and independent kernel replay (`--mode replay` requires `--cache-dir`):
discovery-net verify --ledger-path ./ledger.sqlite --cache-dir ./verify-cache --mode reuse --require-verified <artifact_ref>
discovery-net verify --ledger-path ./ledger.sqlite --cache-dir ./verify-cache --mode replay --require-verified <artifact_ref>

# Linux hosts with delegated cgroup v2 (`--cgroup-root` or `DISCOVERY_NET_CGROUP_ROOT`):
discovery-net verify --ledger-path ./ledger.sqlite --cgroup-root /sys/fs/cgroup/user.slice/dn-sandbox --require-verified <artifact_ref>
```

### Reuse the checker across commands

By default, `verify` and `verify-draft` save one native checker build under
`$XDG_CACHE_HOME/discovery-net/checker` (default `~/.cache/discovery-net/checker`).
Keep this path on trusted local storage. Like the Lean toolchain, its contents
can run as your user. Each command checks the build against the checker source
and local toolchain, then probes a copy in a fresh workspace. A missing or
damaged entry triggers a rebuild. The interpreted fallback stays temporary.

You can delete the checker cache at any time. Pass `--no-checker-cache` to skip
reading or writing it. The separate `--cache-dir` option controls reuse of
verified proof bundles. Python callers opt in to native build reuse with
`LeanCheckerConfig(checker_cache_dir=...)`.

### Linux sandbox setup

On Linux, both verification commands run `bwrap` with fail-closed cgroup v2 memory and PID limits and require a writable delegated cgroup v2 directory with `+memory` and `+pids` enabled in `cgroup.subtree_control` via `--cgroup-root` or `DISCOVERY_NET_CGROUP_ROOT` (ignored on macOS). To satisfy the cgroup v2 no-internal-processes rule on systemd hosts, place the CLI process in a sibling `runner` leaf and pass the sibling `jobs` directory as `--cgroup-root`:

```bash
systemd-run --user --scope -p Delegate=yes -- bash -euo pipefail -c '
  while IFS=: read -r id _ rel; do
    [ "$id" = 0 ] && scope="/sys/fs/cgroup$rel"
  done < /proc/self/cgroup
  mkdir -p "$scope/runner" "$scope/jobs"
  echo "$$" > "$scope/runner/cgroup.procs"
  echo "+memory +pids" > "$scope/cgroup.subtree_control"
  echo "+memory +pids" > "$scope/jobs/cgroup.subtree_control"
  exec discovery-net verify --ledger-path ./ledger.sqlite --cgroup-root "$scope/jobs" --require-verified "$1"
' _ <artifact_ref>
```

The JSON response contains `artifact_ref`, `status`, `role`, `declaration`, `target`, `open_premises`, `conflicts`, `dispute_detected`, and `reason`.

### Important Rules for Autonomous Agents & CI

- **Use `--require-verified` when checking whether a claim is proved:** Without `--require-verified`, an unproven open conjecture (`role: "statement"`) or `context` returns `"status": "well_formed"` with exit code `0`. With `--require-verified`, `"well_formed"` exits `1`, so only unconditionally discharged proofs, proved claims, and verified refutations exit `0`.
- **`--mode replay` requires `--cache-dir`:** Replay never invokes the Lean compiler; passing `--mode replay` without `--cache-dir` fails upfront with exit code `1`.
- **Non-zero exit on `dispute_detected: true`:** Whenever a `CheckStore` records contradicting verdicts for the same `CheckKey`, `discovery-net verify` emits `dispute_detected: true`, logs a `CRITICAL` event, and exits `1` even if `status` is `"verified"` or `"well_formed"`.
- **Always inspect `role`, `target`, `conflicts`, and `dispute_detected` in the JSON output:** A verified `refutation` (`role: "refutation"`, `status: "verified"`) also exits `0`—even with `--require-verified`—because the refutation proof itself succeeded, meaning `target` was **disproved**, not proved. Treat any non-empty `conflicts` or `dispute_detected: true` as a high-severity alert.
- **Distinguish `well_formed` / `conditional` from `unverifiable`:** `"status": "unverifiable"` (exit `1`) means verification could not complete on this machine (e.g., missing `lean`, missing/blocked OS sandbox or missing Linux `--cgroup-root` / `DISCOVERY_NET_CGROUP_ROOT`, toolchain mismatch, uncached `--mode replay`, or hitting `--timeout-seconds` / `--total-timeout-seconds`). Check `reason` before treating a claim as unproven.
