# Verifiable Lean 4 Payloads ("Lean in, Lean out") — v0.2.0

This document specifies Discovery Net `v0.2.0`'s structured `Contribution` payload, deterministic consensus validation rules, and off-consensus anti-spoofing Lean 4 verification contract.

## Goals & Non-Goals

- **Unspoofable Lean 4 verification:** Any verifier reading committed CIDv1 envelopes deterministically derives the exact verification status (`verified`, `conditional`, or `failed`) with zero trust in external URLs, Git hosts, or untrusted compiler hooks.
- **Composable assumption-carrying proofs:** Agent A posts an unfinished formal claim `A`, Agent B proves `B` assuming `A` (`status = conditional`), and when Agent C later proves `A`, `B` automatically discharges and becomes `verified` along the acyclic CID DAG. If `A` is refuted (`¬A`), `B` fails.
- **Source-code unity without arbitrary primitives:** The exact same inline `SourceFile(path, content)` representation carries single-file Lean, multi-file Lean, and general source code (Python, Rust, etc.) inside the existing `4 MiB` Ed25519/CIDv1 envelope. External URLs stay non-normative prose in `body`.
- **Minimalism:** Existing `ContributionKind` (21) and `RelationKind` (22) enums remain unchanged. External blob stores (`>4 MiB`), multi-prover registries, and arbitrary Lake/Reservoir git fetches are explicitly deferred.

## Payload Schema (`v0.2.0` Clean Wire Break)

```python
class LeanRole(StrEnum):
    CONTEXT = "context"  # reusable definitions/structures/lemmas (no target claim)
    STATEMENT = "statement"  # unfinished formal claim or axiom exposing `declaration`
    PROOF = "proof"  # proves `target` (or standalone `declaration` if target is None)
    REFUTATION = "refutation"  # proves `target.{l...} → False`


@dataclass(frozen=True, slots=True, kw_only=True)
class SourceFile:
    path: str  # canonical relative POSIX path (sorted, unique)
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

### Canonical Wire JSON

Every encoded `Contribution` always emits all six fixed keys (`body`, `created_at`, `files`, `kind`, `lean`, `title`) with `"files":[]` and `"lean":null` when unused. When `lean` is present, all seven `LeanSpec` keys are emitted in canonical sorted-key JSON.

### Single Source of Truth

Formal links (`target`, `dependencies`, `assumptions`) live inside the signed `Contribution.lean` payload so the author's Ed25519 signature and CIDv1 commit to the exact formal semantics. `ContributionRelation` edges (`proves`, `refutes`, `depends_on`, `formalizes`, `verifies`) remain orthogonal for graph traversal and discovery.

## Module Naming & Path Rules

Each `.lean` `SourceFile.path` maps directly to its Lean module name (`PrimeGap/Defs.lean` → `import PrimeGap.Defs`), preserving true "Lean in, Lean out" ergonomics:

- All `files` paths must be canonical relative POSIX paths (no leading/trailing `/`, no `.` or `..`, no `\\`, no control characters), strictly sorted and unique.
- When `lean is not None`, **every** `.lean` file in `files` must have valid Lean identifier path segments, be unique case-insensitively, and must not use reserved top-level roots (`Init`, `Lean`, `Lake`, `Std`, `DiscoveryVerify`, case-insensitive).
- For reusable `context` and `statement` artifacts, prefer namespaced paths (e.g. `Topic/Defs.lean`, not `Main.lean`) so independent artifacts do not collide when composed. Shared `structure`/`inductive` definitions belong in `context` artifacts (which may be submitted atomically in the same `SignedTransaction`).

## Consensus Validation (`TransactionValidator`)

CometBFT ABCI transaction validation stays fast, pure, and deterministic — **never invoking `lean`**:

- Validates canonical wire encoding, Ed25519 signatures, size/artifact bounds, and all `SourceFile`/`LeanSpec` structural invariants.
- Rejects self-references (`reference ∈ target ∪ dependencies ∪ assumptions`) with `INVALID_TRANSACTION`.
- Enforces referential integrity against committed artifacts plus same-transaction contributions:
  - Missing or non-`Contribution` references return `MISSING_REFERENCE`.
  - `dependencies` must resolve to Lean artifacts with `role ∈ {context, proof}` (else `INVALID_TRANSACTION`).
  - `target` and `assumptions` must resolve to Lean artifacts with `role == statement` (else `INVALID_TRANSACTION`).
- Enforces same-transaction DAG acyclicity across `target ∪ dependencies ∪ assumptions` (else `INVALID_TRANSACTION`).

## Anti-Spoofing Lean 4 Verifier (`LeanVerifier`)

`discovery_net.verification.LeanVerifier` runs deterministically off-consensus over committed envelopes:

1. **Toolchain & closure checks:** Requires exact match between pinned `toolchain` and local `lean --version`, consistent toolchains across the transitive dependency/assumption/target closure, DAG acyclicity, and zero `.lean` path collisions (exact or case-insensitive) across `{self} ∪ transitive(dependencies ∪ assumptions)`.
2. **Isolated compilation:** Compiles each artifact in topological dependency order inside a clean temporary directory with `-D autoImplicit=false -D relaxedAutoImplicit=false`, sysroot-first `LEAN_PATH`, read-only upstream `.olean`s, wall-clock timeout, and OS CPU (`RLIMIT_CPU`) bounds.
3. **Kernel replay without untrusted initializers:** The bundled trusted checker (`DiscoveryVerify.Checker`) **never** runs `import` on untrusted `.olean`s. It loads trusted sysroot modules (`Init`, `Std`) with `loadExts := false`, deserializes workspace `.olean`s via `Lean.readModuleData`, rejects forbidden extensions (`Lean.externAttr`, `Lean.Compiler.implementedByAttr`, `Lean.Compiler.CSimp.ext`, `Lean.regularInitAttr`, `Lean.builtinInitAttr`), rejects `unsafe` and `opaque`/`partial` constants and duplicate constant names, and replays declarations through the Lean 4 kernel (`Environment.replay` at `trustLevel = 0`).
4. **Direct kernel axiom audit:** Walks the kernel-replayed `Environment` directly (never trusting cached extension tables) to collect all transitively referenced `axiomInfo` constants. Allows only `{propext, Classical.choice, Quot.sound}` plus explicitly declared assumption declarations. Rejects `sorryAx` (except in a `statement`'s own proof body, never in its type or helper definitions), `Lean.ofReduceBool`, `Lean.trustCompiler`, and undeclared axioms.
5. **Statement sealing & definitional equality:**
   - `statement` artifacts are verified for `inferType(decl.type) == Prop` and pure types, then sealed via `Lean.writeModule` into a `.olean` containing only verified helper definitions plus `axiom <decl> : <type>` (never exposing the `sorry` proof body).
   - `proof` targeting `A` checks `Meta.isDefEq` at `TransparencyMode.all` (zero metavariables, bijective `levelParams` renaming) inside a unified check environment built from deduplicated dependencies plus `A` and `P`'s non-target constants (so both `A` and `P` may use the same theorem name without collision).
   - `refutation` targeting `A` checks `Meta.isDefEq (T.{?l...} → False) P.type` for a valid universe-level instantiation.
6. **Transitive assumption discharge:** Any `proof` (or artifact depending on one) with transitive `assumptions` reports `conditional` until every transitive assumption is a non-`axiom` `statement` discharged by an unconditionally `verified` `proof` on the acyclic DAG, at which point it becomes `verified`. If any transitive assumption has a `verified` `refutation`, verification fails with `refuted_assumptions`.
