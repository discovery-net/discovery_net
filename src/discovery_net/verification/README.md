# Standalone verification engine (`verification`)

`discovery_net.verification` is Discovery Net's standalone, stdlib-only verification engine powering `discovery-net verify`. See the [architecture diagram and rationale](https://github.com/discovery-net/discovery_net/issues/130#issuecomment-7875240142) and [behavioral specification](https://github.com/discovery-net/discovery_net/pull/135).

A caller supplies a finite `VerificationContext` and a `root` reference (or a named `Derivation`). All ledger discovery and slicing happens before calling the engine. Every module inside `verification` depends exclusively on the Python standard library and internal `verification` contracts—enforced statically by `tools/import_policy.py` and verified unmocked via `python3 -I -S`.

## Verifying a claim and checking a derivation

Callers construct a `LocalEngine(checker=..., store=..., limits=..., attempt_limits=...)` and enter `engine.operation()` to obtain a scoped [`Verifier`](runtime/__init__.py):

- `verify(request, mode=...)` plans required closures, resolves cached or compiled checks, searches supporting and challenging witnesses, and returns an `AssessmentResult | InvalidRequest | LimitExceeded`.
- `verify_derivation(request, derivation, mode=...)` checks a named proof tree without substituting alternative witnesses and returns a `DerivationResult | InvalidRequest | LimitExceeded`.

Both calls share one cumulative `Budget` (work, transient bytes, wall-clock seconds) and one exclusive execution slot for the lifetime of the `engine.operation()` context. An interrupted or resource-bounded evaluation never strengthens a conclusion.

## Package layout

| Subpackage / Module | Responsibility | Key Types |
| --- | --- | --- |
| [`models.py`](models.py) | Pure immutable graph inputs, derivations, and single-node check outcomes. | `Definition`, `Claim`, `Axiom`, `Proof`, `Refutation`, `VerificationRequest`, `Observation` |
| [`budget.py`](budget.py) | Cooperative work charging, transient memory reservations, and nested deadlines. | `Limits`, `Budget`, `BudgetExceeded` |
| [`_lean_syntax.py`](_lean_syntax.py) | Shared stdlib-only Lean 4.36 header import scanner, reserved roots, and filename/segment rules. | `RESERVED_ROOTS`, `MAX_LEAN_FILENAME_BYTES`, `extract_imports` |
| [`planning/`](planning/__init__.py) | Pure topological closure planning, module-scope collision checks, and inherited premise tracking. | `Plan`, `PlannedJob`, `PlanningFailure` |
| [`checking/`](checking/__init__.py) | Content-addressed `CheckKey` hashing, pin-protected cache lookups, replay/rebuild policy, and terminal dispute preservation. | `CheckSession`, `open_session`, `ArtifactChecker`, `CheckStore`, `Dispute` |
| [`evaluation/`](evaluation/__init__.py) | Pure stratified fixed-point solver for `assess()` and `check_derivation()`. | `AssessmentResult`, `AssessmentStatus`, `DerivationResult`, `DerivationStatus` |
| [`storage/`](storage/__init__.py) | Bounded `CheckStore` vaults (in-memory LRU and POSIX-hardened SQLite WAL + CAS blob disk cache). | `MemoryCheckStore`, `DiskCheckStore` |
| [`lean/`](lean/__init__.py) | Sandboxed Lean 4.36 `ArtifactChecker` (`bwrap` + cgroup v2 + `prlimit` on Linux, Seatbelt on macOS), binary replay bundles, pinned Mathlib validation, and bundled `_discovery_verify.lean`. | `LeanArtifactChecker`, `LeanCheckerConfig`, `SandboxConfig` |
| [`runtime/`](runtime/__init__.py) | Exclusive operation admission, search orchestration, per-attempt isolation, and lifecycle management. | `Engine`, `Verifier`, `LocalEngine`, `InvalidRequest`, `LimitExceeded` |

## Execution pipeline

1. **Pre-flight & warm-up:** Callers (such as `discovery_net.entrypoints._verification`) slice the relevant subgraph from the ledger, wrap backends with boundary observers (including P0 `Dispute` alerting), and call `checker.warm_up(budget=...)` eagerly before entering `engine.operation()`.
2. **Planning:** `Plan` computes per-artifact compilation order, checks intra- and cross-artifact module collisions (NFC case-folded, `<= 232`-byte `.lean` filenames, rejecting `_`, `_root_`, and reserved roots), and resolves mandatory prerequisite closures.
3. **Checking:** `CheckSession` hashes exact policy fingerprints and bound prerequisite instances into `CheckKey`s, pins cached records in `CheckStore`, enforces `reuse` / `replay` / `rebuild` / `rebuild_closure`, and promotes contradictory conclusive verdicts into terminal, non-evictable `Dispute` markers.
4. **Evaluation:** `assess()` and `check_derivation()` evaluate grounded support, refutation, open premises, and proof/refutation conflicts over the current context snapshot without performing I/O.
5. **Teardown:** Callers drain `engine.operation()`, then close in strict order: `engine.close()` → `checker.close()` → `store.close()`.

## What the verifier owns

These decisions from [#176](https://github.com/discovery-net/discovery_net/issues/176) describe the requirements an alternative implementation would need to meet.

- **Lean checks.** Keep the current `ArtifactChecker` backend and use Lean's kernel replay API. Discovery Net checks the target even when the proof has a different name or its type agrees only after reduction. It checks refutations against the negated claim and audits every declaration in a proof file.
- **Imports and scope.** The header scanner keeps planning independent of a Lean process. Python's `graphlib.TopologicalSorter` orders local imports. The persistent module index shares inherited names across branches and detects conflicting owners. Copying a dictionary per scope exceeds the [memory threshold for a 1,024-node chain](../../../benchmarks/planning_bench.py).
- **Bundles and storage.** The bundle format binds compiled files to their roles and dependencies. The store must protect records in active use and preserve conflicting verdicts for the same key as a permanent `Dispute`. A change to the checker source changes the policy fingerprint, so replay needs a fresh record even when the bundle format stays the same.
- **Limits.** Work, reserved bytes and elapsed time can each stop a check. Each compile or replay attempt carries its own budget in its execution context. Traversals share the batching rules in `budget.py` and keep pending charges local.

### Alternative checkers on Lean 4.36.0

The current backend needs the pinned Lean installation and the host sandbox. We maintain the checks for allowed assumptions, statement sealing and stable type identities. A replacement must also support cached replay and preserve these checks inside the sandbox.

- Lean 4.36.0 includes `lake comparator` and its exporter. Its [sandbox requires Linux and bubblewrap](https://github.com/leanprover/lean4/blob/v4.36.0/src/lake/Lake/CLI/Check.lean#L599-L621). It [compares exported statements by name](https://github.com/leanprover/lean4/blob/v4.36.0/src/lake/Lake/Check/Compare.lean#L67-L89). Using it for additional checks on matching examples is feasible. A general adapter would need to handle renamed proofs, reduction, refutations and declarations outside the selected export.
- [SafeVerify's dependencies](https://github.com/GasStationManager/SafeVerify/blob/b291b588a53999a7e837dda61c7dbfe8c550c814/lakefile.lean) include Mathlib and Lean CLI at 4.27. Adopting that revision would require porting its axiom collection to 4.36 and adapting its [disproof naming convention](https://github.com/GasStationManager/SafeVerify/blob/b291b588a53999a7e837dda61c7dbfe8c550c814/Main.lean#L70-L101).
