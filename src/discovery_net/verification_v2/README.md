# Standalone verification engine (`verification_v2`)

`discovery_net.verification_v2` is Discovery Net's standalone, stdlib-only verification engine powering `discovery-net verify`. See the [architecture diagram and rationale](https://github.com/discovery-net/discovery_net/issues/130#issuecomment-7875240142) and [behavioral specification](https://github.com/discovery-net/discovery_net/pull/135).

A caller supplies a finite `VerificationContext` and a `root` reference (or a named `Derivation`). All ledger discovery and slicing happens before calling the engine. Every module inside `verification_v2` depends exclusively on the Python standard library and internal `verification_v2` contracts—enforced statically by `tools/import_policy.py` and verified unmocked via `python3 -I -S`.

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
