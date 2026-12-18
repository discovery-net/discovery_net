# Lean Verification Engine Architecture

This document describes the clean-room architecture, trust boundaries, stage contracts, and module ownership of `discovery_net.verification` (tracking [#130](https://github.com/discovery-net/discovery_net/issues/130), [#105](https://github.com/discovery-net/discovery_net/issues/105), and [#69](https://github.com/discovery-net/discovery_net/issues/69)).

All outcomes produced by this package are **off-consensus local evidence**. Canonical wire bytes, signed artifact identities, consensus grammar validation, transaction acceptance, deterministic ledger replay, and application hashes remain untouched.

## Pipeline flow

```mermaid
flowchart TD
    S["Signed contribution + ContributionSource"] --> N["planner.normalize_snapshot → VerificationSnapshot"]
    N --> P["planner.plan_closure (iterative O(V + E)) → VerificationPlan"]
    P --> I["evidence.resolve_plan_identities → EvidenceIdentity + build_digest"]
    I --> R{"EvidenceStore lookup (unless reproduce_from_source)"}

    R -->|"Certificate hit (exact EvidenceIdentity)"| CERT["LocalCertificate (0 compile, 0 replay, 0 workspace)"]
    R -->|"Compiled bundle hit (same build_digest, new checker)"| INT["artifacts.validate_artifact_integrity (manifest-bound)"]
    R -->|"Miss or explicit source reproduction"| COMP["compiler.compile_artifact_files (CompilationWorkspace + OS sandbox)"]

    COMP --> INT
    INT -->|"IntegrityCheckedBundle"| REP["checker.replay_certificate (ephemeral CheckerWorkspace)"]
    REP --> CERT

    CERT --> EV["evaluator.evaluate(snapshot, certificates, attempts, target_ref)"]
    EV -->|"demands empty or budget exhausted"| RES["VerificationResult"]
    EV -->|"EvidenceDemand (open statement witness)"| EXT["plan.extend(witness_ref) → acquire witness"]
    EXT --> I
```

### Tracing the four execution paths

1. **Eligible certificate hit:** `LeanVerifier.verify` normalizes the source into a `VerificationSnapshot`, builds the required closure once via `plan_closure`, resolves `EvidenceIdentity` and `build_digest` via `resolve_plan_identities`, and checks `EvidenceStore.lookup_certificate`. On an exact match (same artifact, upstream identities, Lean version, Mathlib fingerprint, checker digest, and compiler flags) when all referenced artifacts remain present in the snapshot, the `LocalCertificate` is reused with **zero compilation, zero kernel replay, zero workspace allocation, and zero checker build**.
2. **Compiled bundle reuse (e.g., checker upgrade):** Because `EvidenceIdentity` includes `checker_digest` while `build_digest` intentionally excludes `checker_digest` and `target`, upgrading the trusted kernel checker misses `LocalCertificate` but hits `CompiledBundle` in `EvidenceStore`. The coordinator validates the bundle against the newly derived `ExpectedBundleManifest` via `validate_artifact_integrity` and runs `replay_certificate` under the new checker with **zero Lean compilation and zero compilation workspace allocation**. If a cached bundle fails integrity validation on disk, it is evicted once and rebuilt cleanly from source; fresh build integrity failures stop immediately without retrying.
3. **Cold build / explicit source reproduction:** Missing both caches—or calling `LeanVerifier.verify(..., reproduce_from_source=True)` or `evidence.compile_and_verify(SourceBuildRequest(...))`—allocates a fresh `CompilationWorkspace`, compiles ordered `.lean` files under `ExecutionPlan.for_compilation` (OS-sandboxed), copies regular outputs without following symlinks into a content-keyed `TrustedArtifactSlot`, validates them against `ExpectedBundleManifest` via `validate_artifact_integrity`, and replays them in an ephemeral `CheckerWorkspace` via `replay_certificate`.
4. **Pure mathematical evaluation and demand-driven candidate acquisition:** Once the required closure has local evidence, the coordinator invokes `evaluator.evaluate(snapshot, certificates, attempts, target_ref)`—a 100% pure deterministic Horn-clause fixed-point evaluator with zero filesystem, subprocess, Lean, cache, or clock access. If an open `STATEMENT` (target or assumption) still has unevaluated candidate witnesses (`PROOF` or `REFUTATION`), `evaluate` returns ordered `EvidenceDemand` items; the coordinator transactionally extends the `VerificationPlan` via `plan.extend(witness_ref)`, acquires only the demanded closure, and re-runs `evaluate` until settled or bounded.

## Execution configuration vs. evidence identity

| Concern | Owner | Invalidates `EvidenceIdentity`? | Invalidates `build_digest`? |
| --- | --- | --- | --- |
| Temporary workspace root, `HOME`, `TMPDIR`, redaction paths | `CompilationWorkspace`, `CheckerWorkspace`, `ExecutionPlan` | No | No |
| Per-attempt timeout, overall deadline, closure caps, worker ID | `ResourcePolicy`, `ExecutionPlan` | No (operational failure yields `UNVERIFIABLE`, never cached) | No |
| Signed artifact (`kind`, `LeanSpec`, file contents) | `contribution_evidence_digest` | Yes | Yes |
| Pinned Lean toolchain version | `EnvironmentFingerprint.toolchain_digest` | Yes | Yes |
| Pinned Mathlib revision and packages | `EnvironmentFingerprint.mathlib_digest` | Yes | Yes |
| Semantic compiler flags (`DEFAULT_COMPILER_FLAGS`) | `EnvironmentFingerprint.compiler_flags` | Yes | Yes |
| Upstream dependencies and assumptions | `ResolvedIdentities` | Yes | Yes |
| Target statement identity | `EvidenceIdentity.dependency_digests` | Yes | No (re-checked during kernel replay) |
| Trusted kernel checker source digest | `EnvironmentFingerprint.checker_digest` | Yes | No (enables re-replay without recompiling) |

## Layered module ownership (strictly acyclic DAG)

Dependencies flow strictly downward from Layer 7 to Layer 0. `tools/import_policy.py` enforces that `discovery_net.verification` never imports `entrypoints`, `inspector`, `research`, `graphql`, `indexing`, `node`, or `wire`, and runtime import-boundary tests additionally verify that importing `discovery_net.verification` does not load `discovery_net.ledger` or `grpc`.

| Layer | Module | Single authoritative owner for |
| --- | --- | --- |
| L0 | `certificates.py` | Pure immutable DTOs (`VerificationResult`, `EnvironmentFingerprint`, `EvidenceIdentity`, `ExpectedBundleManifest`, `CompiledBundle`, `IntegrityCheckedBundle`, `LocalCertificate`, `AttemptRecord`, `OleanEntry`, `ResourcePolicy`, `PipelineCounters`, `FailureKind`, `ArtifactIntegrityError`) and structural `ContributionSource` protocols. Zero I/O or subprocesses. |
| L1 | `_mathlib.py` | Pinned Mathlib installation validation, library roots, reserved namespaces, and fail-closed semantic fingerprint. |
| L1 | `_checker_source.py` | Trusted Lean kernel checker source loading (`_discovery_verify.lean` and runner wrapper). |
| L2 | `artifacts.py` | `LeanModuleLayout`, manifest-bound `validate_artifact_integrity` (single-fd `O_RDONLY \| O_NOFOLLOW` + `fstat` + SHA-256 + unlisted disk companion audit), digest-deduped `collect_upstream_oleans`, `materialize_oleans`, `copy_regular_file_nofollow`, and symlink-safe tree permission helpers (handling `0o000` subdirs). |
| L2 | `sandbox.py` | `SandboxPaths` (with resolved `library_paths` and control-character rejection) and OS sandbox wrapping (macOS Seatbelt / Linux `bwrap`), failing closed unless `allow_unsandboxed=True`. |
| L2 | `process_limits.py` | `ProcessRunRequest`, wall/deadline clamping, diagnostic path redaction, subprocess execution, and process-group teardown. |
| L3 | `workspace.py` | `CompilationWorkspace`, `compilation_workspace()`, ephemeral `CheckerWorkspace`, `checker_workspace()`, and content-keyed `SessionStorageLayout` / `TrustedArtifactSlot`. |
| L3 | `execution.py` | Role-specific `ExecutionPlan` (`for_compilation`, `for_checker`, `for_sandbox_probe`) and `run_planned_process`. Keeps filesystem readability separate from `LEAN_PATH` importability and keeps compiler execution isolated from checker directories. |
| L4 | `toolchain.py` | Three-stage lazy discovery: `identify_lean_version` / `identify_environment` (cheap metadata), `resolve_toolchain_paths`, `build_checker_runtime` (lazy, skipped on certificate hits), and `ensure_sandbox_probed`. |
| L4 | `compiler.py` | Iterative intra-artifact import ordering (`order_artifact_lean_files`), output symlink checks, and isolated compilation into trusted slots. |
| L4 | `checker.py` | Manifest-bound `replay_certificate` (environment/target binding, ephemeral `checker_workspace()`, strict response schema validation, statement sealing). Never imports `compiler.py`. |
| L5 | `planner.py` | 100% pure `VerificationSnapshot`, `normalize_snapshot`, iterative `O(V + E)` `plan_closure`, and atomic transactional `VerificationPlan.extend()`. Zero filesystem, subprocess, or `artifacts.py` imports. |
| L5 | `evaluator.py` | 100% pure iterative Horn-clause fixed-point `evaluate(snapshot, certificates, attempts, target_ref) -> EvaluationOutcome(result, demands)`. Zero filesystem, subprocess, cache, or clock dependencies. |
| L5 | `evidence.py` | `ResolvedIdentities`, `resolve_plan_identities`, `build_expected_manifest`, positive-only `EvidenceStore`, and standalone `compile_and_verify`. |
| L6 | `lean4.py` | Thin public `LeanVerifier` compatibility facade, `_LazyEnvironment`, `VerifierRuntime` injection hooks, iterative upstream bundle acquisition, and demand-driven evaluation loop. |
| L7 | `__init__.py` | Stable public SDK re-exports (`__all__`). |

## Where to make future changes

| Question | Exact module and entry point |
| --- | --- |
| Where would I change dependency validation? | `planner.py` (`_validate_node_inputs`, `_validate_edge`, `_register_namespaces`, `plan_closure`) |
| Where would I add a new resource limit? | `certificates.py` (`ResourcePolicy`, `FailureKind`) + enforcement in `planner.py` (graph caps) or `process_limits.py` / `sandbox.py` (process/OS limits) |
| Where would I implement persistent caching? | `evidence.py` (`EvidenceStore` backed by SQLite/disk) + `workspace.py` (`SessionStorageLayout` persistent root) |
| Where would I invalidate a certificate? | `certificates.py` (`EVIDENCE_SCHEMA_VERSION`, `EvidenceIdentity`) or `evidence.py` (`EvidenceStore.lookup_certificate`, `resolve_identities`) |
| Where would I independently replay an artifact? | `artifacts.py` (`validate_artifact_integrity`) followed by `checker.py` (`replay_certificate`) — zero compiler dependency |
| Where would I change mathematical inference? | `evaluator.py` (`evaluate`, `_compute_graph_state`, `_synthesize_result`, `_collect_demands`) |
| Where would I introduce parallel execution? | `lean4.py` (`_acquire_refs` executing independent topological levels from `VerificationPlan` into distinct `CompilationWorkspace` / `CheckerWorkspace` instances) |
| Where would I investigate repeated work? | `certificates.py` (`PipelineCounters.as_dict()`) injected via `VerifierRuntime(counters=...)` |

## Downstream PR scope

The following `#130` and `#69` follow-ups intentionally remain for dedicated subsequent PRs rather than adding speculative abstractions here:
- Bounded stdout/stderr streams, memory/PID/tmpfs/cgroup v2 enforcement, separately sandboxed kernel checker execution, and live Linux `bwrap` CI (`#69`).
- Persistent local certificate and compiled-bundle cache with disk eviction and integrity checks (`#130`).
- Fair candidate scheduling, bounded background verification worker pools, parallel branch execution, and read-only verification status queries (`#130`).
