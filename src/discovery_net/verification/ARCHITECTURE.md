# Lean Verification Pipeline Architecture

This document maps the internal pipeline, trust boundaries, and module ownership of `discovery_net.verification` (tracking [#130](https://github.com/discovery-net/discovery_net/issues/130), [#105](https://github.com/discovery-net/discovery_net/issues/105), and [#69](https://github.com/discovery-net/discovery_net/issues/69)).

All verification outcomes produced by this package are **off-consensus local evidence**. Canonical wire bytes, signed artifact identities, graph grammar validation, transaction acceptance, ledger replay, and application hashes are untouched.

## Pipeline flow

```mermaid
flowchart TD
    A[Signed contribution + ContributionLookup / LedgerSnapshot] --> B[closure.check_closure_invariants]
    B --> C[lean4.resolve_evidence_identity]
    C --> D{Eligible cached VerifiedNode?}
    D -->|Match: identical EvidenceIdentity| R[Reuse VerifiedNode without workspace allocation]
    D -->|Miss or explicit source reproduction| E[workspace.compilation_workspace]
    E --> F[execution.ExecutionPlan.for_compilation]
    F --> G[compiler.compile_artifact_files]
    G --> H[artifacts.validate_artifact_integrity]
    H -->|IntegrityCheckedArtifact| I[execution.ExecutionPlan.for_checker]
    I --> J[checker.replay_artifact]
    J --> K[VerifiedNode with EvidenceIdentity]
    K --> L[lean4 assumption discharge & VerificationResult]
```

### Tracing the four execution paths

1. **Cold build (source reproduction):** `LeanVerifier._compile_and_verify_node` validates the closure (`closure.py`), resolves `EvidenceIdentity` (`lean4.resolve_evidence_identity`), and calls `compile_and_verify_artifact`. That allocates a disposable `CompilationWorkspace`, compiles each ordered `.lean` file under `ExecutionPlan.for_compilation`, copies regular outputs into a `TrustedArtifactSlot`, validates them with `validate_artifact_integrity`, and runs `replay_artifact` under `ExecutionPlan.for_checker`.
2. **In-session certificate hit:** Before allocating a workspace, `_try_reuse_cached_node` verifies that the cached `VerifiedNode.evidence_identity` matches the newly resolved `EvidenceIdentity` (signed artifact inputs, toolchain, Mathlib fingerprint, checker digest, compiler flags, and upstream identities). If compatible, the node is returned immediately with zero workspace allocations, compiler invocations, or kernel replays. If the checker digest or any semantic input changed, reuse is rejected fail-closed.
3. **Compiled-file validation & independent kernel replay:** A caller holding compiled `.olean` files (such as a future persistent artifact cache or independent auditor) validates layout, regular file types, companion adjacency (`.olean.server`, `.olean.private`), sizes, and SHA-256 digests via `artifacts.validate_artifact_integrity(bundle)` without invoking Lean. Passing integrity yields an `IntegrityCheckedArtifact` (file authenticity only, not mathematical truth), which is passed directly to `checker.replay_artifact(...)` without importing or calling `compiler.py`.
4. **Explicit source reproduction:** Calling `compile_and_verify_artifact(SourceReproductionRequest(...))` always compiles pinned source in a fresh `CompilationWorkspace`, runs `validate_artifact_integrity`, and runs `replay_artifact` without consulting any cached verdict.

## Execution configuration vs. evidence identity

| Concern | Owner | Invalidates mathematical evidence? |
| --- | --- | --- |
| Temporary workspace root, `HOME`, `TMPDIR`, redaction paths | `CompilationWorkspace`, `ExecutionPlan` | No |
| Per-attempt timeout override, overall deadline, resource caps | `ResourcePolicy`, `ExecutionPlan` | No (incomplete attempts yield `UNVERIFIABLE`, never `FAILED`) |
| Signed artifact (`kind`, `LeanSpec`, file contents) | `EvidenceIdentity.artifact_digest` | Yes |
| Pinned Lean toolchain version | `EvidenceIdentity.toolchain_digest` | Yes |
| Pinned Mathlib revision and packages | `EvidenceIdentity.mathlib_digest` | Yes |
| Trusted kernel checker source digest | `EvidenceIdentity.checker_digest` | Yes |
| Semantic compiler flags (`DEFAULT_COMPILER_FLAGS`) | `EvidenceIdentity.compiler_flags` | Yes |
| Role-aware upstream dependencies, assumptions, and target | `EvidenceIdentity.dependency_digests` | Yes |

## Module ownership and dependency direction

Dependencies flow strictly downward (acyclic):

| Module | Single authoritative owner for |
| --- | --- |
| `certificates.py` | Immutable result/evidence types (`VerificationResult`, `EvidenceIdentity`, `VerifiedNode`, `OleanEntry`, `ResourcePolicy`, `PipelineCounters`, `FailureKind`). Zero subprocess, SQLite, or filesystem I/O. |
| `_mathlib.py` | Pinned Mathlib revision verification, library roots, reserved namespaces, and path-independent semantic fingerprint. |
| `artifacts.py` | `LeanModuleLayout` (module ↔ `.lean`/`.olean`/`.olean.server`/`.olean.private`), `validate_artifact_integrity`, `CompiledArtifactBundle` → `IntegrityCheckedArtifact`, `collect_upstream_oleans`, `materialize_oleans`, `copy_regular_file_nofollow`, and symlink-safe tree permission helpers. |
| `sandbox.py` | `SandboxPaths` and host OS sandbox wrapping (macOS Seatbelt / Linux `bwrap`), failing closed unless `allow_unsandboxed=True`. |
| `process_limits.py` | `ProcessRunRequest`, wall/CPU deadline clamping, subprocess execution, diagnostic path redaction, and process-group teardown. |
| `workspace.py` | `CompilationWorkspace`, `compilation_workspace()` lifecycle context manager (allocation, staging, read-only input lock, symlink-safe restore, guaranteed cleanup), `SessionStorageLayout`, and `TrustedArtifactSlot`. |
| `execution.py` | Role-specific `ExecutionPlan` (`for_compilation`, `for_checker`, `for_sandbox_probe`) and `run_planned_process`. Keeps filesystem readability independent of `LEAN_PATH` import eligibility. |
| `toolchain.py` | Lazy Lean/Mathlib discovery, `compute_checker_digest`, OS sandbox probe, and trusted kernel checker build. |
| `closure.py` | Iterative closure invariant checks (cycles, pinned toolchain parity, module collisions, reserved Mathlib roots). |
| `compiler.py` | Intra-artifact topological compile ordering and isolated module compilation into trusted output directories. |
| `checker.py` | Typed checker payloads, `replay_artifact` (including statement sealing), and structured response parsing. Does not import `compiler.py`. |
| `lean4.py` | Public `LeanVerifier` compatibility facade, `resolve_evidence_identity`, `compile_and_verify_artifact`, and assumption-discharge orchestration. |

## Stage instrumentation

`PipelineCounters` provides lightweight, zero-dependency operation counts (`closure_visits`, `session_cache_hits`, `workspace_allocations`, `compiler_invocations`, `integrity_checks`, `kernel_replays`) so tests and future performance investigations can inspect work per stage independently of wall-clock latency.

## Downstream PR scope

The following `#130` / `#69` capabilities intentionally build on top of this foundation in subsequent PRs rather than living speculatively here:
- Bounded subprocess streams, memory/PID/tmpfs/cgroup v2 enforcement, separately sandboxed kernel checker, and live Linux CI (next runtime-limits PR).
- Persistent local certificate store, compiled-bundle `.olean` cache, and pure fixed-point assumption evaluation (certificates/evaluation and cache PRs).
- Fair candidate scheduling, background worker pool, and read-only cached status queries (workers PR).
