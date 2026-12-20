# Standalone verification contracts

This directory contains type declarations only. The installed package continues to use
`discovery_net.verification`. See the [architecture diagram and rationale](https://github.com/discovery-net/discovery_net/issues/130#issuecomment-7875240142)
and the [proposed behavioral requirements](https://github.com/discovery-net/discovery_net/pull/135).

A caller supplies a finite context and a root. A derivation can additionally name the
proof and the witnesses that discharge its premises. All discovery happens before the call.
Only the Python standard library and this package belong in the verifier's imports.

## Verifying a claim and checking a derivation

Callers enter `engine.operation()` to obtain a scoped [`Verifier`](runtime/__init__.pyi).
The runtime uses the internal [`Evaluator`](evaluation/__init__.pyi) to reason over a
fixed snapshot of observations.

- `verify(request)` uses `assess(request)` to return an `AssessmentResult`.
- `verify_derivation(request, derivation)` uses `check_derivation(request, derivation)`
  to return a `DerivationResult`. Callers that want both on the same cache and
  budget run both calls inside one `engine.operation()` block.

Both results expose a `status` and the relevant mathematical premises. The future
implementation must bound evaluation work and memory within the operation budget
and support cancellation. An interrupted evaluation must never strengthen a
conclusion. The accounting mechanism remains open.

Candidate discovery and completeness reporting are deferred until search and
scheduling are implemented. The engine will need to know which checks could change
a conclusion and which could add to its explanation. A defeated premise can settle
a failure while another premise remains unchecked. Conversely, missing evidence
can leave the outcome unsettled even when no further checks can run.

## Where to implement and test a change

| Owner | Responsibility | First independent example |
| --- | --- | --- |
| [Models](models.pyi) | Define immutable graph inputs, derivations and local check outcomes. | Removing a proof from `VerificationContext` changes the graph independently of cached records. |
| [Runtime](runtime/__init__.pyi) | Own exclusive execution, search, retries and the lifetime of one operation. | Two calls inside one operation share one budget and one exclusive run slot. |
| [Budget](budget.pyi) | Account for cumulative work and live reservations across calls. | Spending 10 units and failing after another 60 leaves at most 30 of 100. |
| [Planning](planning/__init__.pyi) | Resolve prerequisites, comparison scopes, source order and inherited premises. | If A imports Z, compile Z first regardless of input order. |
| [Checking](checking/__init__.pyi) | Resolve cached results, enforce replay/rebuild policy and preserve disputes. | Replay preserves a disputed parent and invokes no compiler. |
| [Evaluation](evaluation/__init__.pyi) | Assess the root and check the selected derivation independently. Keep inference private. | A defeated premise invalidates the cited derivation even when another proof succeeds. |
| [Lean](lean/__init__.pyi) | Implement `ArtifactChecker`. Keep isolation, compilation and independent validation private. | A compiled proof of a different proposition fails its binding. |
| [Storage](storage/__init__.pyi) | Implement `CheckStore`. Retain records and pins under a finite allowance. | A second conflicting result preserves both observations. |

## Handing work between modules

1. The runtime opens an exclusive operation before expensive preparation. One budget
   covers planning, checking and evaluation. A probe includes its prerequisites.
   Exhaustion of the enclosing operation stops further checks.
2. The runtime selects work within the supplied context. Planning supplies the
   mandatory jobs in order. Metadata inspection costs work even if a candidate
   cannot run.
3. Checking resolves each planned job against exact prerequisite bindings. A cache
   hit, missing binding or recorded dispute returns immediately without running the
   checker backend. Otherwise, Checking compiles or replays through `ArtifactChecker`
   and records any contradiction against the pinned baseline.
4. Evaluation then reconsiders the question over the updated observations.
   Removing a proof from the context removes its support even if the store still
   contains its record.

[Checker and storage backend interfaces](checking/backends.pyi) belong to their consumer.
The runtime binds trusted implementations to its operation. Callers supply no
capabilities in their requests. The Lean and storage packages reserve names for
future adapters. Bundle layout, durable schemas and production assurance remain open.

Replace a stub with its implementation when that module has its own tests. Remove
the corresponding `.pyi` so that it cannot mask the implementation during type
checking. Follow the [docstring style guide](../../../docs/docstrings.md) when
writing public contracts. Revisit the distribution exclusions only when a runtime
API is ready.
