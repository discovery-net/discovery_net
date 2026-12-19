# Standalone verification contracts

This directory contains type declarations only. The installed package continues to use
`discovery_net.verification`. See the [architecture diagram and rationale](https://github.com/discovery-net/discovery_net/issues/130#issuecomment-7875240142)
and the [proposed behavioral requirements](https://github.com/discovery-net/discovery_net/pull/135).

A caller supplies a finite context and a root. A route can additionally name the proof
and the witnesses that discharge its premises. All discovery happens before the call.
Only the Python standard library and this package belong in the verifier's imports.

## Where to implement and test a change

| Owner | Responsibility | First independent example |
| --- | --- | --- |
| [Engine](engine/__init__.pyi) | Own admission, search, retries and the lifetime of one operation. | A busy worker leaves the optional attempt available. A later proof can still run. |
| [Budget](resources.pyi) | Account for cumulative work and live reservations across calls. | Spending 10 units and failing after another 60 leaves at most 30 of 100. |
| [Planning](planning/__init__.pyi) | Resolve prerequisites, comparison scopes, source order and inherited premises. | If A imports Z, compile Z first regardless of input order. |
| [Assessment](assessment/__init__.pyi) | Derive ordinary and selected conclusions from the same observations. Keep inference private. | One proof can establish the claim while a defeated premise invalidates the cited route. |
| [Evidence](evidence/__init__.pyi) | Bind the selected set once, decide eligibility and reconcile disagreements. | Replay preserves a disputed parent and invokes no compiler. |
| [Lean](lean/__init__.pyi) | Implement `Execution`. Keep isolation, compilation and independent validation private. | A compiled proof of a different proposition fails its binding. |
| [Storage](storage/__init__.pyi) | Implement `EvidenceStore`. Retain records and pins under a finite allowance. | A second conflicting result preserves both observations. |

## Handing work between modules

1. The engine admits an operation before expensive preparation. It gives planning,
   assessment and evidence scoped views of the same budget. A probe includes its
   prerequisites. Exhaustion of the enclosing operation stops further dispatch.
2. Assessment identifies relevant questions. The engine selects one. Planning
   supplies the mandatory jobs in order. Metadata inspection costs work even if
   the candidate cannot run.
3. Evidence prepares each job. A hit, missing binding or dispute can return an
   observation immediately. Only a pending check needs dispatch. The engine
   counts an optional attempt on its first actual dispatch. A busy response is
   neither an observation nor a consumed attempt.
4. Evidence reconciles the result with the pinned baseline. Assessment can then
   reconsider the question. Removing a proof from the context removes its support
   even if the store still contains its record.

[Execution and storage interfaces](evidence/ports.pyi) belong to their consumer.
The engine binds trusted implementations to its operation. Callers supply no
capabilities in their requests. The Lean and storage packages reserve names for
future adapters. Bundle layout, durable schemas and production assurance remain open.

Replace a stub with its implementation when that module has its own tests. Remove
the corresponding `.pyi` so that it cannot mask the implementation during type
checking. Revisit the distribution exclusions only when a runtime API is ready.
