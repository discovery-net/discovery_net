# Standalone verification prototype

This is the first integration step for [RFC 0004, revision 4](https://github.com/discovery-net/discovery_net/blob/0e1806aa4e3f150947405f72467309227c629a7d/docs/rfcs/0004-standalone-lean-verification.md).
It answers questions about a finite graph given **assumed outcomes of local checks**.
The test checker supplies these outcomes. Every report carries
`assurance="experimental"`. Even a `verified` assessment has no authority to
publish a certificate, promote an import, or change the graph. Production callers
still use the existing verifier.

## A question that distinguishes local checking from inference

Consider a claim B with a proof S. Check B and S, then remove S while keeping the
same engine and its cache. Under the fixture's successful local checks the
answers are as follows.

| Supplied graph | Request | Expected assessment |
| --- | --- | --- |
| B and S | `verify_local(B)` | B is well formed. This question stops at its required inputs. |
| B and S | `verify(B)` | B is verified through S. |
| B and S | `verify_route(B, Route(S.ref))` | The selected route closes. Another proof cannot fill a gap in S. |
| B and S | `verify(S)` | S checks against its target B. |
| B alone | `verify(B)` | B is well formed and open even while S is cached. |

Here B and S stand for requests with the indicated root. See the
[executable examples](../tests/v2_integration/test_pointed_graph.py) for full
values. They also cover a refuted premise, a conflicting pair, an independent
repair and a circular argument.

## Review order

All paths below are relative to [the standalone package](../src/discovery_net/verification_v2).
It imports its own modules and the Python standard library. The caller resolves
all graph data before each request. No callback can discover another vertex.

| Files | Responsibility |
| --- | --- |
| `contracts.py`, `context.py`, `selection.py` | Admit immutable inputs, bound sizes, reject ambiguous names and construct the only reverse witness index. |
| `planning.py` | Check edge roles, mandatory cycles, module scopes and simple Lean import headers for each requested closure. |
| `evaluation.py` | Compute grounded support, refutations, unresolved challenges, conflicts and exact citations. This is the sole inference implementation. |
| `identity.py`, `evidence.py`, `storage.py` | Bind synthetic checks to sources and checked parent instances. Cache bounded local observations in memory. Never cache a graph conclusion. |
| `resources.py`, `api.py`, `coordinator.py` | Share an admission domain and operation budget, acquire relevant observations and return one scoped report. |

An explicit operation belongs to its entering thread. Each call may tighten its
limits. A replay-only operation never invokes the execution port. With no binary
store, replay reports missing evidence. Rebuild modes exercise forced local checks
through the test port. Retained disputes preserve both results. A previous result
that has already been evicted cannot be compared with a later check.

## Reproduce the checks

From a development checkout, run the Python tests with the default fixture port.

```sh
python -m pytest -q tests/test_verification_v2.py tests/test_v2_*.py tests/v2_integration
```

The [fixed Lean experiment](verification-v2-feasibility.md) is opt-in. On a trusted
checkout with the pinned Lean installation, set `DISCOVERY_NET_RUN_V2_PROBE=1`
for the command above. The probe accepts no submission input.

- The evaluator is compared with a set-based reference and a three-valued model
  on 73,984 two-head graphs. Agreement on this finite class gives regression
  coverage. A general soundness proof remains open.
- Warm search is compared with the full set of local outcomes on 512 questions.
  Each comparison checks the selected claim and its conflicts. A disconnected
  contradiction need never be visited.
- [Operation tests](../tests/v2_integration/test_operations.py) exercise admission,
  cumulative work, forced checks, early rejection and expanding premise sets.
  [DN008](../tools/import_policy.py) checks imports even inside functions and
  typing guards. The package also runs in a subprocess without site packages.

## What still blocks production

1. **Establish complete input coverage.** The probe replayed one declaration
   after omitting five declarations and all extensions in ordinary and multipart
   fixtures. Require an independently checked, bounded decoding path for the
   exact module parts, dependencies, target, helpers, extensions and seals.
   Reject unsupported coverage before any trusted result can be issued.
2. **Confine execution.** The current header scan recognizes simple module
   names, supplied sources and Init/Std. It does not establish installed library
   identity or actual compiler imports. Work and memory reservations are
   cooperative estimates. Prove the host isolation, aggregate limits, scheduling
   under slow prerequisites and cleanup guarantees on delegated Linux.
3. **Bind and persist evidence.** Specify the authenticated response, issuance,
   replay and storage formats once the trust boundary is established. Test
   corruption, restart, eviction, disagreement and reproduction with real evidence.
4. **Integrate separately.** Expose a production factory and adapt SDK and CLI
   consumers only after the applicable RFC acceptance tests pass. This prototype
   leaves the ledger, validator and operator interfaces unchanged.
