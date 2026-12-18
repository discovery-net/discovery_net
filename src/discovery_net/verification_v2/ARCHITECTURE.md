# Lean verification v2

The CLI uses `discovery_net.verification_v2` directly. The previous package's
public imports forward here. Its old implementation is retained for comparison.
Neither verification nor reuse affects transaction acceptance or ledger replay.

## Follow a request

```mermaid
flowchart TD
    S[One snapshot] --> P[Plan required dependencies]
    P --> R{Eligible local evidence?}
    R -->|Certificate| E[Evaluate the live graph]
    R -->|Compatible bundle| I[Check integrity]
    R -->|Miss| C[Sandboxed compilation]
    C --> I
    I --> K[Separate sandboxed kernel replay]
    K -->|Accepted| E
    E -->|Missing witnesses| W[Select alternatives]
    W -->|Only new edges| P
    E -->|Settled| V[Local result]
```

1. [The API](api.py) takes one snapshot. The index and committed ledger expose
   the same read operation. Mapping callers are copied. The planner never reads
   a mutable index between stages.
2. [Planning](plan.py) separates mandatory references from possible witnesses.
   A job shares its parents with other jobs. Importing an assumption exposes
   its sealed statement. A target is checked separately and never becomes a
   compiler import simply because a proof names it.
3. [The coordinator](coordinator.py) walks each new batch in prerequisite order.
   It hands the [evaluator](evaluation.py) certificates and explicit attempts.
   It selects one alternative per live goal in snapshot order, up to 16 per
   pass. Only the coordinator reads the candidate index. The evaluator traces
   known evidence and reports which goals are still open to proof or challenge.
4. [The resolver](evidence.py) alone chooses between reuse, kernel replay and
   compilation. Only a successful locally checked result enters the private
   store. Its lifetime ends at `close()`. Replacing the ledger causes a new
   plan and a new inference pass even when some certificates remain eligible.
5. [The evaluator](evaluation.py) tracks the unsatisfied premises of each
   witness. A grounded proof releases its dependents. A cycle without a seed
   releases nothing. A challenge can invalidate a premise on a support path.
   Other witnesses remain available. A custom axiom stays an explicit premise.
   An interrupted check supplies no mathematical rejection.

## Evidence and execution

The build digest records the signed reference, contents, role, declaration,
target, ordered and typed dependencies, Lean build, Mathlib pin and compiler
flags. The certificate digest also binds the checker source and upstream
certificate identities. Budgets and paths are execution inputs. The operator
is responsible for providing immutable toolchain and Mathlib installations for
the lifetime of a verifier. Reopen it after changing either installation.

| Operation | Entry point | What succeeds |
| --- | --- | --- |
| Integrity only | [validate_integrity](artifacts.py) | The bundle agrees with its expected build, module order, size and content digests. |
| Independent replay | [replay](replay.py) | The local checker accepts the compiled declarations against the planned target and authorized imports. |
| Reproduction | [Resolver.compile_and_verify](evidence.py) | Recompile the requested job from pinned source and use the same integrity and replay path. |
| Inference only | [evaluate](evaluation.py) | Derive status from a snapshot and its current eligible evidence without I/O. |

The store accepts only local outputs. Matching hashes alone cannot establish
that an external binary was compiled from specific source. Before accepting
remote or persistent bundles, add authenticated manifests, trust-policy
eligibility and recovery tests. The current store is in memory and byte-bounded.
An active request retains its own dependencies under an additional aggregate cap.

## Where to make changes

| Change | Owner |
| --- | --- |
| Directory layout, lifetime and search paths | [execution.py](execution.py) |
| OS grants and process limits | [sandbox.py](sandbox.py) and [process.py](process.py) |
| Trusted discovery and checker build | [toolchain.py](toolchain.py) and [mathlib.py](mathlib.py) |
| Source ordering, pins and graph validation | [plan.py](plan.py) |
| Compiler invocation | [compiler.py](compiler.py) |
| Module layout, companions and bounded reads | [artifacts.py](artifacts.py) and [files.py](files.py) |
| Kernel protocol and theorem checking | [replay.py](replay.py) and [checker.lean](checker.lean) |
| Reuse, scheduling and inference | [evidence.py](evidence.py), [coordinator.py](coordinator.py) and [evaluation.py](evaluation.py) |

The compiler and checker each get a disposable workspace. Their readable
inputs and Lean search paths differ. Compiled files leave the workspace as
bounded immutable bytes. The checker obtains the permitted assumptions from
the plan and the sealed outputs from upstream replay.

## Costs and limits

Snapshot ingestion scales with the submitted view. For a fixed closure, the
planner visits each new vertex and direct edge once, using O(V + E) graph
storage. This bound excludes source hashing, disambiguating duplicate names
in overlapping target scopes, materializing transitive imports and running
Lean. A long chain can still require quadratic total import bytes on a cold
build. Each evaluator pass can revisit previously collected witnesses.
Use `LeanVerifier.counts` to separate plan visits, cache hits, workspaces,
compiler calls, integrity checks, kernel replays and evaluation passes.

Persistent caching, fairness across many candidates, concurrent workers,
and replay of peer-provided files are separate work under #69 and #130.
