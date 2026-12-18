# verification_v2 · A standalone Lean verifier

**RFC 0004 · Proposed implementation specification · Revision 4 · 18 December 2026**
**Target** Python 3.12+ and Lean 4.36.0. The core is specified in §§1–9. [Appendix A](#appendix-a-discovery-net-integration) is for the integration engineer.

[Request](#1-verification-contract) · [Example](#2-worked-example) · [Semantics](#3-mathematical-contract) · [Modules](#4-architecture) · [Sequence](#5-request-lifecycle) · [Trust](#6-trust-and-verifiability) · [Limits](#7-resource-containment) · [Storage](#8-local-evidence) · [Tests](#9-acceptance)

## 1. Verification contract

**Given a finite graph of mathematical artifacts and a reference into it, what can a local Lean checker establish about that point, and under which assumptions?**

```python
report = verifier.verify(VerificationRequest(context=graph, root=claim_ref))
```

The input is a *pointed graph* $(G,r)$, with $r$ a vertex of $G$. A caller supplies the graph as immutable values. The verifier defines the vocabulary, validates the edges, checks the mathematics and returns an explanation. Its answer is scoped to $G$. Every mathematical input needed for the question crosses this one boundary.

| Change | Effect |
|---|---|
| Select another root in the same graph | Ask a different question about the same evidence. |
| Add a proof to the graph while keeping the root | The conclusion can change while prior local checks remain reusable. |
| Present the original graph again after checking the larger graph | Recover the original conclusion. A cached proof outside the supplied graph has no deductive effect. |
| Replace the software that assembled the graph | Equivalent input under the same policy and outcomes yields the same mathematical result. |

**Dependency direction.** The engine owns its input, output, mathematical semantics and the narrow interfaces it needs to run Lean and retain evidence. The caller depends on that contract. The package imports only its own modules and the Python standard library. It has no runtime or typing dependency on its caller. The caller performs all source discovery before invoking the verifier. A live lookup wrapped in a protocol still violates the data boundary.

**Implementation rule.** Build and test the package in isolation with hand-written requests. An engineer implementing §§1–9 needs the pinned toolchain, the contract below and local fixtures. All application-specific mapping and publication belongs outside that package. The examples here are specifications. The request construction, example sources and reference grounding model are executable. Other code blocks are interface sketches.

### The complete mathematical input

```python
from dataclasses import dataclass
from enum import StrEnum
from typing import NewType

Ref = NewType("Ref", str)


class Kind(StrEnum):
    DEFINITION = "definition"
    CLAIM = "claim"
    AXIOM = "axiom"
    PROOF = "proof"
    REFUTATION = "refutation"


@dataclass(frozen=True, slots=True)
class Source:
    path: str
    content: bytes


@dataclass(frozen=True, slots=True, kw_only=True)
class Artifact:
    ref: Ref
    kind: Kind
    toolchain: str
    entrypoint: str
    sources: tuple[Source, ...]
    declaration: str | None = None
    dependencies: tuple[Ref, ...] = ()
    assumptions: tuple[Ref, ...] = ()
    target: Ref | None = None


@dataclass(frozen=True, slots=True)
class VerificationContext:
    artifacts: tuple[Artifact, ...]


@dataclass(frozen=True, slots=True, kw_only=True)
class VerificationRequest:
    context: VerificationContext
    root: Ref


# Constructing a request needs only the verifier's own value types.
pin = "leanprover/lean4:v4.36.0"
claim = Artifact(
    ref=Ref("B"), kind=Kind.CLAIM, toolchain=pin,
    entrypoint="Claims/B.lean", declaration="succ_nonzero",
    sources=(Source("Claims/B.lean",
                    "theorem succ_nonzero (n : Nat) : Nat.succ n ≠ 0 := by sorry\n".encode("utf-8")),),
)
proof = Artifact(
    ref=Ref("S"), kind=Kind.PROOF, toolchain=pin,
    entrypoint="Proofs/Eli.lean", declaration="independent",
    sources=(Source("Proofs/Eli.lean",
                    "theorem independent (n : Nat) : Nat.succ n ≠ 0 := Nat.succ_ne_zero n\n".encode("utf-8")),),
    target=claim.ref,
)
context = VerificationContext((claim, proof))
about_claim = VerificationRequest(context=context, root=claim.ref)
about_proof = VerificationRequest(context=context, root=proof.ref)
open_claim = VerificationRequest(
    context=VerificationContext((claim,)), root=claim.ref,
)
assert about_claim.context is about_proof.context
assert about_claim.root != about_proof.root
```

With enough resources, `verifier.verify(about_claim)` answers “B is supported by S.” Calling `verifier.verify(about_proof)` on the very same context answers “S checks against B.” Calling `verifier.verify(open_claim)` then answers “B is well-formed and open.” These are expected results for the eventual implementation.

The two fields are sufficient. `VerificationContext` is a finite collection of vertices. Its edges are the typed references on `Artifact`. Derive the reverse witness index from those edges. A second caller-supplied index would allow two descriptions of the same graph to disagree.

- `Ref` is an opaque, nonempty, bounded UTF-8 identifier local to an input. Match by exact value. Never treat it as a filesystem path, authority, URL or proof of byte identity. A label like `B` is sufficient. The same label in a later call may refer to different source.
- `Source` carries canonical relative POSIX paths and exact UTF-8 file bytes. A toolchain field selects an allowed installation by pin. It cannot supply a binary, download location or installation command.
- `Kind` distinguishes definitions, open claims, custom axioms, proofs and refutations. A claim can acquire a proof without changing its kind. There is no caller-provided `verified` field.
- Fields use immutable scalars, tuples and immutable records, including nested values. Reject wrong runtime types before indexing. Frozen dataclasses still require runtime validation. Never execute a supplied object to obtain a value. A transport decoder must enforce limits before allocating the records.
- `root` selects any artifact, including a proof or refutation. Its kind determines the question. The graph has no distinguished root of its own. Input tuple order conveys no priority.

### A request and its answer

```python
@dataclass(frozen=True, slots=True)
class Discharge:
    consumer: Ref
    premise: Ref
    witness: Ref


@dataclass(frozen=True, slots=True)
class Route:
    root_witness: Ref
    discharges: tuple[Discharge, ...] = ()


class Engine(Verifier, Protocol):
    def verify(self, request: VerificationRequest, *,
               run: RunOptions | None = None) -> VerificationReport | InvalidRequest | LimitExceeded: ...

    def verify_local(self, request: VerificationRequest, *,
                     run: RunOptions | None = None) -> VerificationReport | InvalidRequest | LimitExceeded: ...

    def verify_route(self, request: VerificationRequest, route: Route, *,
                     run: RunOptions | None = None) -> VerificationReport | InvalidRequest | LimitExceeded: ...

    def operation(self, *, run: RunOptions | None = None) -> ContextManager[OperationScope]: ...
    def close(self) -> None: ...


def open_verifier(*, installation: Installation, policy: Policy,
                  cache_dir: Path | None = None) -> Engine: ...


@dataclass(frozen=True, slots=True)
class VerificationReport:
    root: Ref
    context_digest: Digest
    purpose: Literal["assessment", "local", "route"]
    route: RouteAssessment | None
    evidence: EvidenceBinding | None
    policy_digest: Digest
    local: LocalObservation
    assessment: Assessment
    supports: tuple[Support, ...]
    obligations: tuple[Obligation, ...]
    conflicts: tuple[Conflict, ...]
    conclusion_settled: bool
    within_context_complete: bool
    stop_reason: StopReason
    diagnostics: Diagnostics
```

Keep the small structural `Verifier` protocol with just `verify(request)` returning a read-only report view or one of the two admission failures. The full engine implements it. The minimum view exposes root, context and policy digests as bytes, assessment kind and status, and `within_context_complete`. The remaining fields belong to the full report. A view alone cannot authorize publication. The factory wires bounded execution and a private evidence store. A caller supplies trusted settings and a provisioned installation. Omitting the directory selects bounded memory storage. Tests may inject the internal ports. Applications need no job, ticket or catalog types.

| Operation | Question | Required work |
|---|---|---|
| `verify(request)` | What follows for this root in this context? | Check the required closure and seek relevant supporting and opposing witnesses. |
| `verify_local(request)` | Which local checks succeeded and under which premises? | Restrict evaluation to the mandatory closure. Report that scope even if other vertices exist. Never infer absence of alternatives from this call. |
| `verify_route(request, route)` | Does this particular derivation check? | Prioritize the named derivation. Assess its exact edges separately from the ordinary assessment over the evidence examined. |

Optional `RunOptions` select execution mode (§6), cancellation, tighter ceilings, an earlier deadline and scheduling hints over supplied witnesses. They cannot introduce facts or enlarge permissions. A route is a mathematical selection, so it is a separate immutable argument. It never changes graph membership. All three calls share the same admission, resolver, evaluator and result envelope.

| Report component | Required meaning |
|---|---|
| `local` | Accepted with the root’s checked type and exact instance, rejected with a definitive cause, incomplete with a typed operational cause, or unattempted after a decisive prerequisite. |
| `assessment` | The §3 status of the selected root, its kind, declaration and comparison target, plus sorted disjoint premise partitions. |
| `supports` | A finite derivation DAG of witness ref, checked instance, sign, target, direct premises and term bindings. Keep enough data to distinguish alternative routes without enumerating every proof tree. |
| `obligations` | Open claims, custom axiom leaves, unresolved circular dependence, unavailable required bindings and incomplete attempts, identified separately. |
| `conflicts` | Opposing grounded witnesses for the same exact head and their supporting references. |
| `within_context_complete` | All relevant work in the supplied graph for the assessment is settled or proved irrelevant, including conflict discovery. A local-only call with unexplored relevant alternatives must leave this false. It says nothing about the wider world. A route records its own coverage. |
| `conclusion_settled` | The evaluator has established that remaining in-context work cannot change the root status for this purpose. It may still change the explanation. Complete assessment coverage implies settlement. When in doubt return false. The route outcome and completeness are separate. |
| `diagnostics` | Bounded counters, typed causes, environment and checker identities, assurance, attempts and reusable term or manifest digests. Omit paths, secrets and uncontrolled logs. |
| `route` | Present exactly for a route request. Bind its canonical selection digest, root witness, sign, selected edges, checked instances, open leaves, outcome and completeness. |
| `evidence` | Opaque durable binding for this report's exact dependencies (§8) or `None` for ephemeral observations. The report retains its input and policy binding in either case. |

Use a typed `InvalidRequest` for malformed envelopes such as an unknown root or ambiguous identifiers. Reject these before execution. With a valid envelope, report the outcome for the requested artifact. If resource ceilings prevent even identifying a graph safely, return `LimitExceeded` with a stage and typed cause. Once admitted, apply §3 to interruption. A missing required source binding is incomplete. An open mathematical premise has a present, checked statement with no grounding witness. Keep those cases distinct.

### Checking a named derivation

A valid selection names the witness for the root and an acyclic set of premise discharges. For a statement root the starting witness must target that statement with the reported sign. For a witness root start at that witness. Definitions use local checking. A discharge `(Q, B, P)` selects the positive witness P to discharge premise B of Q. Check the actual instances and the conservative premise set in §3, including inherited premises. Allow at most one selection per consumer and premise. Evaluate shared subderivations once. Unselected premises remain explicit leaves even if other support exists. A custom axiom cannot be discharged.

Bound and validate the selection like the request. Reject malformed selections such as duplicate edges, unknown selected references or a cycle as `InvalidRequest(malformed_envelope)`. A well-shaped citation with a wrong target, extraneous edge, rejected witness or defeated required premise fails that route. Missing required material, an interrupted check or an uncertain binding yields `incomplete` unless a definitive failure is already established. Count a route as `closed` only when every selected binding checks with no open leaves, all discharges satisfy §3, and coverage of the selected derivation is complete. Otherwise a fully checked conditional derivation is `conditional`. Never infer a successful route from the ordinary root status, or a rejection from a skipped witness. Keep any unexamined selections explicit.

Route completeness concerns the cited derivation. It requires all named steps and in-context work that could change their validity. If an unfinished challenge could defeat a required discharge, the route is incomplete. Unrelated alternatives need not be exhausted. Show conflicts and defeated leaves known in the evaluated context. A checked witness of a negation can close a negative route while its target fails. A known conflict at a selected statement blocks its use for discharge. Keeping the local evidence for either side of a conflict does not clear that conflict.

### Trusted dependencies

Execution and storage are **capabilities** configured by the embedding program. The request is **data**. The engine consumes only the operations specified in §§5–8. Provide bundled bounded execution and memory or disk evidence stores. A test may supply a deterministic fake execution port to exercise coordination. Test outcomes must be isolated from production evidence. An arbitrary injected execution implementation cannot qualify itself as production assurance.

No live source reader, global graph, query callback, plugin registry, writable application service or privileged handle belongs in a request. The local cache can accelerate checks for supplied members. It can never enlarge the graph.

## 2. Worked example

Take the natural numbers including zero. A says every natural number is nonzero. B says every successor is nonzero. C says 42 is nonzero. P and Q check conditional steps. R refutes A. S proves B independently. Each row represents an `Artifact`. Set `dependencies=()` here.

| Ref | Kind | File | Assumptions | Target |
|---|---|---|---|---|
| A | claim | `Claims/A.lean` | — | — |
| B | claim | `Claims/B.lean` | — | — |
| C | claim | `Claims/C.lean` | — | — |
| P | proof | `Proofs/Ben.lean` | A | B |
| Q | proof | `Proofs/Cara.lean` | B | C |
| R | refutation | `Proofs/Dana.lean` | — | A |
| S | proof | `Proofs/Eli.lean` | — | B |

Split the example on filename comments. Each file is its own entrypoint. Use the declared name and `leanprover/lean4:v4.36.0` pin. Check statement types and seal the declarations before dependent compilation. The three placeholders are permitted only in their own statement bodies.

```lean
-- Claims/A.lean
theorem all_ne_zero (n : Nat) : n ≠ 0 := by sorry

-- Claims/B.lean
theorem succ_nonzero (n : Nat) : Nat.succ n ≠ 0 := by sorry

-- Claims/C.lean
theorem answer_nonzero : (42 : Nat) ≠ 0 := by sorry

-- Proofs/Ben.lean
import Claims.A
theorem via_all (n : Nat) : Nat.succ n ≠ 0 := all_ne_zero (Nat.succ n)

-- Proofs/Cara.lean
import Claims.B
theorem via_succ : (42 : Nat) ≠ 0 := succ_nonzero 41

-- Proofs/Dana.lean
theorem zero_refutes : (∀ n : Nat, n ≠ 0) → False :=
  fun h => h 0 rfl

-- Proofs/Eli.lean
theorem independent (n : Nat) : Nat.succ n ≠ 0 := Nat.succ_ne_zero n
```

```mermaid
flowchart LR
    A["A · all naturals"] -->|assumed by| P["P · Ben"]
    P -->|proves| B["B · successors"]
    B -->|assumed by| Q["Q · Cara"]
    Q -->|proves| C["C · 42"]
    R["R · Dana"] -->|refutes| A
    S["S · Eli"] -->|proves| B
    classDef witness fill:#e3f2ff,stroke:#306699,color:#10253f
    classDef negative fill:#ffe5e1,stroke:#a73b2c,color:#57241d
    class P,Q,S witness
    class R negative
```

Arrows show the flow of support. The stored assumption edge points from the witness to the statement. S does not depend on P.

| Supplied vertices | Root | Expected explanation |
|---|---|---|
| A, B, C, P, Q | Q | Local proof accepted. Its direct premise is B. The route through P still needs A. Q is conditional. |
| Add R | A | Refuted via R with zero as the counterexample. |
| Same graph | P | Its checked implication survives. Its premise A is refuted, so the route fails. |
| Same graph | B | B is open. Losing P gives no proof that B is false. |
| Same graph | Q | Still conditional on B. |
| Add S | C | Verified through S and Q. Reuse Q’s local evidence. |
| B, C, Q, S only | C | The successful route needs no access to A, P or R. |
| B, C, Q only, using the same warm cache | C | Well-formed claim with a conditional route. S is outside this context. |
| B, C, Q only | Q | Locally accepted and conditional on B. |
| C, Q only | Q | Incomplete. The declaration of B needed for checking Q is missing. |

**Why the named route matters.** In a separate variant let Q import S as a required proof dependency as well as assuming B. Request C with `Route(Q, (Discharge(Q, B, P),))`. S cannot be removed from Q's input closure. With S checked, ordinary assessment can establish C in each case. If P proves B outright the cited route closes. If P still requires open A it is conditional. If P proves a different proposition the citation fails. If P times out the citation is incomplete. Do not substitute S or require the named route to sort first.

## 3. Mathematical contract

### Grammar and topology

| Formal role | Permitted dependencies | Statement assumptions | Comparison target | Eligible output |
|---|---|---|---|---|
| Definition | Definition | None | None | Checked conservative definitions |
| Claim or custom axiom | Definition | None | None | Checked type, helpers and sealed declaration |
| Proof | Definition or proof | Claims or custom axioms | Optional claim | Checked declaration with its premises. A target creates a positive rule. |
| Refutation / counterexample | Definition or proof | Claims or custom axioms | Required claim or custom axiom | Checked negation. A target creates a negative rule. |

Every artifact supplies at least one source. The entrypoint must name a supplied Lean file. Definitions have no selected declaration name. Every other kind requires one exact name defined by that artifact. Validate kind, target and assumptions before checking bodies. A refutation targets a claim or a custom axiom. A proof can stand alone. Claims, axioms and definitions have no target and cannot import open assumptions. The default grammar permits only the dependency kinds shown above.

The target is a comparison input. It is separate from assumptions and imported dependencies. Definitions may be conservative helpers. A claim and an axiom are both statements, and only a claim can be the target of a positive rule. Check the exact same pin at both ends of every edge. Validate unique, pairwise disjoint dependency, assumption and target sets. No self-reference.

The required input graph is a DAG. Check it in dependency order. The **support graph** is an AND–OR hypergraph. One witness needs all of its premises. Several witnesses offer alternative routes to a claim. Support can be cyclic. A cycle needs an external grounding witness.

### Composition and explanation

A positive witness establishes $Γ ⊢ T$. A negative witness establishes $Γ ⊢ ¬T$. In one compatible checked environment, discharge uses

$$
\frac{\Gamma \vdash T \qquad \Delta \vdash A \qquad A\in\Gamma}
{(\Gamma\setminus\{A\})\cup\Delta \vdash T}.
$$

Require identical checked A at both endpoints under §6. Record direct declared premises, transitive premises imported through checked parents, and any premises of the target comparison. The conservative rule body is their union. Keep the actual kernel axiom audit separate. A declared premise can be unused by the term. Never call this set minimal. Preserve each alternative’s footprint separately. The checker records which sealed assumptions the term actually uses, keyed by instance. Declaring B while proving the conclusion independently still leaves B in the conservative body. It does not put B in the used-assumption audit.

An unconditional route has no unresolved claims or custom axiom leaves under the named base policy. A custom axiom can be checked for well-formedness or refuted. It cannot be discharged as a claim. A standalone proof with no target creates no statement rule. Refuting A defeats a route using A. It supplies no proof of ¬T.

**Determinism.** For an identical context, policy, eligible instances and normalized attempts, insertion order, completion order and cache layout must produce the same status, sorted premise partitions, conflict records and supporting references. A tight budget can change which attempts finish. Include the resulting coverage in the explanation. When several grounded routes exist, order by grounding round and then witness reference, keeping the other routes available.

For a closed derivation, every use of a premise must point to a compatible earlier derivation or an explicitly authorized base fact. Retain open leaves for conditional results. A cycle of implications cannot close itself. A source-checked proof establishes a term at its precise formal type. It cannot by itself validate an interpretation of that type in prose.

### Grounding policy v1

Let $U$ contain every eligible statement in the evaluated slice, including custom axioms. For blocked set $R$, let $G(R)$ be the least set obtained from positive rules whose bodies are contained in the set, excluding blocked and custom-axiom heads. Let $F(R)$ consist of negative heads with bodies contained in $G(R)$. Starting with $L=∅$ and $H=U$, update both bounds simultaneously to $(F(H),F(L))$ until unchanged.

Growing $R$ only shrinks $G$ and $F$. The lower bound increases, the upper bound decreases, and they remain nested on a finite set. At convergence, $G(H)$ is certain support, $G(L)$ is possible support, $L$ is definite refutation and $H∖L$ is unresolved negative dependence. Remaining heads lack decisive evidence. This conservative policy need not decide everything that a search over possible models would decide.

**Executable reference for small graphs.** Inputs are validated rule endpoints. Production must validate that all heads and bodies are in the universe, forbid a positive axiom head and bind each rule to a checked witness before invoking inference. This pure function covers grounding only.

```python
def reference_statuses(statements, axioms, positive, negative):
    """Rules are pairs of a head and a finite collection of premise IDs."""
    universe = frozenset(statements)
    axioms = frozenset(axioms)
    positive = tuple((head, frozenset(body)) for head, body in positive)
    negative = tuple((head, frozenset(body)) for head, body in negative)

    def ground(blocked):
        proved = frozenset()
        while True:
            heads = {h for h, body in positive if body <= proved}
            updated = proved | (heads - blocked - axioms)
            if updated == proved:
                return proved
            proved = frozenset(updated)

    def refute(blocked):
        proved = ground(blocked)
        return frozenset(h for h, body in negative if body <= proved)

    low, high = frozenset(), universe
    while True:
        next_low, next_high = refute(high), refute(low)
        assert low <= next_low <= next_high <= high
        if (low, high) == (next_low, next_high):
            break
        low, high = next_low, next_high
    return ground(high), low, high - low


def check_reference():
    decide = reference_statuses
    nodes = {"A", "B", "C"}
    cycle = [("A", {"B"}), ("B", {"A"})]
    assert decide(nodes, set(), cycle, [])[0] == set()
    assert decide(nodes, set(), cycle + [("B", set())], [])[0] == {"A", "B"}
    assert decide(nodes, {"A"}, [("B", {"A"})], [])[0] == set()

    routes = [("B", {"A"}), ("C", {"B"})]
    assert decide(nodes, set(), routes, [])[0] == set()
    deny_a = [("A", set())]
    assert decide(nodes, set(), routes, deny_a) == (set(), {"A"}, set())
    repaired = routes + [("B", set())]
    assert decide(nodes, set(), repaired, deny_a) == ({"B", "C"}, {"A"}, set())

    facts = [(name, set()) for name in nodes]
    challenges = [("A", {"B"}), ("B", {"C"})]
    assert decide(nodes, set(), facts, challenges) == ({"A", "C"}, {"B"}, set())
    assert decide(nodes, set(), facts, challenges + [("C", set())]) == (
        {"B"}, {"A", "C"}, set()
    )
    assert decide(nodes, set(), [("A", set())], [("A", set()), ("B", {"A"})]) == (
        set(), {"A"}, set()
    )
    assert decide(nodes, set(), [("A", set())], [("A", {"A"})]) == (
        set(), set(), {"A"}
    )


check_reference()
```

For conflict detection, separately collect positive and negative witnesses whose bodies are in final $G(H)$, testing the bodies before suppressing blocked heads. If both signs establish the same checked head, retain both lists, display **conflict**, prevent downstream discharge through that head and require independent rechecking. An open conditional proof beside an unconditional refutation alone is no contradiction. A contradiction never licenses arbitrary derived claims. A negative fact by itself and the same fact with an unconditional opposing proof can have identical grounding sets. Test the witness lists before declaring conflict discovery complete. A settled failure can prune unrelated work. It cannot justify a complete conflict report when a relevant opposing witness is still unchecked.

For a named route apply the same bounds to the checked facts. Every selected discharge must have a checked positive witness with its own recursively closed selected body and a premise head in final $G(H)$. Another route cannot provide the selected body. A head in $H∖L$ has unresolved negative dependence. Treat a required discharge through it as conditional with that obligation, or incomplete if relevant work is missing. A head in $L$ is defeated. For example, with unconditional A, B from A, ¬A from B and C from A, the selection for C through A is conditional even though all its local terms check.

### Status and operational uncertainty

Local checking, the sequent established by a derivation, and the current assessment of the root are distinct. Use the first applicable row. The completion flag is orthogonal to the status.

| First applicable condition | Root status | Explanation |
|---|---|---|
| Conclusive rejection of this artifact or a strict required input | `failed` | Identify the rejected input. A rejected witness gives no negative rule. |
| Direct conflict or definite refutation of the requested statement or a required premise | `failed` | Distinguish conflict, direct negation and defeated premise. Preserve earlier local evidence. |
| Required local evidence cannot be established operationally | `unverifiable` | Include a typed cause. |
| Checked proof or refutation with all premises grounded, or checked claim grounded by a proof | `verified` | Name the route. The target of a valid refutation can be failed while its witness is verified. |
| An unresolved live obligation depends on incomplete work or genuinely truncated discovery | `unverifiable` | Identify relevant incomplete attempts and stop reason. |
| Checked artifact has unresolved required premises | `conditional` | List open claims and custom axioms separately. |
| Remaining checked definition, statement or axiom | `well_formed` | The explanation may show conditional routes to this claim and unresolved cycles. |

A proof’s comparison target is distinct from its imported premises. Sort and deduplicate each reference partition. Record grounded, refuted and remaining premises disjointly. Distinguish a checked claim with a conditional incoming route from a witness with unresolved imports.

Propagate uncertainty only through live unresolved obligations. A timeout has no deductive weight. For the same bound attempt a conclusive retry supersedes an earlier incomplete for relevance. Preserve the diagnostic. Resolve contradictory conclusive records as discrepancies. Choose the primary operational cause by stable order of goal, witness, stage and cause. A sole timed-out candidate makes the unresolved claim and its affected dependents unverifiable. A later independent success clears that uncertainty.

**One authority for formal inference.** The trusted checker supplies local observations. Only this versioned evaluator converts eligible observations into formal assessments, including exact routes, challenges and conflicts. A search index may identify affected roots. A reader may project an existing report. Neither may assign a formal status from local pass flags or a second fixed point. A new inference policy requires its own digest. Changes in presentation, cache warmth or review opinions cannot select a different policy.

## 4. Architecture

### Ownership and dependency direction

```mermaid
flowchart TB
    Caller["Any caller"] -->|constructs| Contracts["Input and output values"]
    Caller -->|verify request| API["Verifier"]
    subgraph Core["verification_v2"]
      API --> Contracts
      API --> Coord["Coordinator"]
      Coord --> Plan["Context index and plan"]
      Coord --> Choice["Candidate selection"]
      Coord --> Eval["Pure evaluator"]
      Coord --> Resolve["Evidence resolver"]
      Eval --> Contracts
      Resolve --> ExecPort["Execution contract"]
      Resolve --> StorePort["Evidence store contract"]
      Exec["Bounded execution"] -. implements .-> ExecPort
      Memory["Memory store"] -. implements .-> StorePort
      Disk["Local store"] -. implements .-> StorePort
    end
```

The solid arrows show source dependencies. Implementations conform to contracts defined at their point of use. Nothing in the package imports the caller. Two boundaries do different jobs. Mathematical input arrives as immutable values. Stateful execution and evidence retention use small interfaces owned by the verifier. Only the latter require dependency injection.

### Suggested package layout

```text
verification_v2/
  __init__.py                   exports public values, Verifier, Engine and open_verifier
  contracts.py                  immutable request, report and outcome types
  api.py                        bundled factory, operation scopes, validation and lifetime
  policy.py                     limits, assurance and policy digests
  context.py                    checks input shape and builds local indexes
  plan.py                       typed closure, module scopes and Plan.extend
  coordinator.py                one call, one budget and one decision loop
  scheduling.py                 selects from the supplied candidates
  evaluation.py                 pure mathematical conclusions and relevance
  identity.py                   input, recipe and instance digests
  evidence.py                   eligibility, replay decisions and ports
  execution/
    toolchain.py                pinned immutable installation descriptor
    workspace.py                staged grants and role-specific paths
    sandbox.py                  admission, confinement and capability checks
    process.py                  bounded launcher, accounting and cleanup
    compiler.py                 source ordering and compilation
    artifacts.py                expected layout, collection and integrity
    replay.py                   structural validation and checker protocol
    checker.lean                trusted declaration checking and sealing
  storage/
    catalog.py                  writer, transactions and storage operations
    blobs.py                    pinned immutable blobs and bounded eviction
    memory.py                   ephemeral implementation of the same contract
  metrics.py                    bounded stage counters
tests/
  contract/                     direct request fixtures and import isolation
  semantics/                    reference model and permutation tests
  execution/                    live checker and confinement fixtures
  storage/                      eviction, recovery and replay tests
```

Keep adjacent private helpers together. These file names are an organization proposal. The import restrictions and ownership are mandatory. Avoid a separate interface per helper. No generic graph service, global registry or dependency container is needed.

| Owner | Responsibility | Boundary |
|---|---|---|
| `Engine` | Implement `Verifier`, enforce ceilings and own explicit operation scopes | Construction performs no provisioning or background work. |
| `ContextIndex` | Build private `by_ref` and `witnesses_by_target` tables from the supplied tuple | No callbacks, network or external graph lookups. |
| `Plan` | Validate the mandatory closure, extend for relevant alternatives, compute logical identities | Keep comparison scopes separate from import scopes. |
| `Coordinator` | Drive one call, spend its operation allowance, handle stopping and reporting | Never interpret compiler diagnostics or choose mathematical truth. |
| `CandidateSelector` | Select bounded attempts by unresolved goal and candidate, including escalation | Output references and allowances. Only ready execution misses require a slot. |
| `EvidenceResolver` | Resolve eligible exact instances, recover bytes, choose replay or fresh build | May reuse evidence only for supplied artifacts with matching bindings. |
| `Execution` | Check a job with immutable parents in confined workspaces | One job at a time. No witness search, persistence or recursive verification. |
| Compiler, artifact validator, checker | Produce candidate bytes, check their identity, then establish kernel evidence | Only a trusted check can authorize a local certificate. |
| `evaluate` and `finalize` | Sole inference authority for ordinary assessments, local scope, selected routes, conflicts, coverage and open questions | No filesystem, processes, cache, clocks, mutation or discovery. |
| `EvidenceStore` | Authenticate records, locate and pin candidate bytes, fence commits and validate retained bindings | Never choose reuse policy, supply new vertices or decide mathematical conclusions. |

### Where to make a change

A new input representation requires a caller-side converter. A new inference rule belongs in `evaluation.py` and the inference policy version. A different cache uses the same store contract. A change to Lean or its libraries changes installation fingerprints and eligibility. A new resource cap belongs in `policy.py` and the component that spends it. Swapping the launcher or execution backend must preserve all live containment and evidence gates.

## 5. Request lifecycle

```mermaid
sequenceDiagram
    participant U as Caller
    participant V as Verifier
    participant P as Index and plan
    participant E as Pure evaluator
    participant R as Resolver
    participant S as Local evidence store
    participant X as Bounded execution
    U->>V: Operation scope, request and optional route
    V->>V: Reserve from scope and validate envelope
    V->>P: Index supplied values and plan root
    P-->>V: Required jobs, selected edges and in-context candidates
    loop While relevant work remains within budget
        V->>E: Evaluate frozen facts before launch
        E-->>V: Decision and unresolved goals
        opt Relevant optional route
            V->>P: Extend with selected references
            P-->>V: New jobs or isolated failure
        end
        V->>R: Acquire a ready job
        R->>S: Look up certificate or locate and pin matching bytes
        alt Compatible certificate
            S-->>R: Authenticated instance
        else Replay or permitted build
            R->>X: Pinned inputs and bounded operation
            X-->>R: Checked result and cleanup evidence
            R->>S: Commit eligible evidence
        else Required bytes unavailable in replay
            S-->>R: Missing binding
        end
        R-->>V: Accepted, rejected or incomplete
    end
    V->>E: Finalize facts, purpose, route, coverage and stop reason
    E-->>V: Scoped assessment and derivation
    V->>V: Settle charges and reservations
    V-->>U: Bound report or typed admission failure
```

There is no request back to the caller for more mathematical data. Terminality or exhaustion ends the loop before another launch. Invalid input may end the call before any execution. The trusted operation owner supplies one cumulative budget. The coordinator settles its share on every exit, quarantining uncertain reservations (§7).

### Index and plan

1. Bound record counts and sizes before indexing. Check exact value shapes, paths and UTF-8. Duplicate identifiers are ambiguous even when they carry identical bytes. An absent root or malformed envelope returns `InvalidRequest`. Reject over-limit input with a typed limit outcome. Do not silently discard vertices.
2. Build the local map of artifacts and typed reverse index of targets once. The graph is the supplied set. Source order within a module follows its declared and validated import structure. Order independent choices canonically. Unrelated well-shaped vertices need no compilation. Validate each optional closure only when selected.
3. Walk the mandatory closure iteratively with cycle detection, checking roles, pins, disjoint edges, paths and reference bindings. Intern each job once. Before compiling, validate the entire required input graph for that job. A missing required reference yields `Incomplete(missing_input, ref)`. A malformed artifact in a required closure is a definitive failure. An invalid optional witness cannot invalidate an independent proof.
4. Treat dependencies and sealed assumptions as imports. Compare the target in a separate scope. Permit the same self filename in the proof and target. Reject different owners of a case-folded name in a single import scope or combined comparison dependencies. Deduplicate identical shared owners. Use a shared name index, bounded ambiguity checks and lazy import streams. Never retain a copied ancestor dictionary per job.
5. Parse headers with supported Lean syntax, including comments, `module` and modifiers. Refuse uncertain layouts safely. Check actual imports at replay. An invalid optional candidate affects only its own extension. Charge it, roll back its provisional jobs and memoize rejection for the request.
6. Select references before planning optional work. Extend incrementally. Reevaluate after each meaningful outcome, including during mandatory acquisition. If an unconditional defeat of required A already settles the result, avoid starting unrelated expensive B.
7. For an exact route, make selected witnesses required for the **route** answer. Keep a failed selection separate from the root's strict prerequisites. Check challenges relevant to the selected path as well as the ordinary question. Prioritize the selected closure before optional alternatives. For ordinary search a validated hint may change ordering within a goal under the same fairness and work limits. Tuple order is never a hint.

A request about A with only its well-formed statement present is a valid question. A context containing a proof that imports missing A cannot support that proof. Never look up a missing input in the evidence store, even if another call successfully checked an artifact with that label.

### Coordinator sketch

```python
def run(request: VerificationRequest, owner: ExecutionOwner, query: Query,
        operation: OperationScope) -> VerificationReport | InvalidRequest | LimitExceeded:
    with owner.session(operation, request, query) as session:
        try:
            session.index_context(request.context)
            session.plan_required(request.root, query)
            while True:
                decision = evaluate(session.facts(), query)
                if decision.terminal:
                    return session.finish(decision)
                session.check_budget()
                choice = session.choose(decision.questions)
                match choice:
                    case Waiting():
                        session.wait_with_deadline()
                    case Exhausted() | Truncated():
                        return session.finish(finalize(session.facts(), query, choice.stop))
                    case Candidate():
                        session.extend_or_record_failure(choice)
                    case ReadyJob():
                        session.acquire_one(choice)
        except RequestInterrupted as error:
            return session.finish(finalize(session.facts(), query, error.stop))
```

The sketch elides typed input and plan failures. A session is private to one call. Each iteration records progress, consumes bounded work or waits on an admitted operation with a deadline. The evaluator receives validated role, target, edge kind, premises, binding and outcome even for attempts with no certificate. Construct rules once from eligible instances. A ready cache hit requires no execution slot. The engine constructs `Query` from purpose and any immutable route selection. An ordinary success never ends required citation checks. A mandatory route failure cannot become the rejection of an independently supported claim.

**Stopping rule.** A result describes current facts. Terminal means outstanding work cannot change that result under the selected policy. Trace challenges to supported alternatives and to their currently defeated opponents. For example, given positive A, B and C with ¬A ← B and ¬B ← C, A initially survives. Adding unconditional ¬C restores B and defeats A. Pruning B as permanently dead would miss that change. Keep this challenge traversal separate from uncertainty propagation. If early terminality cannot be established, continue within budget. Preserve a decisive result on truncation, mark incomplete search and never publish a partial fixed point. When work remains on opposing witnesses, mark conflict coverage incomplete even if a root failure is irreversible. Equivalence of the five status labels alone is insufficient for early stopping.

## 6. Trust and verifiability

Trust the local OS, operator-selected immutable installations, admission owner, bounded parser, reviewed structural decoder, checker, kernel and private evidence writer. Treat all requests, source metaprograms, proposed declarations, compiler outputs, received objects and diagnostics as potentially hostile. Assume crashes, partial writes, competing processes and resource pressure. A compromised host and the informal meaning of the formal statement are outside this guarantee.

| Boundary | Evidence required before proceeding | Failure action |
|---|---|---|
| Request → job | Bounded immutable input, unambiguous references and valid typed closure | Reject invalid structure or identify missing input |
| Job → compiler | Valid closure, verified installation, exact immutable parent inputs, successful admission | No launch when required controls are missing |
| Compiler → collection | Confirmed lifecycle cleanup, independently expected names, sizes, parts and safe handles | Discard invalid fresh output. Do not trust compiler diagnostics as a verdict. |
| Collection → checker | Complete structural validation, exact manifest, fixed target and authorized assumptions | No seal or certificate without coverage |
| Checker → resolver | Strict response bound to this job and artifacts, verified output and cleanup | Discard malformed or stale success |
| Store → facts | Authenticated local record, eligible membership, compatible assurance and exact shared lineage | Withhold incompatible joins and invalidate dependent views |
| Facts → report | Complete fixed point over the stated facts and coverage tied to the supplied context | Withhold any conclusion derived from interrupted inference |

### Scope and identity

Use domain-separated SHA-256 with versioned tags over canonical records. Encode local records as UTF-8 JSON with sorted keys, compact separators, explicit nulls, ordered arrays and no floats, implicit string conversion or duplicate keys. Hash exact source bytes and paths. Add golden vectors for every key.

| Name | Commits to | Purpose |
|---|---|---|
| `BuildKey` | Source paths and bytes, entrypoint, compiler, runtime ABI, libraries, package fingerprints, effective flags, format, import order, typed dependency recipes and seal producer | Find candidate builds before allocating a workspace |
| `CertificateKey` | Build key, opaque reference and digest of the complete artifact value, role, declaration, exact logical target and tagged upstream keys, checker program and runner, decoder identity, coverage policy, kernel policy and protocol | Identify the logical question |
| `InstanceId` | Logical key plus canonical checked proposition and definition closure, exact manifest, target instance, seal, ordered typed parent and premise instances, used sealed assumption instances, kernel axioms, semantic checker output and assurance | Identify the answer actually checked |
| `ContextDigest` | All supplied reference and artifact-digest pairs sorted by exact UTF-8 identifier, with schema version | Bind a result to the exact mathematical input set |

Compute the context digest internally. The report binds the graph and root to the purpose, policy and any route selection. Keep checked evidence independent of unrelated context changes. A result cache, if introduced, must also bind policy, selected evidence, attempt coverage, purpose and canonical route selection when present. The initial implementation caches local certificates and compiled artifacts only. Export `selection_digest(route)` over a version tag, the starting witness reference and the lexicographically sorted UTF-8 reference triples (consumer, premise, witness). The snapshot of artifact values in the context digest determines the sign. This selection digest remains computable even if a witness is rejected. Bind checked instances separately. Never key a local certificate by route choice.

An artifact digest covers kind, toolchain, entrypoint, declaration, typed references and the path and content digests of every source. Use one canonical order for unordered edge sets, preserving any order that changes compiler semantics. A caller cannot select a digest or declare an input checked. The request carries no cache handle. Export the pure `context_digest(context)` helper so a caller can independently check the returned binding. It must use the same canonical routine as the verifier.

Workspace paths, request IDs, timestamps, retries and queue order stay out of every logical identity. Include semantic flags once from the value used for execution. If a target cannot affect source compilation, it need only enter the question and checked instance. Actual staged input digests and ownership remain in the manifest. Distinguish semantic checker output from the transport envelope.

```python
@dataclass(frozen=True, slots=True)
class CheckedBinding:
    ref: Ref
    instance: InstanceId

@dataclass(frozen=True, slots=True)
class LocalCertificate:
    key: CertificateKey
    subject: CheckedBinding
    checked_type: TermRef | None
    checked_manifest: Digest
    target: CheckedBinding | None
    seal: Digest | None
    parents: tuple[TypedBinding, ...]
    premises: tuple[CheckedBinding, ...]
    used_assumptions: tuple[NamedAssumptionBinding, ...]  # name and exact CheckedBinding
    kernel_axioms: tuple[str, ...]
    semantic_result: Digest
    assurance: Assurance
```

Compute `subject.instance` over the canonical record excluding the instance digest itself and any local authenticator. Each parent instance commits transitively to its parents. Authenticate each unique binding once per generation. Select at most one compatible checked instance per reference for a fact set. Validate every target and premise, including transitive parents, before reducing rules to reference IDs.

**Counterexample to joining by reference alone.** Use two synthetic records for the same input A with different checked types and seals. A witness targets A₁ and D imports A₂. A reference-only join discharges D incorrectly. Require exact matching through both branches after restart and binary eviction. Preserve divergent records and their provenance, quarantine automatic substitution and invalidate dependent eligibility. If compatible selection cannot be established, report an incomplete binding. No arrival-order tie breaking.

### Evidence operations

```python
def validate_integrity(expected: ExpectedManifest, bundle: Bundle,
                       limits: ArtifactLimits) -> CheckedBundle: ...

def replay_certificate(job: Job, bundle: CheckedBundle,
                       parents: CheckedInputs, run: Run) -> LocalOutcome: ...

def compile_and_verify(job: Job, parents: CheckedInputs,
                       run: Run) -> LocalOutcome: ...
```

| Mode | Prior verdict | Existing bytes | Missing or invalid inputs |
|---|---|---|---|
| `reuse` | Eligible local hit can answer without a workspace | On a certificate miss validate exact bytes and replay | Recover a damaged cache entry once. Compile on a permitted miss. |
| `replay` | Bypass requested verdict | Fresh trusted check of the bound instance, with eligible exact parent inputs | Incomplete with missing binding. Zero source compilations anywhere, including optional witnesses. |
| `rebuild` | Bypass requested verdict | Compile requested source afresh. Eligible parent evidence may be reused. | Resolve and check missing parents. Record discrepancies. |
| `rebuild_closure` | Bypass all verdicts in the specified required closure | Compile each required artifact once in order, ignoring retained binaries | Stop on a failed prerequisite. Identify any optional discovery separately. |

**Forced operations.** The requested set consists of the root and, for a route, its starting witness and every selected discharge witness. Force replay or fresh build for each of these even if previously cached or encountered first as another job's input. For `rebuild_closure` force the union of their mandatory closures once in dependency order. Mark forced jobs before lookup. If a required step cannot finish, return the corresponding incomplete or failed reproduction. Never infer successful reproduction from a different route or warm hit. Optional discovery outside the forced set remains subject to the mode's restrictions, including zero compilation in replay.

A certificate-only hit needs no compiler, checker, environment subprocess, workspace or retained binary. If downstream compilation needs a missing export, materialize once in dependency order and compare the actual binding. Reproduction compares target, declaration, premise instances, axiom footprint, seal and digests. Preserve discrepancies. Use `verify_local` for reproduction without optional discovery. No retry of invalid fresh output through a more permissive path.

**Public replay scope.** The first release rechecks a unique compatible local bundle per requested artifact. The route names mathematical witnesses, never a privileged binary. If multiple incompatible records match, replay is incomplete and compiles nothing. Public replay neither ingests peer bundles nor accepts a caller-selected manifest as authority. Record the returned instances so a caller can compare them with a citation.

### Installation, compilation and manifests

- Resolve immutable installations by actual compiler, sysroot, package and compiled-library fingerprints. Verify once per controlled installation generation. A version string or clean Git checkout alone cannot identify compiled libraries. Invalidate eligibility on replacement. Never download or provision packages in response to a submission.
- Exercise Lean `4.36.0` with [Mathlib fc4f59e](https://github.com/leanprover-community/mathlib4/tree/fc4f59e577feb1a4956671bc04ac18aaaf8cd842). Use trusted sysroot first, then pinned packages, then the allowed read-only imports. Permit only the specified trusted roots and planned modules. Validate dependency identities, reserved roots and the full approved trust policy.
- Use one immutable settings record for argv, build identity and grant calculation. Compile one source at a time in topological order. Collect completed modules into a read-only area before making them available to later files. The writable output directory must never appear on the import path.

```python
SEMANTIC_FLAGS = (
    "--threads=1",
    "-D", "autoImplicit=false",
    "-D", "relaxedAutoImplicit=false",
)
argv = (tools.lean, *SEMANTIC_FLAGS, f"--root={ws.source}", "-o", output, source)
```

Generate the expected module layout from the plan and trusted interpretation of source headers before collection. Validate actual imports and format at replay. Each entry binds owner, module, relative path, named part, byte length, digest and exact staged parent instances. Ordinary files require the main part. A Lean `module` requires main, `.olean.server` and `.olean.private` together. Validate sealed exports independently. An uncertain format cannot pass.

Inspect output metadata through pinned directory handles after all writers are gone. Establish regular-file type and stable identity before a potentially blocking data open. On Linux use [metadata-only handles](https://man7.org/linux/man-pages/man2/open.2.html) with no-follow protection, or equivalent bounded inspection. Recheck identity on the read handle. A pipe with no writer must never stall collection. Open through trusted directory descriptors with no-follow semantics at every component. Accept regular files only. Reject unexpected files, unsafe links, swaps, wrong sizes, wrong owners, duplicate or missing parts and path escapes. Stream and hash the same bounded bytes being pinned. On first collection, observed output digests identify the candidate. They cannot establish correctness. On reuse, compare against the independently authenticated expected record. A `CheckedBundle` holds immutable bytes or pinned descriptors immune to replacement. It grants no verdict.


### Production gate for native artifacts

**Resolve the structural decoding boundary before implementing production certificate issuance.** The [Lean 4.36 manual](https://lean-lang.org/doc/reference/4.36.0/ValidatingProofs/#validating-lean4checker) explains the structural trust assumed by native rechecking. A sandbox confines the host effects of a process. A digest identifies the bytes. Neither establishes a sound theorem.

1. Treat all submission-produced native parts as hostile, including fresh local outputs. Any component that handles unchecked native objects has no authority to mint an accepted response or a seal.
2. Establish the safe input path with a reviewed bounded structural decoder, or independently validate a complete reconstruction against every required original part. Validate framing, references, ownership, structural invariants, imports, declarations, helpers and policy-relevant extension data before trusted use. Preserve shared term structure. Enforce cumulative limits on bytes, nodes, edges, depth, memory and work. Meter decoding within the same containment, time and accounting envelope. Include the reviewed decoder and coverage policy in eligibility even if the toolchain version is unchanged.
3. Construct the comparison environment from pinned libraries and exact checked parent declarations. Keep the target independently checked. Replay the validated declarations, with untrusted initializers disabled, in a separate confined checker. Only this path may produce a final accepted response and seal.
4. Bind the decoded format, declaration DAG, checked input manifest and coverage result to the evidence. Demonstrate complete handling of ordinary and multipart modules including helpers, policy data and seals. A plausible success from an untrusted extractor cannot establish completeness. The [Lean declaration export format](https://lean-lang.org/doc/reference/4.36.0/External-Kernels/) is a candidate transport for expressions. It does not by itself prove that omitted module metadata was safe.

If coverage is unsupported, return `Incomplete` for module verification. A separately validated proof export may be identified narrowly as a checked term for a fixed proposition under explicit premises. Tag source correspondence and module coverage as unestablished. Attribute the export to its actual producer. It cannot become a module certificate, trusted import, sealed statement or formal graph rule. No weaker fallback satisfies the production gate.

### Kernel and transport contract

Require trust level zero, disabled untrusted initializers, forbidden-extension checks and a direct audit of reachable declarations and helpers. Reject conflicting constants and unapproved unsafe, opaque, partial and quotient declarations. Reject user contributions to external implementations, compiler simplification overrides and initializer extensions. Permit a compiler-generated unsafe recursion auxiliary only with a corresponding replayed safe recursive definition in the same module. The base whitelist is `propext`, `Classical.choice` and `Quot.sound` plus exact authorized assumptions. Deny compiler-trust shortcuts and undeclared axioms.

For a statement require a pure checked type in `Prop`. A placeholder may occur only in its own proof body. Seal by retaining the permitted verified helpers and replacing the unproved body with the exact declared assumption. For **every** proof and refutation, including a proof without a target, require a safe theorem or definition declared by the entrypoint, replayed and closed under its declared universe parameters, with kernel-checked type in `Prop`. Reject compiler auxiliaries as selected declarations. A definition of a natural number cannot serve as proof evidence. For a targeted proof require symmetric kernel definitional equality under valid universe matching, with no remaining metavariables. For a refutation require a kernel-checked negation of a valid target instance. Bound the complete universe search. Preserve compatible copied helpers only after checking equality.

The parent sends one versioned request carrying a fresh ID, role, command, declaration, ordered modules, manifest, permitted assumptions, target binding, toolchain fingerprint, effective limits and isolated response location. A proof success response has the following shape. Digests shown here are illustrative.

```json
{
  "schema": 1,
  "request_id": "request-42",
  "outcome": "accepted",
  "role": "proof",
  "declaration": "via_succ",
  "target_instance": "<checked C instance>",
  "manifest": "<manifest digest>",
  "checked_type": "<type digest>",
  "term_object": "<digest of canonical expression and definition closure>",
  "premise_instances": ["<checked B instance>"],
  "used_assumptions": [{"name": "succ_nonzero", "instance": "<checked B instance>"}],
  "kernel_axioms": [],
  "seal": null
}
```

Require one bounded response, strict role-specific fields and types, exact binding, unique JSON keys, no duplicate verdicts, successful process completion and confirmed cleanup. A statement success additionally requires a verified seal. The trusted checker traces the actual axiom dependencies of the selected declaration through its checked environment. Partition them into allowed base names (`kernel_axioms`) and used sealed names with exact instances (`used_assumptions`). The latter must be a subset of the conservative premise bindings. Reject any unaccounted axiom. Authenticate both sets and retain the name-to-instance association for replay and explanation. The trusted parent independently checks these bindings against its request. Compiler stdout and user diagnostics have no verdict authority.

The checker hands off a bounded canonical term object containing the checked expression and definition closure through its private output channel. The parent checks framing, ownership, digests and the association with the type, instance and policy before publication. Account for bytes separately from the response envelope. Supply it as an immutable attachment for ephemeral reports or an authenticated reference resolved through §8. A display string or a digest alone cannot establish a term's meaning.

| Observation | Outcome and effect |
|---|---|
| Successful allowed comparison and all checks pass | `Accepted`. Only the trusted resolver may prepare the bound certificate. |
| Definitive malformed formal input, forbidden axiom or fully established mismatch | `Rejected` for that artifact. No automatic retry and no inferred negation. |
| Missing permitted universe comparison, time, heartbeat, depth, memory, output, file or closure exhaustion | `Incomplete` with typed cause, unless an allowed comparison already conclusively succeeded and all checks completed |
| Crash, missing tool, stale ticket, malformed transport, ambiguous exit, failed confinement or I/O | `Incomplete`. Do not infer invalidity from a message substring or nonzero exit alone. |
| Damaged record or incompatible reproduction | Quarantine the binding, retain diagnostics and apply only the recovery allowed by the chosen mode |

## 7. Resource containment

### Accounting model

The caller owns limits before handing over the request, including any cost of decoding an external format. The engine independently enforces its own admission and execution limits. Share the same finite outer deadline and host resource envelope when embedding the engine. No budget resets on internal retries or changes of context within one user operation.

Use a single operator admission domain across execution entry points and cache directories. In the first release an exclusive owner for the configured domain plus an externally enforced process and storage envelope is sufficient. A local cache lock alone cannot bound several caches. Refuse production execution if participation in the configured domain cannot be established. Acquire the domain before any input preparation or writable cache recovery. On bounded wait expiry, explicit operation entry raises `AdmissionBusy` before yielding a scope. The factory merely configures the owner. A direct call using an implicit scope maps the same failure to `LimitExceeded(stage="admission_busy", cause="work")`, preserving the small protocol. Both paths map to the same SDK operational error without a mathematical verdict. Contention after admission uses bounded waiting and the applicable operational outcome.

Start a monotonic request deadline and reserve supervisor headroom before request validation. For each resource, enforce both cumulative work and live reservations where applicable. Reserve before allocation. Convert reservations to actual charges exactly once. Release unused capacity. Failed plans, retries, duplicate waiters, IPC copies, materialization, hashing, inference and serialization count. Preserve enough capacity for a coherent final result or a typed incomplete response.

**Operation scope.** For a single call the engine creates a scope implicitly. For several calls, open `with engine.operation(run=limits) as op` before preparation. The trusted caller reserves and charges preparation through `op.reserve(...)` and invokes `op.verify`, `op.verify_local` or `op.verify_route` with the same signatures as the engine. They draw from that same owner. No request field grants spending power. Calls can tighten the remaining allowance only. Do not implement a multi-slice operation as a sequence of fresh calls with only a copied deadline.

The scope owns the reservation ledger. Reserve a bounded amount before each preparation step or child call. Settle measured cumulative consumption once and release live capacity only after reconciliation. Apply this on invalid input, limit exhaustion, success, retry, cancellation, exception and worker loss. If reliable charges are unavailable retain the full reservation until reconciled, or consume its remaining allowance conservatively. An untrusted receipt cannot refund work. In a 100-unit operation, 10 units of preparation and a failed 60-unit call leave at most 30 for the next slice. Diagnostics expose usage but never authorize a refund.

| Owner | Initial local ceilings | Enforcement and measurement |
|---|---|---|
| Request and child | 300 s request, 60 s per Lean process, 2 GiB memory and 64 PIDs per job tree | Earlier deadline wins. Bound the whole tree, CPU, swap and live reservations. |
| Process I/O | 4 MiB combined, retain 64 KiB per stream, 1 MiB checker response | Count discarded bytes. Drain stdout and stderr concurrently. |
| Workspace | 256 MiB per scratch mount, 512 MiB total writable per job, 8,192 files | Aggregate byte and inode quota covers work, home, temp, output and staging writes. |
| Artifacts | 64 MiB per binary file, 128 MiB per artifact including companions | Count before allocation and through collection and replay. |
| Checker | 200 million heartbeats, recursion depth 1,024 | Check aggregate search and per-operation bounds. Charge decoding separately. |
| Plan | 4,096 jobs, 8,192 Lean files, 64 MiB source, 2 GiB active compiled inputs, 8 GiB cumulative staging | Charge staging on actual bytes copied or written, including failed extensions and repeated writes. Shared immutable mounts consume live pins. Meter logical imports, hash reads and kernel loads separately. |
| Search | 256 attempts, selection window up to 16, 5 s and 1 GiB per short probe | One allowance per candidate including prerequisites. Full escalation uses regular limits. |
| Cache | 4 GiB blobs, 256 MiB catalog including WAL, 128 MiB memory blobs and 32 MiB memory certificates | Reserve bytes and object slots before writes. Include pinned, temporary, orphaned and quarantined objects under a finite inode ceiling. |

Keep the input bounded. The initial profile accepts at most 32 files and 64 KiB of UTF-8 content per artifact, 64 dependency references and 64 assumptions. Cap identifiers and path segments, require unique canonical relative paths, reject escapes, and validate the declared entrypoint. Begin with 512 bytes per reference or relative path, at most 255 bytes per segment and 232 bytes per Lean filename. Reject invalid UTF-8. Allow only approved standard roots (`Init` and `Std`), explicitly provisioned packages such as `Mathlib`, and the planned local imports. Reserve all trusted module prefixes against source shadowing. Use a separate measured larger profile for installations that require it.

**Required finite policy fields.** The installation profile must also specify maximum retained and in-flight cache objects and inodes, maximum concurrent requests and retained context bytes, queue and IPC bytes, candidate records examined, decoded term nodes and edges, live parent bytes, encoded premises, cumulative rule and premise visits, output page size, finalization reserve and cleanup deadline. Reject missing, infinite or mutually impossible production settings at startup. Select these values from §9 measurements before release. No implicit unlimited fallback. An oversized derivation yields explicit incompleteness, never a shortened premise set.

### Production Linux

The operating system must enforce limits even when the submission ignores cooperative cancellation. Validate each capability live. Use [cgroup v2](https://docs.kernel.org/admin-guide/cgroup-v2.html) for process-tree control and [Bubblewrap](https://github.com/containers/bubblewrap) or an equivalently tested namespace launcher for isolation. The launcher arguments and grants are part of the reviewed policy.

1. **Admit.** Reserve resources, create a delegated per-job cgroup, configure and read back memory, swap, group OOM, PID and CPU controls. Use an admission barrier or atomic placement so no untrusted instruction or fork precedes confinement. Confirm the process is in the intended group before releasing it. Fail closed on missing capabilities.
2. **Confine.** Isolate PID, network, IPC, UTS and mount namespaces. No external network, inherited credentials, writable package roots, ambient capabilities or unnecessary devices. Use minimal read-only binds and fresh quota-backed workspaces. Apply CPU, file-size and core controls through a trusted launcher. Use direct argv, a minimal environment, closed inherited descriptors and no interactive input. Avoid threaded-parent `preexec_fn` per [Python guidance](https://docs.python.org/3.12/library/subprocess.html#subprocess.Popen).
3. **Run.** Use role-specific grants below. Enforce output limits while draining, the earliest deadline and cancellation. Probes, trusted checker provisioning and setup commands have separate bounded plans. Never run package setup specified by the submission.
4. **Reconcile.** Stop and reap the entire job tree on completion, cancellation, limit, crash or owner loss. Bound drain and cleanup. Confirm no remaining processes, check termination evidence and seal ownership of outputs before collection. Keep storage pinned until collection ends, then destroy mounts and workspace. Retain reservations or quarantine capacity on uncertain cleanup. No publication of a success during uncertain cleanup.

| Role | Readable inputs | Writable | Excluded |
|---|---|---|---|
| Compiler | Pinned runtime, current sources, approved read-only exports and completed modules | Fresh bounded work, home, temp and output | Checker, status store, secrets, unrelated data and unrelated imports |
| Untrusted extraction, if used | Named input parts and necessary runtime | Private bounded extraction output | Verdict channel, signing or cache secrets, trusted seals and stores |
| Trusted checker | Pinned libraries, checker, independent target and validated inputs | Dedicated bounded response, term and seal output | Compiler directory, unrelated native artifacts, unrelated data and persistent store |

Only trusted packages may be resolved by name inside the checker. Explicit staged declarations have independent bindings. The installation trust root stays outside every writable tree. A container alone supplies no evidence that the controls above were enforced.

**Development profiles.** Keep macOS deny-by-default Seatbelt, pinned executable, process-group accounting, RSS monitoring, restricted paths, fork and network denial where supported. Label this assurance separately. An explicit unsandboxed override is confined to operator-controlled development fixtures with no promotion to shared storage or background execution. A lower tier cannot satisfy a higher tier. Missing required controls yield `unverifiable / sandbox_unavailable`.

### Candidate work within the context

Within each goal, try validated priority hints in declared order, then remaining supplied witnesses in stable reference order, round-robin across goals and reserve a full-attempt opportunity. No outside search occurs here. Count metadata inspected separately from kernel attempts. A time or size cap can truncate the answer. Return precise unfinished obligations. Never force an unbounded search to establish an absence claim. Ignore invalid hints with bounded diagnostics. A hint never guarantees coverage of a cited route.

A probe spans candidate inspection, plan extension, new prerequisites, materialization, compilation and replay. Its children inherit its remaining budget and priority. A five-second probe with three three-second stages must stop by second five, leaving room in a nine-second request for a one-second later witness. Probe a range of candidates before repeated work. Permit one relevant full attempt after a limited probe. Do not retry definitive rejection.

Distinguish `Waiting` for occupied capacity, `Exhausted` for no remaining relevant work in this graph and `Truncated` for unfinished search under a limit. For an honest witness beyond an insufficient budget, callers can submit a smaller targeted context without relaxing any checks.

## 8. Local evidence

The engine defines two internal capabilities, execution and evidence storage, and exposes a narrower read-only interface for retained evidence. A consumer of the public factory need not implement these capabilities.

```python
class Execution(Protocol):
    def check(self, job: Job, inputs: CheckedInputs, operation: Operation,
              budget: AttemptBudget) -> LocalOutcome: ...

class EvidenceStore(Protocol):
    def lookup(self, key: CertificateKey, inputs: InputBindings,
               budget: AttemptBudget) -> CertificateLookup: ...
    def find_and_pin(self, build: BuildKey, staged: StagedInputs, *,
                     expected: Digest | None, budget: AttemptBudget
                     ) -> ContextManager[BundleLookup]: ...
    def commit(self, ticket: Ticket, change: CatalogChange) -> EvidenceBinding: ...


class EvidenceReader(Protocol):
    def validate(self, binding: EvidenceBinding, *,
                 limits: ReadLimits) -> Validity: ...
    def validate_batch(self, bindings: tuple[EvidenceBinding, ...], *,
                       limits: ReadLimits) -> tuple[Validity, ...]: ...
    def read_term(self, binding: EvidenceBinding, ref: TermRef, *,
                  limits: ReadLimits) -> TermObject | Unavailable | ReadError: ...


def open_evidence_reader(*, cache_dir: Path, policy: Policy) -> EvidenceReader: ...
```

An operation specifies replay with a pinned exact bundle or fresh compilation followed by integrity and replay. The executor cannot choose another target or source. The resolver supplies checked parents. The engine selects the permitted operation under the requested mode and checks the result before committing it. A bundled execution implementation owns the compiler, separate checker and resource controls. Preserve independent testing of each operation in §6.

**Lookup and decision.** The store indexes and authenticates exact records. A lookup returns a unique bound record, absence, incompatible input, discrepancy, corruption or operational inability to decide. The resolver alone applies certificate eligibility, assurance and reuse policy. It never treats ambiguous, damaged or budget-limited lookup as an ordinary miss. On a certificate miss the resolver still knows the build key and exact staged inputs (including ordered parent exports and seals). `find_and_pin` searches that bounded index and pins the result atomically. Require a unique compatible authenticated local binding. The resolver may additionally constrain lookup to an expected manifest from authenticated local lineage. This restriction cannot resolve a discrepancy by selecting a favorite record. Divergent bindings for the same exact inputs give a discrepancy. Release all pins on every exit. A pinned handle carries its authenticated manifest and immutable parts. It still needs integrity and replay checks.

For example, after a checker upgrade an old certificate can be ineligible while its compiler outputs remain valid replay candidates. With unchanged staged inputs, independently validate and recheck those bytes under the new checker. If parent exports or seals changed, never silently pick a different lineage. In replay mode missing or ambiguous required bindings yield incomplete results without compilation.

Use one behavior for bounded memory and durable local storage. A resolver lookup for mathematical evidence is legal only **after** a job has been derived from the active request. The resolver validates the current input members, exact lineage and assurance. A store may retain a proof that is absent from the current context. It cannot offer that proof to the evaluator.

| Retained state | Identity and minimum data |
|---|---|
| Certificates | Instance digest with a logical-key index. Authenticated complete record and exact parents, including retained lineage when executable bytes are evicted. |
| Bundles and blobs | Build and manifest digest, named parts, seal producer, source and parent bindings, blob digests, sizes, pins and retention accounting |
| Term objects | Bounded canonical expression and definition closure, authenticated content digest and exact certificate association |
| Recovery metadata | Schema version, durable store identity, installation generation, writer epoch and prepared-write reconciliation |

For durable execution use private local storage, short SQLite transactions and immutable content-addressed files. Authenticate durable certificates and manifests with a standard keyed MAC over domain-separated canonical records. Keep the secret outside the cache and sandbox. Generate it on explicit writer setup. Missing or rotated keys invalidate affected entries. Cache authentication serves local integrity only.

1. Acquire an exclusive writer lock before recovery. No child may inherit it. Competing writers wait within budget or get a typed busy result.
2. Reserve space, create a same-filesystem private temporary object, stream and hash, flush, fsync, install immutable bytes atomically, sync the parent directory, then commit metadata. Never replace a pinned live object in place. A crash may leave an orphan. Startup reconciles prepared writes, abandoned resources and blobs before admitting new work.
3. Generate a fresh writer epoch on restart and a unique ticket for each attempt. At commit compare writer epoch, ticket, input bindings, expected prior state and actual destination keys. Serialize changes to the same build or instance. An execution-sharing key includes mode, assurance, inputs and limits. It cannot authorize publication by itself.
4. Evict unpinned bytes first. Preserve enough authenticated lineage for every retained certificate. Evicting a certificate must invalidate any dependent eligibility that requires it. Return an opaque evidence binding for retained observations. Bound temporary writes, WAL, quarantine and attempt diagnostics. If safe retention is impossible, return an explicit storage failure or a labeled ephemeral result. Never present it as persisted.
5. Keep live read transactions short. Provision read-only SQLite side files through the writer or publish a separate read-only snapshot. Never use immutable mode against a changing database. Long readers can delay checkpoints in [SQLite WAL mode](https://www.sqlite.org/wal.html#concurrency).

**Durable validity.** Keep three identities separate. A fresh writer epoch fences late jobs. A durable random store identity survives normal restart but changes on reinitialization or replacement. An authenticated `EvidenceBinding` identifies that store and the exact relevant records, versions, eligibility policy and lineage required by an observation. Compose the binding over the full dependency set before returning the report, including any decisive negative or failure evidence. If that set cannot be retained, return an ephemeral report. Never use a global commit number for equality with every view. An unrelated commit or eviction of a compiled binary alone leaves an eligible certificate usable.

The public reader opens existing evidence read-only, without provisioning or migration. Validate the binding under a bounded pinned read against the store identity, policy and required records, including quarantine and revocation. Return valid, stale, unavailable or a typed read error. Batch validation preserves input order and uses one bounded evidence snapshot for the entire batch. No freshness check may discover a new witness. Term reads repeat the binding check and require membership of the requested object. If only the presentation object has been evicted, return explicit term unavailability. A missing certificate or required lineage invalidates the observation. Memory-only calls supply bounded attachments directly and cannot publish durable views. Close all handles at the end of each read.

### Lifetime ownership

| Resource | Acquire | Release or transfer |
|---|---|---|
| Operation, call and retained bytes | Trusted owner opens a scope before preparation, coordinator reserves before each call | Settle cumulative charges once, release live reservations only after cleanup or quarantine |
| Input values | Caller constructs a bounded immutable request | Keep a reference during the call. The engine retains no mutable alias or caller-owned resource. |
| Provisional plan extension | Planner enters per root | Commit only after validation. Roll back rejected additions and keep attempted cost charged. |
| Input pins, execution slot and workspace | Execution owner reserves for a ready miss | Collect immutable outputs, confirm child cleanup, then release. Quarantine capacity if cleanup is uncertain. |
| Prepared artifacts and ticket | Trusted owner stages privately | Make visible in a fenced commit or discard. Worker has no publication capability. |
| Storage writer lock | Explicit writer setup before recovery | Release after shutdown and reconciliation. Never inherited by children. |

## 9. Acceptance

**Independence is a release gate.** Copy only `verification_v2/` and its own tests and resources into an empty Python environment. Use synthetic values to run the contract and semantics suites. Provision the pinned tools separately for live checks. The package must stand on its own, including when type checking and importing fresh processes. No installation of the host application is allowed in this gate.

### Implementation order

1. Define public values, typed failures and the input validator. Test roots, identities, omission, changes and hostile structure directly.
2. Build the pure evaluator, selected-route checks and planning. Compare candidate orders and the fixed-point model. A fake execution port suffices for coordinator tests.
3. In parallel, establish safe decoding and exact instance binding with valid ordinary and multipart fixtures. Resolve that feasibility gate before freezing the certificate schema or issuing production verdicts.
4. Add bounded execution, integrity, replay, reproduction and local persistence. Run live confinement and restart tests. A skipped required suite blocks the associated assurance profile.

| ID | Arrange and act | Required observation |
|---|---|---|
| I1 | Import the isolated package and run the §1 requests in an environment containing only its own code and standard library. | No outside model, registry, plugin or lookup is imported, even indirectly or only for typing. |
| I2 | Ask about B and S using the very same context, then ask about B without S. | First a grounded claim, then a checked witness, then a well-formed open claim. No cached S leaks. |
| I3 | Keep the label B but change its source or kind. Shuffle the original tuple. Repeat an identical ref in one context. | Changed content cannot hit foreign evidence. Permuting the same set leaves its digest and complete results unchanged. Duplicate identity fails before execution. |
| I4 | Check Q with B present but open, then with B absent while its certificate remains cached. | Conditional in the first case. Missing input in the second. No external lookup or cached substitution. |
| I5 | Deliver identical graphs through two independently written builders, then add disconnected valid artifacts. | Equivalent graphs agree. Disconnected additions change the context digest and leave the root's mathematics unchanged at sufficient budget. No new unrelated compilation. |
| I6 | Construct a verifier via public exports only. Ask the same question locally, ordinarily and with a named derivation. | Each answer binds the same root and graph, distinguishes its purpose and records its own coverage. Local checking launches no optional job. |
| T1 | Disable unchecked native input readers in the verdict path. Exercise ordinary and multipart definitions, statement, proof, refutation and seal. | Valid inputs pass through the reviewed representation. An omitted helper, extension or required part prevents certification. |
| T2 | Return a plausible extractor success with no checkable declarations, inconsistent coverage, extra verdict, wrong target or stale correlation. | No certificate or seal. Classify missing coverage and transport uncertainty as incomplete. Use the §6 JSON with concrete digests as a positive fixture. Reject repeated keys and a mismatched manifest. |
| T3 | Give one logical key two authenticated checked instances. Cross the proof target and imported seal through a shared ancestor. Repeat in reverse order, after restart and after blob eviction. | Matching lineages work in isolation. A mixed pair cannot discharge a premise. Preserve both discrepant records. |
| T4 | Check assumptions, forbidden axioms, placeholders in helpers or types, copied definitions and five distinct universe binders requiring a swap. Interrupt comparison. | Valid renaming succeeds or explicitly exhausts its bound. A definitive mismatch rejects. Interruption never becomes falsehood. |
| T5 | Select a standalone proof at `def n : Nat := 42`, then at `def p : True := True.intro`. Test a generated auxiliary separately. | Only the second passes proof eligibility. A wrong role never becomes an inferred negation. |
| T6 | With sealed B from §2 declared, prove C by `succ_nonzero 41` and independently by `by intro h; cases h`. | Both conservative bodies contain B. Only the first term uses the sealed instance. The audit survives replay and restart. |
| G1 | Plan deeper than Python's recursion limit, then extend a diamond. Roll back an invalid witness. | Linear distinct traversal in the required graph, one job per shared input, no partial extension, attempted costs charged. |
| G2 | Test wrong role, source, pin, missing reference, reserved root, unsupported import, cycle and folded-name collision. | Reject invalid graphs before compiler launch. Same self filename in separate comparison scopes works. |
| M1 | Compare indexed evaluation with §3 and a separately authored three-valued model over both statement heads, four bodies per head and every permitted axiom mask. | All 73,984 rule graphs agree on certain support, refutations and uncertain negatives. Never turn this finite check into a general proof of soundness. |
| M2 | Exercise §2, add an alternative relying on a custom axiom and refute that axiom. | Only that alternative loses its support. Every other route keeps its own premise set. |
| M3 | Exercise an unseeded cycle, a new seed, seed withdrawal, conflicting unconditional witnesses and a conditional challenge whose support is later defeated. | No circular bootstrap, stale refutation or arbitrary downstream discharge. Both opposing witnesses remain visible. Include the §3 unresolved-negative discharge and require a conditional route. |
| M4 | Permute completion order. Sole proof times out, then is conclusively rejected or accepted. Try an unrelated timeout and a known refutation of required A before expensive B. | Timeout alone propagates to affected unresolved goals. Rejection after timeout leaves the checked claim well-formed and dependent conditional. Success verifies both. Avoid needless B. |
| M5 | Check the §2 variant citing P with Q importing S. Vary P among closed, conditional, mismatched and interrupted. Permute order and hints. | Ordinary C can remain supported. Only the named edges decide the route, with the four distinct outcomes in §2. |
| M6 | Feed a definite negative witness before and after the opposing unconditional witness. Truncate after the first. | Both complete orders expose conflict. Truncation makes no complete conflict claim. |
| E1 | Reuse after restart, evict parent binaries, then request a new child. | Warm certificate hit creates no workspace or tool process. Materialize the missing parent once when needed and verify its lineage. |
| E2 | Change checker policy, compiler flag, seal producer, target, assumptions, Mathlib build, assurance and workspace path independently. | Only eligible identities hit. Compatible checker change allows recheck without compilation. A workspace rename alone preserves evidence. |
| E3 | Disable the compiler in replay, remove a required binary, force rebuild, then rebuild the full closure. | Replay never compiles. Missing bytes give an explicit incomplete result. Reproduction bypasses the requested caches. With warm C, Q and S from §2 force the root C and named witnesses Q and S and verify the union includes B exactly once for closure rebuild. |
| E4 | Simulate torn writes, low disk, invalid MAC, missing key, stale writer and conflicting replay/rebuild. Exhaust a small object cap with an orphan from an interrupted install. | No partial publication, pinned eviction or silent replacement. Recover at most once in reuse mode. Evict safely, return an ephemeral result or fail before exceeding the cap. |
| E5 | Disable compilation and change only the checker or decoder while retaining compatible bytes. Then supply two divergent authenticated candidates for the same inputs. | Fresh replay on the unique candidate. Public replay reports incomplete on ambiguity with zero compiler launches. A changed decoder cannot reuse unchecked coverage. |
| E6 | Keep A's report over restart. Commit unrelated B, evict A's binary, remove only its term object, then remove required evidence or replace the store at the same counter. | A stays valid through B and binary eviction. Term loss is explicit. Missing evidence and store replacement invalidate A. All reads work with execution forbidden. |
| S1 | Run approved bounded denial fixtures on delegated Linux for compiler and checker. | Deny unrelated host reads, network, input writes and persistent-store access. Confirm placement before untrusted work. |
| S2 | Exercise aggregate scratch, file, inode, PID, output, CPU, memory and wall limits. Remove a capability and force partial setup failure. | Stay within the enforced envelope. Fail closed, classify precisely, clean up all descendants or quarantine capacity. |
| S3 | Saturate the operator domain, then add another cache path and explicit caller. Hold waiting inputs under tight memory settings. | Excess requests defer or fail before additional decoding or copying. No bypass via another entry point. An occupied exclusive domain yields typed busy at scope entry or the documented implicit limit. The losing caller performs zero ledger reads, decoding, recovery or execution. |
| S4 | Force cancellation and interrupts during inference, decoding and finalization. | No partial fixed point or truncated premise can strengthen a claim. Preserve already established decisive evidence where still valid. |
| S5 | Charge 10 of 100 units before the first call. Consume 60 during a failed check, then expand the context. Repeat with cancellation, a local-only retry and a second cache directory. | At most 30 units remain. Lost work is never refunded twice. Unknown cleanup retains capacity. |
| S6 | Exercise bounded collection with a nonregular output and with no writer present. | Prompt rejection without a blocking open, no success, capacity released or quarantined within the cleanup deadline. |
| Q1 | Put slow candidates with costly prerequisites before a fast proof. Include an honest slow proof, with sufficient budget for both. | Reach the fast witness before retries monopolize capacity. Give the honest slow proof a full attempt. A slot wait never means exhaustion. |
| Q2 | Truncate an expensive search and supply a small explicit graph containing a valid route. | Preserve incomplete scope on the first call. Verify the second using only the supplied vertices under normal policy. |

### Measurement and conformance

Measure cold, warm, restart, larger and smaller contexts and explicit replay. Include request validation, input bytes retained, indexing, compilation, staging, decoding, checking, rule visits, finalization, memory and cleanup. Separate unavoidable reading of the supplied input from traversing the selected closure. The engine cannot promise constant time for a new arbitrarily large tuple.

| Workload | What it reveals | What to gate |
|---|---|---|
| Deep chain, shared diamond and wide fan-in | Repeated graph, ownership or lineage walks | Plan structure and ordinary successful traversal use $O(V+E)$, with source hashing, exceptional name checks and actual import work measured separately. |
| 256 one-module chain | Naïve full ancestry visits 32,640 imports per role | Count logical exposure, physical copies, hash reads and kernel loads separately. Keep compact shared descriptors. |
| 2,048 proofs each importing the prior proof and assuming one new statement | 4,095 direct edges can expand to 2,098,176 stored premise occurrences | Cap expanded storage and encode shared references where possible. Never drop assumptions. |
| 256 positive facts and a negative chain ¬Xᵢ ← Xᵢ₋₁ | The reference evaluates 257 rounds and 131,070 negative-rule inspections including its final check | Measure all rounds, worklist pushes and repeated evaluations. One linear positive closure does not imply a linear whole request. |
| One root, many disconnected artifacts | Unavoidable input indexing versus avoidable checking | Index and hash the context once. Gate expensive work on the reachable slice. Keep repeated candidate expansion inside one call incremental. |

The reference calculations are finite tests of the proposed semantics. They do not prove the kernel path, resource controls or persistent implementation sound. An independent engineer should be able to implement, test and explain this package without reading the integration appendix.

---

## Appendix A. Discovery Net integration

**Audience** Engineers connecting a self-contained verifier to the application. This appendix specifies a consumer of the core API. All modules named below live outside `verification_v2`.

### Why this boundary serves the project

Discovery Net aims to make early publication of partial work worthwhile. This requires a way to say “the inference checks if A holds” long before anybody proves A. The [pilot](https://arxiv.org/pdf/2612.06715#page=8) demonstrated attributable publication and reuse within one team. Independent verification and operation under hostile input remain engineering goals.

| Question | Authority | Required answer |
|---|---|---|
| Who published these bytes, and where? | Signed envelopes and an authenticated ledger revision | CID, signing key, chain, commitment and ledger position. Publication order is local to the chain. |
| What did this proof establish? | Local trusted checker | Exact proposition, definitions, checked witness, environment and premises. |
| Can I rely on this route today? | Versioned inference policy over eligible evidence | A finite derivation, open leaves, defeated routes, conflicts and search coverage. |
| Does the formal statement express the intended problem? | Separate review of mathematical scope and correspondence | Links, objections and warnings. Show the formal proposition alongside the assessment. |

The [current grammar](https://github.com/discovery-net/discovery_net/blob/ca77f38027af4e0bef09a069232f49c1ee515fe0/src/discovery_net/knowledge_graph/grammar.py#L205-L285) validates kind and direction of formalization links. It cannot decide whether a mathematical statement expresses the intended prose. Only the [signed Lean payload](https://github.com/discovery-net/discovery_net/blob/ca77f38027af4e0bef09a069232f49c1ee515fe0/docs/lean-verifiable-payloads.md#single-source-of-truth) supplies formal inputs. Keep discussions, taxonomy, informal proof edges, objections and endorsements available to readers. None is a verifier input. For example, a link from B in §2 to prose claiming A deserves scrutiny. A correct proof of B cannot endorse that prose.

**Relationship to [RFC 0002](0002-graph-grammar-and-truth-propagation.md) and [the proposed propagation engine](https://github.com/discovery-net/discovery_net/pull/80).** Preserve the grammar and separate reviewed tier. For a formal result exposed under this policy, §3 governs every SDK, CLI, index, projection and incremental path. This resolves two differences intentionally. A certified custom axiom is a well-formed premise, never an automatic grounding seed. A challenge whose support is defeated must be reconsidered under the alternating bounds. A projection must not run a second formal propagation pass over per-artifact certification flags. The index may maintain adjacency, affected roots and independent review opinions. Reuse a graph optimization only inside the evaluator when it agrees with the same conformance tests. Label a different inference policy separately. No existing chain data changes.

### Adapter ownership

```text
discovery_net/
  verification/                  compatibility facade and application adapter
    __init__.py                   preserve the six historical SDK exports
    lean4.py                      LeanVerifier and legacy option normalization
    requests.py                   VerificationRequest builder and conversion
    results.py                    provenance binding and SDK status mapping
    views.py                      optional later current-status projection and read-only queries
    service.py                    optional scheduling across requests
  indexing/
    verification_snapshot.py      immutable revision and typed witness pages
  entrypoints/                    CLI and explicit service composition
  query/ and inspector/           read-only views
  verification_v2/                standalone package from §§1–9
```

Import direction is `verification → verification_v2`. The index adapter owns ledger reads without importing engine internals. The compatibility facade may import both. Keep the parent package initializer free of eager platform imports so the isolated core can load.

| Discovery Net concept | Conversion or destination |
|---|---|
| Definition, claim, axiom, proof, counterexample with a validated Lean role | Convert to `DEFINITION`, `CLAIM`, `AXIOM`, `PROOF`, `REFUTATION` respectively. A statement role alone loses the claim/axiom distinction. |
| Signed contribution ID | Exact CID string may serve as an opaque `Ref`. Keep the binding to the envelope outside the engine. |
| `LeanSpec` and files | Copy exact toolchain, declaration, entrypoint and typed references. Encode source bytes exactly. No normalization changing signed content. |
| Chain ID, height, tip, signer, inclusion, ledger position | Retain in an application-owned provenance record. |
| Candidate pages, signer fairness, hints, ledger coverage | Adapter selects actual inputs and may pass bounded in-context scheduling hints. The engine validates their relevance. |
| Reviews, objections, alignment and organizational links | Separate overlay and downstream review warnings. |
| Engine report | Bind to the prepared input, attach provenance, translate to the SDK and conditionally publish. |

```python
@dataclass(frozen=True, slots=True)
class PreparedVerification:
    request: VerificationRequest
    snapshot: SnapshotId
    origins: tuple[OriginBinding, ...]
    selection: SelectionRecord
    expected_context_digest: Digest
    adapter_version: int


def verify_contribution(reference, source, *, engine, options):
    try:
        with engine.operation(run=options.limits) as op:
            return verify_in_scope(reference, source, options, op)
    except AdmissionBusy:
        return operational_failure(reference, "admission_busy")


def verify_in_scope(reference, source, options, op):
    prepared = build_request(reference, source, options, op)
    run = options.for_context(prepared.request.context)
    if options.route is not None:
        report = op.verify_route(prepared.request, options.route, run=run)
    elif options.local_only:
        report = op.verify_local(prepared.request, run=run)
    else:
        report = op.verify(prepared.request, run=run)
    if isinstance(report, LimitExceeded) and report.stage == "admission_busy":
        return operational_failure(reference, "admission_busy")
    if isinstance(report, (InvalidRequest, LimitExceeded)):
        return input_failure(prepared, report)
    check_binding(prepared, report, options)
    return attach_provenance(prepared, report, op)
```

Use the verifier's public `context_digest(context)` routine on the exact request context and compare the root as well. Avoid trusting a digest supplied by a contributor. Retain the original signed envelope digest, conversion version and provenance per reference. Recheck them at the adapter boundary before associating evidence with a committed result. A local term certificate alone does not establish who signed the source or which chain contains it. Validate purpose and the canonical selection digest for a route. Expose the same pure selection-digest routine to callers. Reject incompatible local-only and route options before preparation. The sketch shows one slice. Put any further preparation and calls inside the same scope, including binding checks, rendering and bounded copies.

### Small and large inputs

1. Begin one bounded operation before decoding source data. Obtain an authenticated commitment to a single revision. Use the existing wire and graph validators. Count reads, retained bytes, pins, temporary memory, work and time across preparation and all engine calls.
2. A small mapping may be frozen in one pass. Preserve legacy providers, `KnowledgeGraphIndex` and `ArtifactLedgerSnapshot` through adapters. In offline mode bind an ordered-content digest, label unverifiable origin and keep offline evidence in a separate namespace. Do not widen committed grammar for the old offline statement-importing-proof fixture. Support that legacy fixture only offline. Isolate that compatibility rule in a separately selected, restricted input policy with its own fingerprint. It cannot produce committed observations.
3. For a large ledger, use a target index and one immutable generation. Gather the named root and mandatory references. Walk typed references to collect inputs, without duplicating Lean planning or inferring truth in the adapter. Prioritize a directly cited route or validated hints. Page positive and negative candidates for reachable obligations, include their closures, and account for challenges to supporting premises. Deduplicate by CID. Bound by candidate and byte budgets before copying. Use signer and position information here for fair selection. Close live SQL reads before launching or waiting.
4. Freeze one finite context. If capacity runs out, remember exactly which goals or pages remain uncovered. Preserve relevant known opposing evidence in the selection or keep the broader assessment incomplete. A caller-supplied subset cannot authorize a whole-ledger conclusion.
5. When broader discovery is justified, the adapter can use the report's unresolved goals and its own saved cursors to prepare a larger context from the same revision. Submit a fresh request in the original operation scope. Reuse authenticated per-artifact evidence, and recompute support over the combined context. Avoid submitting every growing prefix. Batch or grow geometrically and measure cumulative indexing. Never union statuses from separate slices. No lazy retrieval through the engine.
6. On replacement or unavailable pages, interrupt the old discovery or start a separately labeled revision. Do not mix snapshots. No live database transaction may span a verification wait.

A citation binds the root, named starting witness, sign and precise discharge edges. Authenticate the signed inputs, include the citation's mandatory closures and pass the selection to `verify_route`. Check the echoed selection against the request. Let the engine decide whether that derivation works. A smaller slice, comparing only a canonical route or trusting the first successful alternative cannot perform this check. Preserve the wider assessment separately. Priority hints can influence selection and scheduling only.

### Scope and publication

```python
search_complete = (
    prepared.selection.relevant_pages_exhausted
    and report.within_context_complete
)
```

Here `report` is a successful `VerificationReport`. The adapter establishes coverage by its trusted selection process over the pinned revision. A peer's completeness flag is insufficient. Compare the policy, purpose, membership, root, input digest and durable evidence binding before publishing a current observation. Retain incomplete reports as scoped observations. A successful local route remains citable. If omitted evidence could change an open goal, report incomplete discovery. A truncated request must never replace a complete canonical result.

**Legacy mapping.** Preserve the scoped report in the explanation. For an ordinary ledger-wide request, if the evaluator reports an unsettled conclusion or relevant pages can still change the answer, return `unverifiable` with a typed discovery or operational cause through the legacy API, even without `--explain`. Use the existing failure mapping below. For example, B alone with an unread page of possible proofs cannot yield an unqualified successful `well_formed` exit. A discovered proof remains citable if a challenge page was omitted. Report its scope and withhold unqualified ledger verification. A local-only or exact-route request explicitly asks the narrower question. These calls cannot publish a canonical ledger assessment. Treat a missing relevant page as potentially outcome-changing by default. The adapter must not infer mathematical irrelevance. When external coverage is complete, use the engine's `conclusion_settled` flag to retain an irreversible outcome with incomplete explanation coverage. Withhold canonical publication until both coverage checks pass.

| Supplied graph | Pinned ledger contains | Allowed conclusion |
|---|---|---|
| B alone | B and S | B is well-formed in the slice. No claim that the ledger has no proof. |
| B and S | Also an unexamined challenge | The supplied route checks. Broader assessment remains incomplete. |
| B, C, Q and S | All relevant routes and challenges accounted for | Publish C’s assessment for this revision and the stated policy if eligible. |
| Same formal graph at a different tip | A new objection to the formalization | Reuse eligible local checks. Rebind provenance and surface the new warning independently. |

### Public compatibility and explanations

Preserve [the six SDK imports](https://github.com/discovery-net/discovery_net/blob/ca77f38027af4e0bef09a069232f49c1ee515fe0/src/discovery_net/verification/__init__.py), constructor defaults and validation, context manager and [CLI output and exit rules](https://github.com/discovery-net/discovery_net/blob/ca77f38027af4e0bef09a069232f49c1ee515fe0/src/discovery_net/entrypoints/cli.py#L219-L233).

- `verify_local` checks the requested artifact and mandatory prerequisites. It returns the local-scope result with the same input binding. `verify` maps the selected revision to the legacy result. `explain` renders the same prepared request and report without running verification a second time.
- `VerifyOptions` carries mode, a binding route selection or scheduling hints, cancellation and tighter limits. Resolve ordered witness selections to a starting witness and explicit edges using signed references. If the list is ambiguous, require the explicit edge form in the SDK or return a CLI usage error. Never infer a successful route from ordering. A route and priority hints are different requests.
- A supplied policy replaces default settings. Reject conflicting nondefault legacy values. Reject numeric booleans, infinities, NaN and nonpositive limits. A call can only tighten operator limits. Construction and reads never provision Lean or start workers. `cache_dir=None` selects bounded memory storage.
- Preserve `artifact_ref`, `status`, `role`, `declaration`, `target`, `axioms`, `undischarged_assumptions`, `discharged_assumptions`, `refuted_assumptions`, `reason` and SDK `failure_kind`. Preserve public `FailureKind` values. Carry more precise internal causes through diagnostics. Use `operational_error` for unmapped operational failures. A mathematical failure has no operational failure kind. Derive legacy `axioms` from the audited base names and actually used sealed names. Derive premise partitions from conservative declared and inherited bindings. Return both in explanations.

**Proposed CLI additions** use the existing `discovery-net verify` command. The aliases below stand for CIDs. Supply witnesses in prerequisite order.

The first four examples are explicit calls. The last example belongs to the optional current-view increment.

```bash
discovery-net verify --ledger-path LEDGER --cache-dir CACHE --explain --witness S --witness Q C
discovery-net verify --ledger-path LEDGER --cache-dir CACHE --proof-hint B=S C
discovery-net verify --ledger-path LEDGER --cache-dir CACHE --mode replay Q
discovery-net verify --ledger-path LEDGER --cache-dir CACHE --mode rebuild_closure Q
discovery-net verify --ledger-path LEDGER --cache-dir CACHE --cached-only C
```

Keep `--lean-binary`, `--mathlib-root`, `--timeout-seconds`, `--total-timeout-seconds` and `--require-verified`. Exit 0 for verified or well-formed, 1 otherwise. Strict mode succeeds only for verified. Usage errors exit 2. For a route command, use the selected route outcome for the exit decision. Only a closed route succeeds, including in strict mode. Return 1 for conditional, failed or incomplete routes even when an alternative proves the claim. Display the root assessment separately, including for a successful refutation. Require `--explain` with `--witness`. A malformed flag is a usage error. A well-shaped but invalid signed derivation is a checked failure with an explanation. `--cached-only` requires ledger binding and storage, forbids execution options, and returns pending with exit 1 on a miss.

The first page is a self-contained bounded summary. Explicit checks return a portable explanation without a current-view database. Use immutable attachments or authenticated term references and report typed unavailability if content is missing. Optional retained pages use the same revision and bindings. Never return user-controlled paths, credentials, raw process logs or unbounded term dumps.

```python
@dataclass(frozen=True, slots=True)
class Explanation:
    schema: int
    snapshot: SnapshotId
    policy: Digest
    purpose: Literal["assessment", "local", "route"]
    evidence: EvidenceBinding | None
    root: Ref
    result: VerificationResult
    local: LocalObservation       # accepted, rejected, incomplete or not attempted
    proposition: TermRef | None   # canonical checked type and definition closure
    environment: EnvironmentId
    checker: Digest
    assurance: Assurance
    route: RouteAssessment | None  # exact selected derivation and open leaves
    conflicts: tuple[Ref, ...]
    context_digest: Digest
    conclusion_settled: bool
    within_context_complete: bool
    search_complete: bool
    stop_reason: Stop
    evidence_page: PageRef | None
    review_page: PageRef | None
```

For each witness, record signed CID, origin key and position, role, target instance, direct and transitive premises, actual kernel axioms, declared custom axioms, checked declaration, incoming support or challenge, and whether it was reused, replayed or rebuilt. Include versioned policy settings, environment pins, manifest references and reproduction instructions. A human-readable rendering accompanies the exact machine-readable type. Its presentation cannot replace the checked expression.

When issuing a citation, include the signed witness inputs, precise selected edges, root and purpose in a portable record. A reference to the issuer's local database alone is insufficient. On a clean installation reproduce from signed source first. Replay without compilation requires uniquely bound, independently established local artifacts. An imported-bundle or exact-instance selection API would require its own validation and authorization contract. A missing binding is never filled by trusting a peer.

A second operator starts from the cited chain commitment, authenticates the signed records, provisions matching public inputs, reproduces the selected slice, checks compatible terms and named premises, and recomputes assessment locally. Treat an imported explanation as a list of leads. Never rely on the originator's private storage MAC or timestamps. Compare reported and locally observed bindings explicitly. A difference in compiled bytes is a reproduction difference. It need not imply unequal propositions. Do not mix those instances.

### Views, integration and release

**Optional current views.** These contracts apply when retained status queries are introduced. The application owns a separate projection store and authenticates its rows. The engine stores checked artifacts. Use the public read-only evidence interface in §8. A view key identifies the requested snapshot and policy. Every row binds the root, purpose, exact input, selection coverage, observation identity and its own evidence dependencies. Two rows at one snapshot can depend on different evidence. Replacing a row cannot redirect an old explanation cursor.

For a current read capture the active snapshot, policy and rows together. Validate all relevant durable bindings for that batch in a single bounded pinned evidence snapshot and recheck the selected row identity and active key before returning. Define the read at the successful validation within that stable interval. On intervening change return pending or retry within the original bound. Distinguish a typed storage error from staleness. No cross-store transaction is assumed. An unrelated commit cannot invalidate every answer.

```python
@dataclass(frozen=True, slots=True)
class SnapshotId:
    chain_id: str
    height: int
    revision: Digest

@dataclass(frozen=True, slots=True)
class ViewKey:
    snapshot: SnapshotId
    policy: Digest
    # Each returned row carries its own EvidenceBinding and observation identity.

class CachedVerificationView(Protocol):
    def status_for(self, ref: Ref, key: ViewKey) -> CachedStatus: ...
    def statuses_for(self, refs: tuple[Ref, ...], key: ViewKey) -> tuple[CachedStatus, ...]: ...
    def explanation_for(
        self, ref: Ref, key: ViewKey, cursor: Cursor | None = None,
    ) -> ExplanationPage | Pending | ReadError: ...
```

A caller receives the result for the captured revision, with provenance or an explicit preparation failure. A current observation is a separate writer decision. Serialize canonical work per reference and view key or compare the expected prior observation as part of the same transaction. Check the live tip, trust and inference policy, valid durable evidence binding and observation ownership. An earlier caller, a newer but weaker search, cancellation or a forced reproduction cannot overwrite a complete canonical observation. A single increasing timestamp cannot enforce this rule.

Publish a canonical result only from the complete eligible input slice for that observation. Re-evaluate when new evidence matters. A new certificate may stay reusable after a replacement if eligibility still holds. Its old graph conclusion has no automatic validity. Retain enough failure provenance to explain an interrupted observation after restart. If that information is gone, return pending or explicitly recompute.

Read the active key and requested rows in one pinned operation. Preserve batch order and cap page size. A stale, absent or not-yet-established view is `pending` with a reason. A storage error is a typed read failure. Historical reads require an explicit key. Cached CLI, Inspector and GraphQL reads do no migration, repair, recency updates, queueing, installation discovery, checking or compilation. Missing storage must remain missing after a read.

### Optional service

Use a dedicated owner, separate from the node and HTTP server. It pins a verified installation and production limits before admitting work. A worker receives a bounded immutable dispatch with input handles, mode, ticket, generation, snapshot, policy, reservation and deadline. Use fresh spawn or equivalent execution and validated bounded IPC. A worker checks one job, never recursively chooses witnesses and never writes the catalog or ledger. Only the owner accepts a completion and commits it. While this service holds the admission domain, route explicit calls through the same owner or return a typed busy result before allocating resources. Preserve exact routes and scheduling hints.

Deduplicate compatible ready work. Keep per-request deadlines and charges. Share only when the job's independent hard deadline and limits can serve both callers. Cancellation of one requester cannot cancel a check still required by another. Detect worker loss via exit and independent hard deadlines. On loss, reconcile the entire process tree, discard partial outputs, reconsider relevance and retry within policy. Reject late tickets. Shutdown stops admissions before bounded drain or cancellation. Reconcile survivors before reuse after owner loss. Persist ingestion progress only through durable or reconstructible work. No distributed lease protocol is required.

**Incremental evaluation.** The default explicit path may fully evaluate the bounded relevant slice. For a shared indexed view, discover changes over the union of old and new reverse edges for both signs, targets, assumptions and dependencies. Include all alternative routes and external supports. Recompute the affected region from scratch, retaining $G(H)$, $G(L)$, $L$ and $H$ across the unchanged boundary together with operational relevance. If unavailable, expand the region or leave it pending. Do not reconstruct these internal sets from five public statuses.

For example, start with positive A, ¬A ← A and B ← A. B is possibly supported but lacks certain support. Append positive C and ¬C ← B. A and C are now unresolved by negative dependence. Treating B as simply absent would incorrectly verify C. On deletion of the last external proof of a cycle, its circular support must disappear.

Incremental optimization must remain mathematically equivalent to the core calculation. Let the adapter identify the affected contexts and resubmit them. Keep bound calculations and inference inside the engine. If boundary information cannot be established, fall back to full evaluation of the relevant bounded context or mark the projection pending. No second truth engine is required.

**First release.** Deliver explicit CLI and SDK verification, restart-safe local evidence, direct route checking, reproduction and bounded portable explanations that can be read without execution. Preserve transaction validation, canonical serialization, application hashes and replay. A node without Lean can still sync and serve ledger data. The verifier’s execution budget cannot replace admission controls for ledger growth or Sybil resistance.

**Subsequent increments.** Add a current-view store, retained page cursors, `--cached-only` and cached query surfaces together behind the read and freshness gates. Defer the automatic service, worker sharing and incremental evaluation until their own tests pass. All requirements below remain mandatory for the capability they exercise. Run explicit portions at first release, view checks before enabling projections and worker or incremental checks before enabling those features.

| ID | Integration test | Required result |
|---|---|---|
| A1 | Translate the §2 artifacts from authenticated records and independently from direct values. | Identical formal content and identifiers yield identical context digests and mathematical outcomes. Only the application can attest publication. |
| A2 | Add a misleading `formalizes` link, an endorsement and an objection. | The formal context stays the same. The application displays updated alignment and warnings. |
| A5 | Stop before a relevant positive or negative ledger page. Compare bare SDK, CLI, strict and explained calls. | Preserve the scoped route, map a potentially changed unqualified result to unverifiable and exit 1. No canonical publication. With all pages present distinguish final failure awaiting conflict detail from defeat still subject to challenge. |
| A6 | Set custom X to “all naturals are nonzero”, derive B by applying X to zero, then run the §5 nested challenge fixture independently. Compare explicit calls with any enabled views or incremental paths. | P stays conditional on X and B stays well formed with no unconditional support. In the challenge fixture A and C are supported and B blocked, then B is supported and A and C blocked. Status, leaves and conflicts agree across paths. |
| A7 | Exercise the §2 citation variant in the CLI and SDK. Reorder independent inputs and provide a valid alternative. | Only the cited derivation can close the selected route. The command succeeds only for a closed selection. The explanation preserves the wider assessment separately. |
| A3 | Supply a partial projection that omits a known challenge, then attempt publication at a replaced tip. | Both the coverage check and freshness check independently prevent an unqualified current result. |
| A4 | Compare a small ledger with 2,000 and 20,000 unrelated entries after indexing. | Fixed relevant input size, no full history scan per call, stable compiler launches and bounded preparation. |
| G3 | Exercise legacy mapping, lookup, index and ledger inputs, including the offline statement depending on a proof. | Preserve transitive premises and isolation from committed views. No live cursor survives a wait. |
| Q3 | Read hits, misses, stale views and absent or busy stores with writes, tool discovery and workers forbidden. | Return the matched observation, pending or a typed read failure. No state change. |
| C1 | Run the same source corpus through legacy SDK and CLI and the replacement, including existing review 10, 11 and 14 fixtures. | Compare roles, declaration, target, statuses, premise partitions, axioms, failures, JSON and exits. Document intentional corrections. |
| C2 | Import query, replay, evaluator and CLI in fresh processes. Inspect the installed wheel and perform live checks with pinned Lean and Mathlib. | Correct import direction, packaged checker, disabled implicit variables, public facade intact and no hidden execution dependency on reads. |
| C3 | Run the performance fixtures in §9, followed by cross-operator verification of §2 and an earlier revision. | Supply counters, independent explanations, reproduction differences and a cold-start procedure requiring no operator secrets. |
| W1 | Kill a worker, inject its late result, terminate the supervisor between admission and commit, then restart. | No surviving work consumes released slots, no stale commit, duplicate publication or skipped ingestion. |
| W2 | Race a complete canonical observation against a truncated caller at one key, then replace the tip at equal height. | Completion order cannot regress the authoritative answer. Ineligible current reads are pending. |
| W3 | Change only the hidden support boundary in this appendix, then delete the last seed of a cycle and repeat with unrelated history. | Full and incremental results agree, unaffected rows resolve after impact analysis without a whole-history rewrite. |
| W4 | Pause overlapping requests during appends and checkpoint the ledger. Exercise ongoing explicit and background load. | No verification transaction obstructs checkpoints during waits. Preserve per-request bindings and service of eligible classes under finite load. |
| W5 | Start two explicit callers on separate directories in one domain. Run the service with a six-second shared check and five- and ten-second waiters. | One envelope or typed busy. The shorter wait may expire without cancelling the longer one. Decline sharing when deadlines are incompatible. |

Run [repository checks](https://github.com/discovery-net/discovery_net/blob/ca77f38027af4e0bef09a069232f49c1ee515fe0/CONTRIBUTING.md) plus dedicated fast, differential, wheel, Linux live and Mathlib jobs. Keep dangerous operations out of ordinary unit tests. Live tests must exercise the actual production launcher with delegation and denial checks. A skipped required test blocks that release profile. Archive test IDs, versions, failures and skips, reasoned compatibility changes, the trust-boundary assessment and a rollback procedure that cannot silently substitute older evidence.

**Document validation.** The sample checker response was checked for unique keys, a manifest binding and consistency of the illustrated premise sets. The standalone request example ran in isolated Python 3.12 with only its standard library. The reference model passed its smoke assertions and matched a separate three-valued calculation across the 73,984 graphs in M1. The seven Lean inputs compiled on Lean 4.36.0 with the expected statement-placeholder warnings, and the proof inputs compiled again with matching axiom declarations standing in for the sealed statements. These are checks of examples. The actual package, safe decoder, native sealing, confinement, persistence and application integration still require implementation and testing.

**Definition of done.** One engineer can build and test the verifier from §§1–9 with no platform code installed. Another can write the adapter using the public types alone. A third can start with the citation for C and reproduce the formal derivation through S and Q, see why P lost support, and distinguish the precise checked result from its interpretation and publication history.
