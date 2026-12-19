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

## Reading a decision

The experimental policy is `wfs-citation-v3`. The context and selected route
still use their original digests. Interpret each report under its own policy.

- `local` describes the check on the exact artifact. An accepted implication
  can have an unusable premise.
- `assessment.observed_status` records what follows from checked evidence.
  For a full assessment, `assessment.status` is `unverifiable` while outstanding
  checks could still change the verdict and the evaluator cannot certify it.
  A local-only request returns the observed reading and grants no signed conclusion.
- `assessment.certified_sign` is available only for an uncontested statement.
  A failed positive goal alone says nothing about whether its negation is usable.
- `assessment.completeness` and `route.completeness` each distinguish a settled
  outcome from a finished explanation. An explanation can be complete only
  when its outcome is settled. The report properties `conclusion_settled` and
  `within_context_complete` read these two flags for the ordinary question.
- `assessment.grounded` and `assessment.refuted` contain established premises.
  `remaining` covers open or undecided premises. A conflict marked
  `established=False` contains observed witnesses that could lose support.
- `route.grounded` records whether the selected derivation works on observed
  evidence before applying the endpoint veto. Its value is unknown when a
  missing check prevents that decision. `route.outcome` answers whether this
  exact use is safe in context. `route.complete` now means the explanation is
  complete. Use `route.completeness.outcome_settled` to check finality alone.

Consider a derivation of C from A and B. A definitive refutation of A settles
failure. If B has an outstanding challenge, the ordinary explanation still
needs that check. A rejected selected proof can likewise settle a citation
before any of its named children run. Those children stay in `unexamined`.

| Outcome settled | Explanation complete | Example |
| --- | --- | --- |
| No | No | A possible refutation can still veto a proof. |
| Yes | No | A required witness rejected and other steps were skipped. |
| Yes | Yes | All checks material to the verdict and its explanation have finished. |

If a proof and a refutation both ground, retain both witnesses and record a
conflict. Both signed citations fail at that target, even if neither uses any
premises. A citation of a refutation can close when the target fails and there
is no grounded or unresolved opposing proof. An independent proof can settle
a claim without repairing a failed selection.

In a selected route, omitted discharges remain open assumptions. A fully
checked but intrinsically unresolved challenge gives a conditional result.
Inspect `route.blockers` to distinguish these two cases. A pending check that
could affect the outcome gives an incomplete result. Every selected edge
must use the exact named witness, including for inherited premises.

## Inference and pending evidence

The compiler assigns each statement three logical atoms. A positive witness
derives P, a refutation derives N and a claim can discharge a premise only
through E. The body of each witness requires E for every effective premise.
An empty checked body is an unconditional fact. A custom axiom has no positive
seed. Disconnected evidence cannot supply a premise from outside the context.

```text
P(a) <- E(b), E(c)      a proof using b and c
N(a) <- E(d)            a refutation using d
E(a) <- P(a), not N(a)
```

The [alternating fixpoint](https://www.sciencedirect.com/science/article/pii/002200009390024Q)
computes a well-founded model. Each reduct removes rules blocked by a default
negation, erases remaining default tests and takes the least positive closure.
An unsupported positive cycle never grounds itself. A negative cycle can
remain undefined after every check finishes. Grounding rounds measure
positive derivation height in the observed model, independently of the number
of alternating passes.

The first solve covers accepted evidence. For outstanding checks, a second
solve bounds all completions of the fixed context in truth order
`false < undefined < true`. The lower copy contains required rules. The upper
copy adds possible rules with only guaranteed premises. Positive inputs stay
on their own side. Default negations read the opposite side. For each set S
of blockers the lower closure is contained in every admissible closure, which
is contained in the upper closure. Adding blockers can only remove consequences.
Induction over alternating passes therefore preserves both inclusions with the
crossed negative inputs. Matching endpoints certify a value, including
intrinsic uncertainty. Distinct endpoints can lose correlations and leave an
invariant answer unresolved, as in [#137](https://github.com/discovery-net/discovery_net/issues/137).

### How evidence reaches the solver

The planner checks intrinsic source errors even if another reference is
missing. A missing input prevents execution of its consumer. The available
premises can still guide discovery. A rejected input excludes every artifact
that requires it, including through intermediate imports. `observations` keeps
the original checks. `rejected_inputs` pairs each excluded consumer with a
failed prerequisite. Rejecting a proof supplies no evidence against its target.

Pending rules use only checked statement bindings to narrow their possible
support. A proof import contributes one auxiliary conjunction for its mandatory
assumptions and nested proof imports, shared across its pending consumers.
These extra rules occur only in the possible program. This lets a refuted
assumption rule out an imported path even if the local check timed out. Simply
visiting a blocked candidate cannot confer support on any statement.

### What a complete investigation covers

Assessment identifies the reason for each fresh check. A single job may be
both a named step and ordinary support. The scheduler checks the named root
before batching discharges. It prioritizes decisive opposition over alternative
support and uses hints to break ties within one goal and priority. Optional
jobs consume the candidate allowance. All work shares the operation budget.

The explanation covers direct premises and relevant conflicts. When one side
is established, another copy cannot establish it again. In a conflict, search
distinguishes rules by target, sign, declared assumptions and imports. Once a
rule has a definitely grounded witness, interchangeable copies need no further
checks for that purpose. Every observed witness remains visible. A named step
or mandatory dependency always requires its own evidence. A complete report
therefore need not enumerate every equivalent file in the context.

The operation charges repeated evaluations and reserves scratch and retained
snapshots. If either outcome has settled, interruption can return the last
completed evaluation with its own observation prefix and the actual stop
reason. A partial solver pass cannot establish a verdict. A forced check
that returns a validated contradiction quarantines the existing cache entry
even on cancellation. A cancelled check cannot publish a fresh result.

## Review order

All paths below are relative to [the standalone package](../src/discovery_net/verification_v2).
It imports its own modules and the Python standard library. The caller resolves
all graph data before each request. No callback can discover another vertex.

| Files | Responsibility |
| --- | --- |
| `contracts.py`, `context.py`, `selection.py` | Admit immutable inputs, bound sizes, reject ambiguous names and construct the only reverse witness index. |
| `planning.py` | Check edge roles, mandatory cycles, module scopes and simple Lean import headers for each requested closure. |
| `evaluation.py` | Bind the solver, accounting port and assessment policy for one snapshot. |
| `inference/` | Evaluate finite rules and uncertainty bounds using only dense atom IDs and an injected meter. |
| `assessment/evidence.py` | Derive eligibility from mandatory dependencies while preserving the original observations. |
| Other `assessment/` modules | Compile signed evidence and derive ordinary verdicts, citations, provenance, coverage and the reasons for outstanding checks. |
| `identity.py`, `evidence.py`, `storage.py` | Bind synthetic checks to sources and checked parent instances. Cache bounded local observations in memory. Never cache a graph conclusion. |
| `scheduling.py` | Choose a bounded batch of checks from the assessment's questions using priorities, previous attempts and hints. |
| `resources.py`, `api.py`, `coordinator.py` | Share an admission domain and operation budget, acquire observations and preserve a coherent report on interruption. |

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

For the extended sweep use `DN_WFS_SWEEP=1 pytest -s tests/test_v2_inference_sweep.py`.
It groups equivalent conjunctions into 160,000 solver inputs representing
43,046,721 labelings of 16 signed rules. A separate unfounded-set oracle checks
the completions. The test records 320,760 labelings with at least one stable
eligibility value left unresolved. This is a property of the synthetic family.
The citation tests evaluate 3,000 graphs with and without a named discharge.
For each settled outcome they check both acceptance and rejection of a pending
witness. A complete explanation must also survive those two resolutions.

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
