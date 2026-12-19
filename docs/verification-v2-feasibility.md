# Lean module verification feasibility

**The six fixed Lean 4.36.0 builds passed byte-for-byte reconstruction.**
Three ordinary objects and fifteen multipart outputs matched independently
encoded module views. The check reads candidate bytes without invoking Lean.
The separate kernel experiment still replays `direct` after dropping five
declarations, including a private helper, and every extension.

**Production remains blocked at RFC 0004 §6.** The reference graph covers only
the bundled fixtures. Unrecognized modules, mismatches, omissions and exhaustion
leave coverage incomplete. No certificate, trusted import, seal or graph rule
can follow from this probe. It accepts no submission arguments.

## Reproduce the experiment

Use a trusted checkout and installation on a POSIX development machine. Run from
the repository root with the development environment active, Python 3.12+
and Lean 4.36.0 installed at
`~/.elan/toolchains/leanprover--lean4---v4.36.0`. The probe checks the compiler's
reported revision `611c117bfaf7b7ae1cfcf246ce6fba31e8f509e9`. It uses Lean's
bundled libraries only. Neither Lake nor Mathlib is involved.

```sh
python -m tools.verification_v2_probe
python -m pytest -q tests/test_v2_module_coverage.py
DISCOVERY_NET_RUN_V2_PROBE=1 python -m pytest -q tests/test_v2_probe.py
```

The [runner](../tools/verification_v2_probe/__main__.py) accepts no inputs.
It creates a temporary workspace, clears inherited Lean paths, stages only the
fixture dependency and discards the workspace. The processes share a 60-second
deadline. The builds and audit use one Lean thread, Lean memory and heartbeat limits,
a 1 MiB per-file limit and at most 64 KiB of reported diagnostics.
**This is an unsandboxed development experiment.** These limits provide no
host isolation or aggregate resource guarantee. Never point the native reader
at a submission. The production factory and evidence store never call the probe.

## How coverage is established for these fixtures

1. The [fixture policy](../tools/verification_v2_probe/coverage.py) pins each
   ordinary source by digest and constructs its multipart header. The only
   planned local dependency is `Witnesses` importing `Sealed` from the same
   build layout. `Claims` is always separate.
2. The [declaration DAG](../tools/verification_v2_probe/terms.py) specifies the
   actual expression trees, named constants, shared subterms, binder details
   and universe arguments. The sealed statement explicitly reuses the original
   type and helper and omits the proof. The [module views](../tools/verification_v2_probe/specimens.py)
   assemble every [ModuleData field](https://github.com/leanprover/lean4/blob/611c117bfaf7b7ae1cfcf246ce6fba31e8f509e9/src/Lean/Environment.lean#L109-L127),
   including import modifiers, declaration order, auxiliary ownership and
   extension payloads. Lean's [writer](https://github.com/leanprover/lean4/blob/611c117bfaf7b7ae1cfcf246ce6fba31e8f509e9/src/Lean/Environment.lean#L2201-L2259)
   exports different public and private views. For example, the public
   witness view exposes theorem signatures as axioms and the private view
   restores the bodies. The private view still has five exported axiom summaries.
3. The [Python encoder](../src/discovery_net/verification_v2/coverage_gate.py)
   emits the [v2 header and root](https://github.com/leanprover/lean4/blob/611c117bfaf7b7ae1cfcf246ce6fba31e8f509e9/src/library/module.cpp#L106-L144)
   and reproduces Lean's [object compaction](https://github.com/leanprover/lean4/blob/611c117bfaf7b7ae1cfcf246ce6fba31e8f509e9/src/runtime/compact.cpp).
   It supports the fixed 64-bit little-endian GMP layout, constructors,
   immediates, strings and arrays. It visits children first, reuses earlier
   identical objects and aligns successive parts to 64 KiB. Each module has
   a fresh address table. The IR signature and IR data use their own table.
4. The comparator requires exact filenames and immutable bytes for every
   expected part, including padding, pointers and scalar fields. It never
   follows a submitted pointer. After a complete module matches, the runner
   copies its matched object bytes for observation. Only the sealed fixture's
   object files enter the downstream compiler's local import directory.
   Both IR sidecars are compared and excluded from imports.

**Provenance.** The trusted inputs are the fixed Lean sources, their explicit
declaration and extension graphs, and pinned format details. Two clean builds in
different directories supplied the native observations used to transcribe
compiler-generated names, cache words, term elaborations and metadata. The
encoder reconstructs all addresses and sharing from those reviewed inputs.
Cache fields and exported summaries carry no mathematical authority. An
independent read-only structural walk checked tags, fields and payloads against
the reference graphs. The [offline tests](../tests/test_v2_module_coverage.py)
also compare the reconstruction to length-framed digests recorded from the
original builds. No run learns expected values from the files under test.

| Cumulative measure | Both layouts | Limit |
|---|---:|---:|
| Native bytes | 51,840 | 65,536 |
| Reference objects visited before structural deduplication | 1,834 | 4,096 |
| Object fields, including immediates | 3,267 | 8,192 |
| Longest object path, including reused subgraphs | 28 | 64 |
| Work units for collection, encoding and comparison | 160,657 | 1,000,000 |

One cooperative operation reserves the input bound plus one overflow byte and
8 MiB of working space during comparisons. Tests exercise each limit, mutate
cross-part references, remove imports, helpers, extension groups and individual
parts, and retain a proof in the sealed specimen. A damaged sidecar prevents
staging. The workspace reservation is a conservative allowance for the fixed
graphs. Process-tree and physical memory enforcement remain separate work.

## Observations on Lean 4.36.0

The [audit](../tools/verification_v2_probe/Audit.lean) starts from `Init` with
trust level zero and extension loading disabled. It replays the independent
[targets](../tools/verification_v2_probe/Claims.lean) separately from the
[sealed specimen](../tools/verification_v2_probe/Sealed.lean) and its
[witnesses](../tools/verification_v2_probe/Witnesses.lean). The target axioms
`all_ne_zero` and `answer_nonzero` supply only types. Both are absent
from the witnesses’ imports and replay environment. Replay rejects conflicts
with existing declarations. Each comparison target must type-check using only
the common `Init` base. A control excludes the statement type mentioning the
target-local `nonzero` helper even though the proof environment has that name.
The seal specimen replaces the proof of `succ_nonzero` with an assumption of the
same type and preserves the definition of `nonzero`. The comparison detects a
changed helper body or retained proof.

The probe checks that the closed types inhabit `Prop` and compares them in both
directions with kernel definitional equality. Walking replayed types and values
gave the same dependencies as the fixture commands `#print axioms`.

| Declaration | Type | Reachable axioms |
|---|---|---|
| `succ_nonzero` before replacement | `∀ n : Nat, nonzero n.succ` | `propext` |
| `succ_nonzero` after replacement | Same | `succ_nonzero` |
| `via_succ` through private `support` | `(42 : Nat) ≠ 0` | `succ_nonzero` |
| `direct` with the same import | `(42 : Nat) ≠ 0` | None |
| `zero_refutes` | `(∀ n : Nat, n ≠ 0) → False` | None |
| `proofDef` | `True` | None |

The controls distinguish `dataOnly : Nat` from a proof and detect a substitution
of the universal target for the claim about 42. The ordinary witness object
contained six declarations. In the multipart build the main, server and private
parts contained 5, 5 and 6 declarations and 8, 9 and 11 extension groups.
Only the private part contained `support`. The compiler also emitted `.ir` and
`.ir.sig`. The witnesses compiled with those sidecars excluded from the staged
imports. These counts apply only to the fixtures.

## What would open the gate

- **T1 for general submissions remains open.** Arbitrary inputs have no
  independently supplied complete graph. The fixed reference construction
  cannot validate a new submission. That requires a reviewed bounded structural
  decoder or a way to establish the full reconstruction independently, including
  policy checks on every extension and declaration. Lean's
  [native reader](https://github.com/leanprover/lean4/blob/611c117bfaf7b7ae1cfcf246ce6fba31e8f509e9/src/Lean/Environment.lean#L2129-L2137)
  assumes the type of a compacted region. [Lean's manual](https://lean-lang.org/doc/reference/4.36.0/ValidatingProofs/#validating-lean4checker)
  explains the structural trust involved. A
  [declaration export](https://lean-lang.org/doc/reference/4.36.0/External-Kernels/)
  alone cannot establish complete module coverage.
- **T2 remains open.** This experiment emits observations only. A separate
  confined checker must replay validated declarations against independently
  pinned targets and exact parent instances. Bind decoder and policy identity,
  complete manifest, canonical term and definition closure, each used assumption
  and the fresh request to one bounded, strictly parsed response. Exercise a
  complete positive fixture and withhold evidence on omitted coverage, duplicate
  keys, extra replies, stale requests or changed bindings.

The examples do not establish polymorphic comparison, source correspondence,
installation integrity, Mathlib compatibility, persistent instance identity
or §7 containment. Keep issuance disabled until independent conformance tests
cover those requirements as well.
