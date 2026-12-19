# Lean module verification feasibility

**Production remains blocked at RFC 0004 §6.** In both layouts the kernel replayed
`direct` after the probe supplied just that declaration, omitting five declarations
(including a private helper) and every module extension. A valid proof can survive an
incomplete extraction. The result for unsupported module coverage must remain
`Incomplete`. No certificate, trusted import, seal or graph rule can follow.

## Reproduce the experiment

Use a trusted checkout and installation on a POSIX development machine. Run from
the repository root with Python 3.12+ and Lean 4.36.0 installed at
`~/.elan/toolchains/leanprover--lean4---v4.36.0`. The probe checks the compiler's
reported revision `611c117bfaf7b7ae1cfcf246ce6fba31e8f509e9`. It uses Lean's
bundled libraries only. Neither Lake nor Mathlib is involved.

```sh
python -m tools.verification_v2_probe
DISCOVERY_NET_RUN_V2_PROBE=1 python -m pytest -q tests/test_v2_probe.py
```

The [runner](../tools/verification_v2_probe/__main__.py) accepts no inputs.
It creates a temporary workspace, clears inherited Lean paths, stages only the
fixture dependency and discards the workspace. The processes share a 60-second
deadline. The builds and audit use one Lean thread, Lean memory and heartbeat limits,
a 1 MiB per-file limit and at most 64 KiB of reported diagnostics.
**This is an unsandboxed development experiment.** These limits provide no
host isolation or aggregate resource guarantee. Never point the native reader
at a submission. The probe has no connection to the verifier or evidence store.

## Observations on Lean 4.36.0

The [audit](../tools/verification_v2_probe/Audit.lean) starts from `Init` with
trust level zero and extension loading disabled. It replays the independent
[targets](../tools/verification_v2_probe/Claims.lean) separately from the
[sealed specimen](../tools/verification_v2_probe/Sealed.lean) and its
[witnesses](../tools/verification_v2_probe/Witnesses.lean). The target axioms
`all_ne_zero` and `answer_nonzero` supply only types. Both are absent
from the witnesses’ imports and replay environment.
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

- **T1 remains open.** Lean's [native reader](https://github.com/leanprover/lean4/blob/611c117bfaf7b7ae1cfcf246ce6fba31e8f509e9/src/Lean/Environment.lean#L2129-L2137)
  treats compacted regions as module data before replay.
  [Lean's manual](https://lean-lang.org/doc/reference/4.36.0/ValidatingProofs/#validating-lean4checker)
  explains this structural trust assumption. Build and independently review a
  bounded decoder for the pinned format. Check every part and cross-part reference,
  ownership, imports, declaration graph, helpers, extension payloads and sealed
  exports. Budget shared nodes, edges, depth, bytes and work. Deny unaccounted
  sidecars. Test omissions against independently expected coverage. The
  [declaration export format](https://lean-lang.org/doc/reference/4.36.0/External-Kernels/)
  can carry terms but leaves module coverage unresolved.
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
