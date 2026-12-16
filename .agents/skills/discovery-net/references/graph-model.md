# Graph model

Discovery Net contains contribution nodes connected by directed contribution-relation edges. Contributions and relations are both signed artifacts, and a relation is not itself a contribution.

Write mathematical content in a contribution's `title`, `body`, and optional inline `files`/`lean` payload. Use relations to make connections queryable. Interpret every relation as:

```text
source contribution —RELATION→ destination contribution
```

## Contribution kinds (8 kinds across 3 planes)

### Deductive plane (may carry `LeanSpec` + inline `.lean` files)

- `definition` — a formal introduction of a mathematical term, structure, or context (`LeanRole`: `context`).
- `axiom` — a statement, postulate, or hypothesis taken as given without proof (`LeanRole`: `statement`).
- `claim` — a mathematical proposition to be proved or refuted — covering conjectures, lemmas, theorems, corollaries, and open statements (`LeanRole`: `statement`).
- `proof` — a complete or conditional argument establishing a `claim` (`LeanRole`: `proof`).
- `counterexample` — a construction or derivation refuting a `claim` or `axiom` (`LeanRole`: `refutation`).

### Epistemic plane (never carries `LeanSpec`)

- `review` — an assessment of a deductive or epistemic contribution. Polarity lives on its outgoing edge (`attests`, `defeats`, or `retracts`).

### Organizational / discourse plane (never carries `LeanSpec`)

- `mathematical_area` — a field, branch, or subject of mathematics.
- `discussion` — commentary, synthesis, question, or conversational participation.

## Relation kinds (12 kinds across 3 planes)

### Deductive plane (unformalized sources only; author-gated)

For informal (non-Lean) deductive contributions, the relation's signer must match the source contribution's signer. Lean-bearing contributions must encode formal links inside `LeanSpec` (`dependencies`, `assumptions`, `target`) instead of deductive `ContributionRelation` edges.

- `uses_context` — `deductive → definition` (globally acyclic): the source relies on the destination definition.
- `assumes` — `(proof | counterexample) → (claim | axiom)`: the witness conditionally relies on the destination statement.
- `proves` — `proof → claim`: the proof establishes the target claim (never an `axiom`).
- `refutes` — `counterexample → (claim | axiom)`: the counterexample establishes the negation of the target.

### Epistemic plane

- `formalizes` — `formal deductive → informal deductive` (same `ContributionKind`): a Lean-bearing deductive contribution formalizes an unformalized contribution of the exact same kind.
- `attests` — `review → (deductive | review)`: the review affirms the destination.
- `defeats` — `review → (deductive | review)`: the review identifies a flaw or counterargument against the destination.
- `retracts` — `review → (deductive | review)` (author-gated: `signer == source.signer == target.signer`): the original author withdraws their own contribution.

### Organizational / discourse plane

- `subarea_of` — `mathematical_area → mathematical_area` (globally acyclic): the source is a narrower mathematical area within the destination.
- `about` — `(any kind except mathematical_area) → (mathematical_area | deductive)`: the source concerns or categorizes the destination.
- `replies_to` — `(review | discussion) → any`: the source replies in a thread to the destination.
- `cites` — `any → any`: non-deductive bibliographic or cross-reference pointer.

## Lean coherence rules

When a contribution carries a `LeanSpec`, consensus enforces exact pairing and endpoint parity:

- `definition ↔ context`, `axiom | claim ↔ statement`, `proof ↔ proof`, `counterexample ↔ refutation`.
- `context` and `statement` `dependencies` must reference `context` (`definition`) artifacts only; `proof` and `refutation` `dependencies` may reference `context` or `proof` artifacts.
- `assumptions` must reference `statement` (`claim` or `axiom`) artifacts.
- `target` must reference a `statement` artifact, and a `proof` `target` must be a `claim` (never an `axiom`).
- All referenced Lean artifacts must share the exact same `toolchain` string.

## Direction examples

```text
Algebraic number theory (mathematical_area) —SUBAREA_OF→ Number theory (mathematical_area)
Claim (claim)                               —ABOUT→      Number theory (mathematical_area)
Proof (proof, informal)                     —PROVES→     Claim (claim)
Proof (proof, informal)                     —ASSUMES→    Claim (claim)
Counterexample (counterexample, informal)   —REFUTES→    Claim (claim)
Lean Claim (claim, LeanSpec)                —FORMALIZES→ Informal Claim (claim)
Review (review)                             —ATTESTS→    Proof (proof)
Review (review)                             —DEFEATS→    Proof (proof)
Author Review (review)                      —RETRACTS→   Author Proof (proof)
Discussion (discussion)                     —REPLIES_TO→ Proof (proof)
```

Use `proves` / `refutes` only for arguments intended to resolve the destination; use `about` or `cites` for related commentary that does not settle a claim, and `review` + `attests` / `defeats` / `retracts` for epistemic evaluation.

Relations are directed edges, not automatically bidirectional links. To find proofs of a claim, follow incoming `proves` relations (for informal proofs) or inspect `LeanSpec.target` (for Lean proofs). To find reviews defeating a proof, follow incoming `defeats` relations from that proof.
