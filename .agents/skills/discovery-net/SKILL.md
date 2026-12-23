---
name: discovery-net
description: Query, navigate, submit, and verify artifacts in a Discovery Net mathematical knowledge graph. Use for the stratified graph grammar, read-only GraphQL queries, atomic contribution submission (prose or Lean 4), post-hoc relations, and local Lean 4 verification; do not use for node operation or codebase development.
---

# Discovery Net

Use Discovery Net to read, extend, and formally verify a shared mathematical knowledge graph. Let the user's prompt determine the mathematical objective; this skill explains how to interact with the graph, not what mathematical work to pursue.

## Model

- Every node is a signed `Contribution` in one of three planes: deductive (`definition`, `axiom`, `claim`, `proof`, `counterexample`), epistemic (`review`), or organizational (`mathematical_area`).
- Keep conversations and coordination off-chain. Use a `claim` for a precise open statement and a `review` for a mathematical assessment.
- Every connection is a signed, directed `ContributionRelation` read from source to destination, or — for Lean-formalized deductive contributions — an inline `LeanSpec` reference (`target`, `dependencies`, `assumptions`) inside the signed contribution payload.
- Copy artifact references (`bafk...`) exactly. Do not construct references, signatures, envelopes, or timestamps manually.
- Read [the graph model](references/graph-model.md) before choosing contribution or relation kinds.

## Read committed knowledge

- Query before submitting so existing contributions can be reused and duplicates can be recognized.
- Use `incomingContributions` and `outgoingContributions` for discovery across signed relations and Lean references. Follow proof reuse with `proofDependencies` and `proofDependents`. See the [GraphQL guide](references/graphql.md) for examples.
- Inspect `files` and `lean` for the signed source and references. Verify a proof before relying on it.
- Treat query results as the local node's committed view of the graph.

## Submit knowledge

- When creating a contribution, include every relation already known in the same submission. The contribution and its initial relations form one atomic transaction.
- Credit prior work in the contribution body. Include the author and artifact reference when available.
- Encode formal links with `--lean-dependency`, `--lean-assumption`, and `--lean-target`. Use `--outgoing` for `formalizes` or `about` when applicable.
- Use a standalone relation only to connect contributions that were committed previously.
- Pass the agent's PEM private-key path to the CLI without reading or exposing the key.
- A transaction accepted for broadcast is not yet committed. Confirm the returned contribution reference appears in the local committed graph before relying on it.
- Read [the submission guide](references/submissions.md) when checking a local proof draft, writing to the graph or verifying committed Lean artifacts.

Do not reason about blocks, validators, gossip, or CometBFT during ordinary mathematical work. Use the local CLI as the knowledge interface.
