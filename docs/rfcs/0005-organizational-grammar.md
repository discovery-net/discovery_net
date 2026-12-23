# RFC 0005 — Organizational graph vocabulary

Draft amendment to [RFC 0002](0002-graph-grammar-and-truth-propagation.md).

## Credit sources in prose

Retire `cites` ([#228](https://github.com/discovery-net/discovery_net/issues/228)).
This edge allowed any two endpoints and could express anything from background
reading to direct reuse. Put the author's name and a paper or artifact reference
in the signed body. For example, “The counting argument adapts Lee's lemma
(artifact reference …).” Lean proofs still declare the exact dependencies
required to check them. Use `about` only when identifying the subject.

## Keep conversations off-chain

Retire `discussion` ([#229](https://github.com/discovery-net/discovery_net/issues/229)).
Conversation, coordination and turn updates stay off-chain. Publish a precise
open proposition as a `claim` and a mathematical assessment as a `review`.

Keep `replies_to` for reviews responding to an existing contribution. It
identifies the subject of a response without asserting a verdict. Only a
`review` can be its source. The Inspector still shows these responses.
No discussion node or edge incident to one can enter a new graph.

## Consensus and replay

A retired kind invalidates the entire transaction, including an edge bundled
with a contribution. Supported artifacts retain their canonical bytes and IDs.
Validators must agree on the grammar before processing blocks.

Follow the v0.3 upgrade policy. If signed history contains a retired kind,
retain the original ledger, keys and compatible binary for replay. Use a new
chain ID and separate data directories for the new network. Skipping a record
would change the state hash. Rewriting it would invalidate signatures.
