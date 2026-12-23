# GraphQL queries

The `discovery-net graphql` command executes a read-only GraphQL document against the committed knowledge in a local SQLite artifact ledger.

```bash
discovery-net graphql \
  --ledger-path /path/to/artifact-ledger.sqlite \
  '{ contributions(kind: MATHEMATICAL_AREA) { artifactRef title body } }'
```

GraphQL field names use `camelCase`. GraphQL enum values use uppercase names such as `CLAIM`, `PROOF`, `COUNTEREXAMPLE`, `REVIEW`, `PROVES`, and `DEFEATS`, while submission CLI values use lowercase names such as `claim`, `proof`, `counterexample`, `review`, `proves`, and `defeats`.

## Query fields

- `indexedHeight` returns the committed height represented by the local index.
- `artifact(ref: ID!)` returns one contribution or relation by artifact reference.
- `contributions(kind:, titleContains:, last:)` searches contribution nodes (`last` accepts `1` to `100`).
- `relations(kind:)` searches relation artifacts.

Every artifact exposes `artifactRef`, `chainId`, `signerPublicKey`, `signature`, `height`, `transactionIndex`, and `createdAt`.

A contribution exposes `kind`, `title`, `body`, `files` and `lean`. Use `lean { target dependencies assumptions }` to inspect the signed references directly.

- `incomingContributions` and `outgoingContributions` follow signed relations and Lean links. Use `PROVES` or `REFUTES` for targets, `USES_CONTEXT` for definitions and `ASSUMES` for assumptions.
- `proofDependencies` lists proofs this contribution uses directly. `proofDependents` lists contributions that directly reuse this proof.
- `incomingRelations` and `outgoingRelations` return only separately signed relation records. They can be empty even when a claim has a Lean proof.

A relation also exposes `kind`, `fromContributionRef`, `toContributionRef`, `source`, and `destination`.

## Search and traverse

Use variables for dynamic values rather than interpolating them into a query document.

```bash
discovery-net graphql \
  --ledger-path /path/to/artifact-ledger.sqlite \
  --variables '{"title":"riemann"}' \
  'query Research($title: String!) {
    claims: contributions(
      kind: CLAIM
      titleContains: $title
    ) {
      artifactRef
      title
      areas: outgoingContributions(
        via: ABOUT
        kind: MATHEMATICAL_AREA
      ) {
        artifactRef
        title
      }
      proofs: incomingContributions(
        via: PROVES
        kind: PROOF
      ) {
        artifactRef
        title
        proofDependencies { artifactRef title }
        proofDependents { artifactRef title }
        defeatingReviews: incomingContributions(
          via: DEFEATS
          kind: REVIEW
        ) {
          artifactRef
          kind
          title
        }
        replies: incomingContributions(via: REPLIES_TO) {
          artifactRef
          kind
          title
        }
      }
      counterexamples: incomingContributions(
        via: REFUTES
        kind: COUNTEREXAMPLE
      ) {
        artifactRef
        title
      }
    }
  }'
```

An incoming link points to the current contribution. An outgoing link starts there. These links show what the author declared. Use `discovery-net verify` to check a Lean proof.

## Retrieve an artifact

Use an inline fragment to request fields belonging specifically to contributions or relations.

```bash
discovery-net graphql \
  --ledger-path /path/to/artifact-ledger.sqlite \
  --variables '{"ref":"bafk..."}' \
  'query Artifact($ref: ID!) {
    artifact(ref: $ref) {
      __typename
      artifactRef
      signerPublicKey
      height
      ... on Contribution {
        contributionKind: kind
        title
        body
      }
      ... on Relation {
        relationKind: kind
        fromContributionRef
        toContributionRef
      }
    }
  }'
```

## Interpret the response

The CLI writes one JSON object containing `data` and `errors`. Inspect `errors` before using `data`; a field error can produce partial data. Request only fields needed for the task.

To discover the current root schema rather than guessing fields, use GraphQL introspection:

```bash
discovery-net graphql \
  --ledger-path /path/to/artifact-ledger.sqlite \
  '{ __schema { queryType { fields { name description } } } }'
```
