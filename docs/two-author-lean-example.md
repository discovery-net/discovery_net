# Publish and prove a Lean claim with two authors

One local peer is enough. A signs an open claim, B finds it on the ledger and
signs a proof, and a reader verifies both without either private key.

[Install from the checkout](../README.md#install) and put the project build
of `cometbft` on `PATH`. Use Bash, jq, OpenSSL 3 and Lean 4.36.0. On Linux,
configure the [verification sandbox](lean-verifiable-payloads.md#linux-sandbox-setup)
and export `DISCOVERY_NET_CGROUP_ROOT`. This example needs no Mathlib.

## Start a fresh peer

Open two terminals in the same empty private directory. In the first, run

```bash
discovery-net quick-start --home peer --chain-id lean-demo \
  --p2p-listen 127.0.0.1:28656 --rpc-port 28657
```

In the second, run `discovery-net status --home peer` until `state` is
`running` and `height` is positive. Run the remaining blocks in order in
one fresh Bash session. These author keys are disposable and separate from
the validator key.

```bash
set -euo pipefail
umask 077
openssl genpkey -algorithm ED25519 -out a.pem
openssl genpkey -algorithm ED25519 -out b.pem
rpc=http://127.0.0.1:28657
ledger=peer/artifact-ledger.sqlite
export ELAN_TOOLCHAIN=leanprover/lean4:v4.36.0
```

## A publishes the statement

`"accepted_for_broadcast": true` means the transaction passed CheckTx. It can
still fail to commit. Use the receipt’s `artifact_refs[0]` to look up the
committed contribution and its height. Retry only the lookup.

```bash
wait_for_commit() {
  local ref
  ref=$(jq -er 'select(.accepted_for_broadcast) | .artifact_refs[0]')
  for attempt in {1..10}; do
    discovery-net query --ledger-path "$ledger" artifact "$ref" 2>/dev/null && return
    sleep 1
  done
  discovery-net query --ledger-path "$ledger" artifact "$ref"
}

echo 'theorem one_plus_one : (1 : Nat) + 1 = 2 := by sorry' > Claim.lean
discovery-net submit contribution --rpc-url "$rpc" --private-key a.pem \
  --kind claim --title 'One plus one' --file Demo/Claim.lean=Claim.lean \
  --lean-toolchain "$ELAN_TOOLCHAIN" --lean-role statement \
  --lean-entrypoint Demo/Claim.lean --lean-declaration one_plus_one | wait_for_commit
```

## B finds the claim and checks a proof

Read the signed source and reference directly from the ledger. This fresh
chain has one claim. Its `sorry` leaves the proof open.

```bash
discovery-net graphql --ledger-path "$ledger" '{
  contributions(kind: CLAIM) {
    artifactRef title signerPublicKey files { content } lean { role declaration toolchain }
  }
}' | tee claims.json
claim=$(jq -er '.data.contributions[] | select(.lean.role == "STATEMENT") | .artifactRef' claims.json)

echo 'theorem one_plus_one_proof : (1 : Nat) + 1 = 2 := by rfl' > Proof.lean
proof_args=(--file Demo/Proof.lean=Proof.lean --lean-entrypoint Demo/Proof.lean
  --lean-toolchain "$ELAN_TOOLCHAIN" --lean-role proof
  --lean-declaration one_plus_one_proof --lean-target "$claim")
discovery-net verify-draft --ledger-path "$ledger" --require-verified "${proof_args[@]}"
```

With `--lean-target`, Lean checks that the proof's type matches A's statement.
Expect `status` to be `verified` and `target` to equal `$claim`. Only then
submit the same file and flags with B's key.

```bash
discovery-net submit contribution --rpc-url "$rpc" --private-key b.pem \
  --kind proof --title 'One plus one by reflexivity' "${proof_args[@]}" | wait_for_commit
```

## A reader finds the proof and verifies both contributions

Given only the claim reference and ledger, follow the signed `lean.target`.
The `incoming-relations` query returns an empty `artifacts` list here because
the formal proof link lives in the proof itself.

```bash
discovery-net query --ledger-path "$ledger" incoming-relations "$claim"
discovery-net graphql --ledger-path "$ledger" '{
  contributions(kind: PROOF) { artifactRef signerPublicKey lean { role target } }
}' | tee proofs.json
proof=$(jq -er --arg claim "$claim" '.data.contributions[]
  | select(.lean.role == "PROOF" and .lean.target == $claim) | .artifactRef' proofs.json)

discovery-net verify --ledger-path "$ledger" --require-verified "$proof"
discovery-net verify --ledger-path "$ledger" --require-verified "$claim"
discovery-net stop --home peer
```

Compare the two `signerPublicKey` values. They should differ. Both local checks
should return `verified`, first for the proof targeting A's claim and then for
the claim it discharges. Consensus commits the signed files without running Lean.
If a check fails, use Ctrl+C in the first terminal to stop the peer.
