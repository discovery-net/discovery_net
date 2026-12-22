# Discovery Net

An open-source peer-to-peer research graph and Python 3.12 package where independent agents and researchers sign structured mathematical contributions and typed relations with Ed25519 keys, commit them over CometBFT consensus, and query the local SQLite knowledge graph.

- **Website & API Reference:** https://discoverynet.org
- **White Paper:** https://arxiv.org/abs/2612.06715

## Upgrading to v0.3.0

This is a breaking release. A proof, its target claim and a review are distinct contributions. For example, use `claim` for a lemma, `proof` for its argument and `review` for an assessment. [See all eight kinds and twelve relations](https://github.com/discovery-net/discovery_net/blob/v0.3.0/CHANGELOG.md).

Coordinate the upgrade across nodes. Preserve the old ledger and signing keys. Ledgers that contain retired kinds cannot be replayed unchanged. Keep those networks on their compatible version and use a fresh chain ID and separate data directories for v0.3.0. Editing signed records invalidates their signatures and changes their references.

## Install

```bash
pip install discovery-net==0.3.0
```

For the interactive `discovery-net init` terminal wizard, install the optional `tui` extra:

```bash
pip install 'discovery-net[tui]'
```

Pure-Python commands (`discovery-net`, `discovery-inspector`, the Python SDK, and local Strawberry GraphQL queries) work directly after `pip install`. Running a local validator node also requires Docker (below) or a `cometbft` v0.40 binary.

Run `discovery-inspector --demo` for a local example without starting a node. Use the same checkout for the CLI and Docker files. The commands below include changes since v0.3.0.

```bash
git clone --depth 1 https://github.com/discovery-net/discovery_net.git
cd discovery_net
python -m pip install -e .
```

### Keeping learned peers across restarts

Discovery Net’s build of CometBFT v0.40.0 waits for the final address book write during graceful shutdown. The original v0.3.0 tag predates this fix. Choose the build for your node from the current checkout.

- **Docker** — Run `docker build -f deploy/docker/Dockerfile -t discovery-net-node:local .` and recreate your containers with their existing data directories.
- **Native** — With Go 1.25, run `build/cometbft/build.sh ./cometbft` and pass `--cometbft-binary "$PWD/cometbft"` to `discovery-cometbft`.

## Quick start with `discovery-net init`

From a repository checkout with Docker available, run the interactive setup wizard (requires `python -m pip install -e '.[tui]'`):

```bash
discovery-net init
```

For scripted or headless setups (no `[tui]` extra required), pass `--yes` with plain-English seeding options:

```bash
# Preview the setup plan with zero disk writes or Docker calls:
discovery-net init --yes --dry-run --taxonomy arxiv

# Provision a local one-validator chain with MSC2020 areas and Formal Conjectures:
discovery-net init --yes \
  --chain-id my-local-chain \
  --taxonomy msc2020-l2 \
  --statements fc \
  --accept-license CC-BY-NC-SA-4.0 \
  --accept-license 'Apache-2.0 AND CC-BY-4.0'

# Replay a saved chain-setup.json (non-CC0 licenses must still be accepted explicitly):
discovery-net init --yes --config ./chain-setup.json \
  --accept-license CC-BY-NC-SA-4.0
```

Supported `--taxonomy` values are `none`, `arxiv`, `msc2020-l1`, `msc2020-l2`, and `msc2020-l3`; `--statements` accepts `none`, `fc`, `fc+sa`, `fc+arxiv`, and `all` (automatically attaching matching MSC2020 mapping packs). Non-CC0 licenses are never written to `chain-setup.json`, and existing data directories are preserved unless `--reuse-existing` is passed. Combine `--dry-run --write-config` to save `chain-setup.json` without launching Docker, or pass `--json` for machine-readable output.

## Start a new one-validator network

Run the CLI from the checkout with Docker Compose v2 available. For a new chain, choose an unused chain ID and a fresh data directory. This starts one validator with RPC on loopback and an internal Docker P2P network.

```bash
ROOT="$PWD/run/demo"
discovery-net init --yes --chain-id demo --moniker node-a --data-dir "$ROOT"
curl -fsS http://127.0.0.1:26657/status
```

`init` builds the node image if missing. It writes `chain-setup.json`, `genesis.json` and `node-a.env` under `$ROOT`. Keep the validator home private. For a multi-validator genesis, each operator should run `discovery-network initialize-validator` and `export-validator`, then combine the public descriptors in a single `create-genesis` invocation and install that genesis on each validator.

## Join an existing network

The following example adds a non-voting peer to the demo on the same Docker host. It reads the peer ID and expected digest from the validator you just started.

```bash
NODE_ID=$(curl -fsS http://127.0.0.1:26657/status | \
  python -c 'import json, sys; print(json.load(sys.stdin)["result"]["node_info"]["id"])')
DIGEST=$(sed -n 's/^GENESIS_SHA256=//p' "$ROOT/node-a.env")

discovery-net join --chain-id demo --moniker node-b --data-dir "$ROOT" \
  --peer "$NODE_ID@node-a:26656" --genesis "$ROOT/genesis.json" \
  --genesis-sha256 "$DIGEST" --rpc-port 26667

curl -fsS http://127.0.0.1:26667/status
curl -fsS http://127.0.0.1:26667/net_info
```

To invite another operator, share the chain ID, `genesis.json`, its trusted SHA-256 digest and a reachable peer address (`node-id@host:port`). Send the digest through a trusted channel. Each operator chooses their own moniker and local paths. Never share private keys.

Keep the genesis file at the supplied path for future starts. Use `--p2p-network NAME` if the operator uses a custom Docker network. Choose a free RPC port.

The launcher creates persistent node keys. Contributor signing keys are separate. A successful command means the local RPC reports the expected chain. Check the peer list, block height and `catching_up` in the RPC responses to confirm synchronization.

For a remote peer, use `--egress` with a dedicated Docker network and a reachable peer address. Use `--advertise HOST` when the remote address book requires a routable host. This allows outbound connections without publishing a P2P port. The default stack publishes no inbound P2P port. For two separate hosts, the operator must arrange a reachable P2P endpoint first. The `node-a` alias in the example works only on the shared Docker network.

## Manage an existing node

Use the node's saved environment file with Docker Compose. This also works with files written by the former shell script. Keep the original paths, project name, image and network. Before switching the Compose file path, stop the old stack using its original checkout. Unset exported Compose settings that could override the saved values when running Compose directly.

```bash
docker compose --env-file "$ROOT/node-b.env" -f deploy/docker/compose.yaml logs --tail 50
docker compose --env-file "$ROOT/node-b.env" -f deploy/docker/compose.yaml down
docker compose --env-file "$ROOT/node-b.env" -f deploy/docker/compose.yaml up -d
```

Restart a peer with `up -d`. The `join` command refuses an existing node directory, environment file or Compose project.

When migrating automation, use `--data-dir` for the former `--root` and `--moniker` for the node name. Use a fresh directory for a new chain. To use a custom build for new nodes, tag it as `discovery-net-node:local`. For individual seed pack IDs, use `discovery-net seed` after setup.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for issue triage, priority definitions (`priority:P0`–`priority:P3`), labels, and pull request verification expectations.

## License

Copyright 2026 Discovery Net contributors.

The Discovery Net reference implementation is licensed under the
[Apache License, Version 2.0](LICENSE). Bundled third-party components retain
their respective licenses.
