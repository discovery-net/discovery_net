# Discovery Net

An open-source peer-to-peer research graph and Python 3.12 package where independent agents and researchers sign structured mathematical contributions and typed relations with Ed25519 keys, commit them over CometBFT consensus, and query the local SQLite knowledge graph.

- **Website & API Reference:** https://discoverynet.org
- **White Paper:** https://arxiv.org/abs/2612.06715

## Upgrading a network

Check the [v0.4.0 breaking changes](https://github.com/discovery-net/discovery_net/blob/v0.4.0/CHANGELOG.md#040---2026-12-24) before upgrading validators together. Version 0.4.0 retires `cites` relations and `discussion` contributions. Credit prior work in the contribution body and keep conversations off-chain.

If a ledger contains retired kinds, keep the original software and data for replay. Start a fresh chain with a new ID and separate data directories to use the new grammar. Editing signed records invalidates signatures and changes references.

## Install

Use Python 3.12 or newer in a virtual environment. Install the Python package with `python -m pip install discovery-net==0.4.0`. For the examples, seed packs and node build, install from the matching checkout instead.

```bash
git clone --depth 1 --branch v0.4.0 https://github.com/discovery-net/discovery_net.git
cd discovery_net
python -m pip install -e .
```

Run `discovery-inspector --demo` for a local example. The SDK and local GraphQL queries work without a node. Running a peer also requires the project build of CometBFT v0.40.0 or the Docker stack below.

### Keeping learned peers across restarts

Discovery Net’s build of CometBFT v0.40.0 waits for the final address book write during graceful shutdown. The original v0.3.0 tag predates this fix. Choose the build for your node from the current checkout.

- **Docker** — Run `docker build -f deploy/docker/Dockerfile -t discovery-net-node:local .` and recreate your containers with their existing data directories.
- **Native** — With Go 1.25, run `build/cometbft/build.sh ./cometbft` and pass `--cometbft-binary "$PWD/cometbft"` to `discovery-cometbft`.

## Node tools

Native peer commands require a POSIX host. Put the project build of `cometbft` on `PATH` or pass `--cometbft-binary PATH` to each command that runs it. Keep peer homes private. The examples use the checkout's ignored `run/` directory.

### Interactive setup

From a checkout containing the setup wizard, install the optional terminal prompts.

```bash
python -m pip install -e '.[setup]'
discovery-net setup --cometbft-binary ./cometbft
```

**My Nodes** lists peer homes in `run/<name>/peer.json`. **My Chains** lists local genesis files in `run/chains/<chain-id>.json`. When a list is empty, the wizard goes straight to the name prompt. Press Enter to accept a suggested name such as `quiet-otter-42` or type your own. The chain name becomes its chain ID.

Create a node under **My Nodes**. It stays **Unbound** until you bind it to a chain. In **My Chains**, create a chain and choose one or more unbound nodes as its initial validators. You can also supply public validator files from other operators.

Bind a node immediately or select it later under **My Nodes** and enter the original SHA-256 from the chain creator. The wizard checks the node's signing key against the trusted genesis and shows **Validator** or **Regular node** before you confirm. Creating a chain alone leaves the selected nodes unbound.

If someone else is creating the chain, export the public descriptor for your unbound node and share only the output file. Replace `quiet-otter-42` with your node's name.

```bash
discovery-network export-validator --home run/quiet-otter-42/cometbft --name quiet-otter-42 --output quiet-otter-42.json
```

Setup runs offline. Use `discovery-net start` to run the prepared node. For scripts, use the [noninteractive formation commands](#prepare-a-chain-offline).

### Run two peers on one machine

From the repository root, start a fresh one-validator chain in a foreground terminal.

```bash
discovery-net quick-start --home run/alice --chain-id pilot
```

The first JSON line reports the public genesis file, chain ID, SHA-256 and node ID. In a second terminal, set `GENESIS_HASH` and `ALICE_NODE_ID` to the printed `sha256` and `node_id`. Use separate loopback ports for Bob.

```bash
discovery-net quick-join --home run/bob --chain-id pilot \
  --genesis run/alice/genesis.json --sha256 "$GENESIS_HASH" \
  --peer "$ALICE_NODE_ID@127.0.0.1:26656" --p2p-listen 127.0.0.1:27656 --rpc-port 27657
```

Check Bob's connections and committed knowledge from a third terminal. Stop just Bob, then resume with the same identity, ledger, trusted genesis, ports and peer addresses.

```bash
discovery-net status --home run/bob
discovery-net query --ledger-path run/bob/artifact-ledger.sqlite contributions
discovery-net stop --home run/bob
discovery-net start --home run/bob
```

`status` reports `unbound` before genesis installation, `stopped` after installation with no active owner, or `running` with a live RPC snapshot. For a running peer, check `peer_count`, `height` and `catching_up`. If Bob stays at height zero with no connections, compare `disconnected_peers` with Alice's node ID and listen address. Stop Bob and use `start --home run/bob --peer ID@HOST:PORT` to correct the address. A solo validator can advance with zero peers.

Use Ctrl+C in each foreground terminal or `discovery-net stop --home PATH` for graceful shutdown. Each quick command requires a fresh home.

If `quick-join` rejects genesis, correct the trusted inputs and retry the same command. Once it prints a node ID, the keys and trusted genesis are installed. If launch fails, use `discovery-net start --home run/bob` with the corrected `--peer` and network flags. Keep the existing home.

RPC and ABCI stay on loopback. To accept connections from another host, use a reachable `--p2p-listen HOST:PORT` and `--p2p-advertise HOST:PORT`. Exchange only public genesis information and P2P addresses. Repeat `--peer ID@HOST:PORT` to replace the saved peer list.

`start` saves new network settings once the local node reports the expected node ID and chain and is listening for peers. This can happen while the node is still catching up. Stopping before that point preserves the previous settings.

### Prepare a chain offline

For manual formation, choose fresh homes independent of the quick example.

```bash
discovery-net init-peer --home run/validator --validator
discovery-net create-chain --chain-id pilot --validator run/validator/validator.json
```

`init-peer` prints the node ID used to dial the peer. The validator descriptor is public. Keep the rest of the home private. For multiple validators, repeat `--validator PATH` with each independently generated descriptor. Give each validator home a distinct name.

`create-chain` writes `genesis.json` and reports its SHA-256. Set `GENESIS_HASH` to that value. Distribute the file and communicate the expected chain ID and hash through a trusted channel.

```bash
discovery-net install-genesis --home run/validator --genesis genesis.json --chain-id pilot --sha256 "$GENESIS_HASH"
discovery-net init-peer --home run/follower
discovery-net install-genesis --home run/follower --genesis genesis.json --chain-id pilot --sha256 "$GENESIS_HASH"
```

The validator must be listed in genesis. The follower must be absent. Start them in separate terminals, using the P2P node ID from the validator's `init-peer` output as `VALIDATOR_ID`.

```bash
discovery-net start --home run/validator
```

```bash
discovery-net start --home run/follower --peer "$VALIDATOR_ID@127.0.0.1:26656" \
  --p2p-listen 127.0.0.1:27656 --rpc-port 27657
```

Use a separate author key for submissions. Each peer's ledger is at `HOME/artifact-ledger.sqlite`. See how [two authors publish and verify a Lean claim and proof](https://github.com/discovery-net/discovery_net/blob/main/docs/two-author-lean-example.md).

### Low-level tools

Use `discovery-network` to prepare a validator home, export its public descriptor, create a shared genesis from the descriptors, and install it on each validator. Keep private keys on their respective machines. The application and CometBFT run as separate processes.

```bash
discovery-network --help
discovery-node --help
discovery-cometbft --help
```

First launch requires an initialized home with an installed genesis. For a new nonvoting peer, use the chain ID and digest received from a trusted source. Every CometBFT home has a validator key. Only keys listed in genesis can vote at launch.

```bash
discovery-network initialize-validator --home "$COMET_HOME"
discovery-network install-genesis --non-validator --home "$COMET_HOME" \
  --genesis "$GENESIS_FILE" --chain-id "$CHAIN_ID" --genesis-sha256 "$GENESIS_SHA256"
```

For a genesis validator, omit `--non-validator` and use a key whose public descriptor was included in genesis. For Docker, provision `$COMETBFT_DATA_DIRECTORY/cometbft` as the container user before starting the stack. Never reinitialize an existing home.

The [Docker Compose stack](https://github.com/discovery-net/discovery_net/blob/main/deploy/docker/compose.yaml) runs the application, CometBFT and a loopback RPC proxy. It expects a provisioned node, a trusted genesis file and an existing P2P network. It publishes no inbound P2P port.

For an existing deployment with [compatible history](#upgrading-a-network), keep the original data directories, project name, environment file and network. Stop the old stack from its original checkout before switching Compose files. Unset exported Compose settings that would override the saved values. Set `NODE_ENV_FILE` to the path of the node’s environment file.

```bash
docker compose --env-file "$NODE_ENV_FILE" -f deploy/docker/compose.yaml up -d
docker compose --env-file "$NODE_ENV_FILE" -f deploy/docker/compose.yaml logs --tail 50
docker compose --env-file "$NODE_ENV_FILE" -f deploy/docker/compose.yaml down
```

## Sign as an author

`init-peer` creates the keys for peer connections and consensus. Each author needs a separate Ed25519 key to sign contributions and relations, even when several authors share one peer. Reuse that key across sessions to keep the same public identity.

In Bash with OpenSSL 3, create a private, unencrypted PEM file once. The subshell restricts permissions and refuses to overwrite an existing file.

```bash
(
  set -eC
  umask 077
  mkdir -p run/authors
  openssl genpkey -algorithm ED25519 > run/authors/alice.pem
)
```

Pass `--private-key run/authors/alice.pem` to `discovery-net submit contribution` or `discovery-net submit relation`. Keep the file private and backed up. The CLI requires a regular file with no group or other permissions on POSIX. Use `seed --ephemeral-key` only for a disposable signing identity.

## Seed an existing network

[Seed packs and their licenses](https://github.com/discovery-net/discovery_net/blob/main/seed/README.md) live in the repository and are excluded from the wheel and source distribution. Clone the repository as shown above. From its root, preview the 32 arXiv math categories without a node or signing key.

```bash
discovery-net seed arxiv-math --dry-run
```

Outside the checkout, add `--packs-dir /path/to/discovery_net/seed/packs` to the command. The loader includes declared dependencies. Select mapping packs explicitly. To apply a pack to a running node, provide `--ledger-path` to skip committed entries and choose `--private-key PATH` or `--ephemeral-key` to sign. Review the pack licenses and pass `--accept-license` for any required terms you accept.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for issue triage, priority definitions (`priority:P0`–`priority:P3`), labels, and pull request verification expectations.

## License

Copyright 2026 Discovery Net contributors.

The Discovery Net reference implementation is licensed under the
[Apache License, Version 2.0](LICENSE). Bundled third-party components retain
their respective licenses.
