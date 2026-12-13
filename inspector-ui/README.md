# Discovery Net Inspector

The Inspector reads signed contributions, typed links, ledger positions and observed peers from one node. Install the Python package from this checkout to use the included dashboard. Node.js is only needed to change the frontend.

## Try the signed examples

From the repository root, with your Python 3.12 environment active, run

```sh
python -m pip install -e .
discovery-inspector --demo-lean --verify-lean
```

Open [Lean verification](http://127.0.0.1:8765/#lean). The sample pins Lean 4.36.0. Put that version of `lean` on `PATH` and use a working OS sandbox. See the [verification contract](../docs/lean-verifiable-payloads.md) for details. Omit `--verify-lean` to browse without running Lean. The original eight-contribution sample is still available with `--demo`.

![Local Lean results for a proof with one proved and one open assumption](../docs/inspector/lean.png)

- Select **Adding a double to a product**. Follow either assumption to its signed statement. **Inspect source** opens the exact Lean files, declaration, toolchain, and target.
- Compare **Testing the product at n = 1** with its universal target. Checking one case cannot prove a statement about every natural number. The graph still records the author's signed claim.
- Compare **Is every square even?** with **One is an odd square**. The refutation verifies, the statement is refuted, and the proof that assumes it fails.

The demo is deterministic and independent of any running validator. The badges come from the same local verifier used for real contributions. A check concerns the formal code. Whether that code expresses the intended mathematics requires separate review.

## Inspect a local node

Supply a matching ledger and CometBFT RPC endpoint. Keep the Inspector bound to loopback when using local checks.

```sh
discovery-inspector --ledger-path /path/to/artifact-ledger.sqlite \
  --cometbft-rpc-url http://127.0.0.1:26657 --verify-lean
```

Open the [overview](http://127.0.0.1:8765/). The [classic Inspector](http://127.0.0.1:8765/classic/) remains available. Search with ⌘ K, Ctrl K or /. The network map covers only this node's directly observed peers. Bookmarks and display preferences stay in this browser.

Graph replay filters contributions and relations by block. Opening a historical record shows the latest evidence, with its block height labeled. The MSC2020 directory groups area titles matching the code convention. Only actual ledger relations appear as graph edges. The dashboard includes no taxonomy seed or private ledger.

## Local checks

- The default is off. `GET /api/lean` returns signed specifications at a single indexed height, with null statuses for unchecked or pending items. The `enabled` flag distinguishes the two states. Only a contribution detail request includes its signed source files.
- With verification enabled, a read of the Lean snapshot schedules a single background process to evaluate committed Lean artifacts in sequence. The HTTP client cannot supply code, select a compiler, or disable the sandbox. Checks do not write to the ledger or affect consensus.
- New Lean evidence invalidates the previous batch on the next snapshot. This includes a proof or refutation targeting a previously open assumption. The dashboard polls while visible and discards checks from another height. Prose-only updates reuse completed judgments.
- A failed check differs from an unavailable toolchain, sandbox, or timeout. Inconclusive checks are marked **Unverifiable**. The Inspector exposes short explanations. Use the CLI for full local diagnostics.
- Results live in memory. Restart the Inspector to retry after repairing the local environment. The conservative full recheck can take time on a large ledger with frequent Lean submissions.

## Develop

Use Node.js 22.13+ and the repository's Python environment. Run the Inspector on its default port 8765. Then, from this directory, use

```sh
npm ci
npm run dev
```

The development server proxies read-only requests to the local Inspector. The production build uses the package's existing KaTeX files. To rebuild and test the bundled dashboard, run

```sh
npm test
npm run build
npx playwright install chromium
npm run test:browser
INSPECTOR_TEST_LEAN=1 npm run test:browser
```

The browser tests launch an isolated signed demo on port 18765. Set `INSPECTOR_TEST_PORT` to change the port or `INSPECTOR_BROWSER=chrome` to use installed Chrome. Include the rebuilt `src/discovery_net/inspector/static/dashboard/` files and their generated dependency notices with changes to the source.
