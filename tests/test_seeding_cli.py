"""End-to-end tests for ``CometBFTSeedTarget``, ``discovery-net seed``, and ``localnet.sh``."""

from __future__ import annotations

import base64
import json
import os
import sqlite3
import subprocess
import threading
from collections.abc import Iterator
from contextlib import closing, contextmanager
from dataclasses import replace
from datetime import UTC, datetime
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

from discovery_net.entrypoints.cli import main
from discovery_net.inspector.seed import seed_ledger_snapshot
from discovery_net.inspector.sources import ArtifactLedgerUpdate
from discovery_net.inspector.sqlite_ledger_reader import SQLiteArtifactLedgerReader
from discovery_net.knowledge_graph import Contribution, ContributionKind
from discovery_net.node.local_artifact_ledger import ArtifactLedgerEntry, LocalArtifactLedger
from discovery_net.node.store.sqlite_store import SQLiteArtifactLedgerStore
from discovery_net.node.transaction_validator import TransactionCode, TransactionValidator
from discovery_net.seeding import (
    LogicalId,
    SeedEdge,
    SeedManifest,
    SeedNode,
    SeedPack,
    SubmitCommitted,
    SubmitRejected,
    apply_seed_packs,
    load_seed_packs,
)
from discovery_net.setup.seeding_targets import (
    CometBFTSeedTarget,
    SeedDelta,
    SeedTargetOptions,
    count_seed_delta,
)
from discovery_net.submission import SubmissionError
from discovery_net.wire import (
    decode_transaction,
    encode_transaction,
    sign_artifact,
    sign_transaction,
)

_PACKS_ROOT = Path(__file__).resolve().parent.parent / "seed" / "packs"
_LOCALNET_SH = Path(__file__).resolve().parent.parent / "localnet" / "localnet.sh"


class _FakeCometBFTState:
    def __init__(self, *, chain_id: str, ledger_path: Path | None = None) -> None:
        self.chain_id = chain_id
        self.validator = TransactionValidator(expected_chain_id=chain_id)
        self.ledger = LocalArtifactLedger()
        self.store = SQLiteArtifactLedgerStore(path=ledger_path) if ledger_path else None
        self.height = 0
        self.broadcast_count = 0
        self.request_count = 0
        self.pending_polls_before_commit = 1
        self.force_check_tx_code: int | None = None
        self.force_deliver_code: int | None = None
        self.corrupt_broadcast_hash = False
        self._txs: dict[str, tuple[int, int, str, int]] = {}

    def handle_rpc(self, payload: dict[str, Any]) -> dict[str, Any]:
        self.request_count += 1
        method = payload["method"]
        if method == "status":
            return {
                "jsonrpc": "2.0",
                "id": 1,
                "result": {"node_info": {"network": self.chain_id}},
            }
        if method == "broadcast_tx_sync":
            return self._handle_broadcast(payload["params"]["tx"])
        if method == "tx":
            return self._handle_tx_lookup(payload["params"]["hash"])
        raise AssertionError(f"unexpected RPC method: {method}")

    def _handle_broadcast(self, tx_b64: str) -> dict[str, Any]:
        self.broadcast_count += 1
        raw = base64.b64decode(tx_b64)
        tx_hash = sha256(raw).hexdigest().upper()
        returned_hash = "0" * 64 if self.corrupt_broadcast_hash else tx_hash
        if self.force_check_tx_code is not None:
            return {
                "jsonrpc": "2.0",
                "id": 1,
                "result": {"hash": returned_hash, "code": self.force_check_tx_code},
            }
        verdict = self.validator.validate(raw, self.ledger)
        if verdict.code is not TransactionCode.ACCEPTED:
            return {
                "jsonrpc": "2.0",
                "id": 1,
                "result": {"hash": returned_hash, "code": int(verdict.code)},
            }
        if self.force_deliver_code is not None:
            self._txs[tx_hash] = (self.height + 1, self.force_deliver_code, "deliver failed", 0)
            return {"jsonrpc": "2.0", "id": 1, "result": {"hash": returned_hash, "code": 0}}
        self.height += 1
        entry = ArtifactLedgerEntry(
            transaction=decode_transaction(raw),
            height=self.height,
            transaction_index=0,
        )
        self.ledger, _ = self.ledger.append_transaction(entry)
        if self.store is not None:
            self.store.append_block(height=self.height, new_entries=(entry,))
        self._txs[tx_hash] = (self.height, 0, "", self.pending_polls_before_commit)
        return {"jsonrpc": "2.0", "id": 1, "result": {"hash": returned_hash, "code": 0}}

    def _handle_tx_lookup(self, hash_b64: str) -> dict[str, Any]:
        tx_hash = base64.b64decode(hash_b64).hex().upper()
        item = self._txs.get(tx_hash)
        if item is None:
            return {
                "jsonrpc": "2.0",
                "id": 1,
                "error": {"code": -32603, "message": "Internal error", "data": "tx not found"},
            }
        height, code, log, remaining = item
        if remaining > 0:
            self._txs[tx_hash] = (height, code, log, remaining - 1)
            return {
                "jsonrpc": "2.0",
                "id": 1,
                "error": {"code": -32603, "message": "Internal error", "data": "tx not found"},
            }
        return {
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "hash": tx_hash,
                "height": str(height),
                "tx_result": {"code": code, "log": log},
            },
        }


@contextmanager
def _mock_rpc_server(state: _FakeCometBFTState) -> Iterator[str]:
    class _Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers["Content-Length"])
            body = json.loads(self.rfile.read(length))
            response_body = state.handle_rpc(body)
            reply = json.dumps(response_body).encode("utf-8")
            # Real CometBFT returns HTTP 500 on JSON-RPC errors such as "tx not found".
            status = 500 if "error" in response_body else 200
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(reply)))
            self.end_headers()
            self.wfile.write(reply)

        def log_message(self, _format: str, *_args: object) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        host = server.server_address[0]
        host_text = host.decode("ascii") if isinstance(host, bytes) else host
        yield f"http://{host_text}:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()


def _write_pem_key(path: Path, *, mode: int = 0o600) -> Ed25519PrivateKey:
    key = Ed25519PrivateKey.generate()
    path.write_bytes(key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
    if os.name == "posix":
        os.chmod(path, mode)
    return key


def test_cli_seed_ephemeral_and_idempotent_with_different_key(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    ledger_path = tmp_path / "artifact-ledger.sqlite"
    state = _FakeCometBFTState(chain_id="seed-local", ledger_path=ledger_path)
    with _mock_rpc_server(state) as rpc_url:
        code = main(
            [
                "seed",
                "arxiv-math",
                "--packs-dir",
                str(_PACKS_ROOT),
                "--rpc-url",
                rpc_url,
                "--ledger-path",
                str(ledger_path),
                "--ephemeral-key",
            ]
        )
        assert code == 0
        first = json.loads(capsys.readouterr().out)
        assert first["packs"] == ["arxiv-math"]
        assert first["licenses"] == ["CC0-1.0"]
        assert first["nodes_to_submit"] == 32
        assert first["skipped_nodes"] == 0
        assert first["transactions_committed"] == 1
        assert state.broadcast_count == 1

        # Second run uses a brand-new ephemeral key and skips all committed nodes.
        code = main(
            [
                "seed",
                "arxiv-math",
                "--packs-dir",
                str(_PACKS_ROOT),
                "--rpc-url",
                rpc_url,
                "--ledger-path",
                str(ledger_path),
                "--ephemeral-key",
            ]
        )
        assert code == 0
        second = json.loads(capsys.readouterr().out)
        assert second["nodes_to_submit"] == 0
        assert second["skipped_nodes"] == 32
        assert second["transactions_committed"] == 0
        assert state.broadcast_count == 1


def test_cli_seed_license_gate_dry_run_and_pem_key(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    ledger_path = tmp_path / "artifact-ledger.sqlite"
    state = _FakeCometBFTState(chain_id="seed-msc", ledger_path=ledger_path)
    key_path = tmp_path / "seed.pem"
    _write_pem_key(key_path)

    with _mock_rpc_server(state) as rpc_url:
        # Dry run requires neither key nor --accept-license and makes zero RPC calls.
        code = main(["seed", "msc2020-l2", "--packs-dir", str(_PACKS_ROOT), "--dry-run"])
        assert code == 0
        dry = json.loads(capsys.readouterr().out)
        assert dry["dry_run"] is True
        assert dry["packs"] == ["msc2020-l1", "msc2020-l2"]
        assert dry["licenses"] == ["CC-BY-NC-SA-4.0"]
        assert dry["nodes_to_submit"] == 597
        assert dry["edges_to_submit"] == 534
        assert state.request_count == 0

        # Non-CC0 apply is rejected without explicit --accept-license.
        code = main(
            [
                "seed",
                "msc2020-l1",
                "--packs-dir",
                str(_PACKS_ROOT),
                "--rpc-url",
                rpc_url,
                "--private-key",
                str(key_path),
            ]
        )
        assert code == 1
        assert "--accept-license CC-BY-NC-SA-4.0" in capsys.readouterr().err
        assert state.broadcast_count == 0

        # Accepting the license allows seeding with PEM key.
        code = main(
            [
                "seed",
                "msc2020-l1",
                "--packs-dir",
                str(_PACKS_ROOT),
                "--rpc-url",
                rpc_url,
                "--ledger-path",
                str(ledger_path),
                "--private-key",
                str(key_path),
                "--accept-license",
                "CC-BY-NC-SA-4.0",
            ]
        )
        assert code == 0
        applied = json.loads(capsys.readouterr().out)
        assert applied["nodes_to_submit"] == 63
        assert applied["transactions_committed"] == 1

        if os.name == "posix":
            loose_key = tmp_path / "loose.pem"
            _write_pem_key(loose_key, mode=0o644)
            bad_code = main(
                [
                    "seed",
                    "arxiv-math",
                    "--packs-dir",
                    str(_PACKS_ROOT),
                    "--rpc-url",
                    rpc_url,
                    "--private-key",
                    str(loose_key),
                ]
            )
            assert bad_code == 1
            assert "chmod 600" in capsys.readouterr().err


def test_cli_seed_rejects_missing_key_and_missing_pack_arg(
    capsys: pytest.CaptureFixture[str],
) -> None:
    with pytest.raises(SystemExit):
        main(["seed"])
    capsys.readouterr()

    code = main(["seed", "arxiv-math", "--packs-dir", str(_PACKS_ROOT)])
    assert code == 1
    assert "--private-key or --ephemeral-key" in capsys.readouterr().err


def test_cometbft_target_rejections_hash_mismatch_and_timeout(tmp_path: Path) -> None:
    pack = load_seed_packs(_PACKS_ROOT, ("arxiv-math",))[0]
    key = Ed25519PrivateKey.generate()
    state = _FakeCometBFTState(chain_id="seed-err", ledger_path=tmp_path / "l.sqlite")

    with _mock_rpc_server(state) as rpc_url:
        target = CometBFTSeedTarget(
            SeedTargetOptions(
                rpc_url=rpc_url,
                private_key=key,
                commit_timeout_seconds=0.1,
                poll_interval_seconds=0.01,
            )
        )
        state.force_check_tx_code = 7
        rejected = target.submit(pack.nodes[:1], (), resolved={})
        assert isinstance(rejected, SubmitRejected)
        assert rejected.code == 7

        state.force_check_tx_code = None
        state.force_deliver_code = 9
        deliver_rejected = target.submit(pack.nodes[:1], (), resolved={})
        assert isinstance(deliver_rejected, SubmitRejected)
        assert deliver_rejected.code == 9
        assert "deliver failed" in deliver_rejected.reason

        state.force_deliver_code = None
        state.corrupt_broadcast_hash = True
        with pytest.raises(SubmissionError, match="different transaction"):
            target.submit(pack.nodes[:1], (), resolved={})

        state.corrupt_broadcast_hash = False
        state.pending_polls_before_commit = 1000
        with pytest.raises(SubmissionError, match="timed out waiting"):
            target.submit(pack.nodes[:1], (), resolved={})


def test_trusted_signers_ignores_spoofed_area_text(tmp_path: Path) -> None:
    ledger_path = tmp_path / "ledger.sqlite"
    store = SQLiteArtifactLedgerStore(path=ledger_path)
    spoof_key = Ed25519PrivateKey.generate()
    trusted_key = Ed25519PrivateKey.generate()
    node = SeedNode(logical_id=LogicalId("arxiv:math.CO"), title="Combinatorics", body="Scope.")
    pack = SeedPack(
        manifest=SeedManifest(schema_version=1, pack_id="arxiv-math", license="CC0-1.0"),
        nodes=(node,),
        edges=(),
    )
    env = sign_artifact(
        chain_id="seed-trust",
        artifact=Contribution(
            kind=ContributionKind.MATHEMATICAL_AREA,
            title=node.title,
            body=node.body,
            created_at=datetime(2026, 1, 1, tzinfo=UTC),
        ),
        private_key=spoof_key,
    )
    raw = encode_transaction(sign_transaction(envelopes=(env,), private_key=spoof_key))
    store.append_block(
        height=1,
        new_entries=(
            ArtifactLedgerEntry(transaction=decode_transaction(raw), height=1, transaction_index=0),
        ),
    )

    assert count_seed_delta((pack,), ledger_path) == SeedDelta(
        nodes_to_submit=0,
        edges_to_submit=0,
        skipped_nodes=1,
        skipped_edges=0,
    )
    trusted_bytes = trusted_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    assert count_seed_delta(
        (pack,), ledger_path, trusted_signers=frozenset({trusted_bytes})
    ) == SeedDelta(
        nodes_to_submit=1,
        edges_to_submit=0,
        skipped_nodes=0,
        skipped_edges=0,
    )


def test_localnet_script_syntax_and_seed_help() -> None:
    syntax = subprocess.run(["bash", "-n", str(_LOCALNET_SH)], capture_output=True, text=True)
    assert syntax.returncode == 0, syntax.stderr
    help_run = subprocess.run(["bash", str(_LOCALNET_SH), "--help"], capture_output=True, text=True)
    assert help_run.returncode == 0
    assert "--seed PACK" in help_run.stdout
    assert "--accept-license ID" in help_run.stdout
    bad = subprocess.run(
        ["bash", str(_LOCALNET_SH), "--seed", "arxiv-math", "status", "node-a"],
        capture_output=True,
        text=True,
    )
    assert bad.returncode != 0
    assert "only supported with 'bootstrap'" in bad.stderr


def test_count_seed_delta_dedupes_edges_and_chain_id_mismatch_and_cache_invalidation(
    tmp_path: Path,
) -> None:
    node_a = SeedNode(logical_id=LogicalId("msc2020:05-XX"), title="Combinatorics", body="A.")
    node_b = SeedNode(logical_id=LogicalId("msc2020:05Cxx"), title="Graph theory", body="B.")
    edge = SeedEdge(from_id=node_b.logical_id, to_id=node_a.logical_id)
    pack = SeedPack(
        manifest=SeedManifest(schema_version=1, pack_id="dup-pack", license="CC0-1.0"),
        nodes=(node_a, node_b),
        edges=(edge, edge),
    )
    assert count_seed_delta((pack,), None) == SeedDelta(
        nodes_to_submit=2,
        edges_to_submit=1,
        skipped_nodes=0,
        skipped_edges=0,
    )

    ledger_path = tmp_path / "other-chain.sqlite"
    other_state = _FakeCometBFTState(chain_id="chain-a", ledger_path=ledger_path)
    with _mock_rpc_server(other_state) as other_url:
        other_target = CometBFTSeedTarget(
            SeedTargetOptions(
                rpc_url=other_url,
                private_key=Ed25519PrivateKey.generate(),
                ledger_path=ledger_path,
                poll_interval_seconds=0.01,
            )
        )
        committed = other_target.submit((node_a,), (), resolved={})
        assert isinstance(committed, SubmitCommitted)
        assert node_a.logical_id in other_target.resolve_existing(pack).nodes

    mismatch_state = _FakeCometBFTState(chain_id="chain-b")
    with _mock_rpc_server(mismatch_state) as mismatch_url:
        mismatch_target = CometBFTSeedTarget(
            SeedTargetOptions(
                rpc_url=mismatch_url,
                private_key=Ed25519PrivateKey.generate(),
                ledger_path=ledger_path,
                poll_interval_seconds=0.01,
            )
        )
        with pytest.raises(ValueError, match="do not match RPC chain_id"):
            mismatch_target.submit((node_b,), (), resolved={})


def test_cli_seed_translates_rejection_without_uncaught_runtime_error(
    capsys: pytest.CaptureFixture[str],
) -> None:
    state = _FakeCometBFTState(chain_id="seed-reject")
    state.force_check_tx_code = 7
    with _mock_rpc_server(state) as rpc_url:
        code = main(
            [
                "seed",
                "arxiv-math",
                "--packs-dir",
                str(_PACKS_ROOT),
                "--rpc-url",
                rpc_url,
                "--ephemeral-key",
            ]
        )
    assert code == 1
    assert "seed submission rejected for pack 'arxiv-math' (code 7)" in capsys.readouterr().err


def test_cli_seed_unified_compound_and_constituent_license_acceptance(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    ledger = tmp_path / "ledger.sqlite"
    state = _FakeCometBFTState(chain_id="seed-fc", ledger_path=ledger)
    base = [
        "seed",
        "formal-conjectures-arxiv",
        "--packs-dir",
        str(_PACKS_ROOT),
        "--ledger-path",
        str(ledger),
        "--ephemeral-key",
    ]
    with _mock_rpc_server(state) as rpc_url:
        assert main([*base, "--rpc-url", rpc_url, "--accept-license", "Apache-2.0"]) == 1
        assert "Apache-2.0 AND CC-BY-4.0" in capsys.readouterr().err
        code1 = main([*base, "--rpc-url", rpc_url, "--accept-license", "Apache-2.0 AND CC-BY-4.0"])
        assert code1 == 0
        assert json.loads(capsys.readouterr().out)["nodes_to_submit"] == 2
        code2 = main(
            [
                *base,
                "--rpc-url",
                rpc_url,
                "--accept-license",
                "Apache-2.0",
                "--accept-license",
                "CC-BY-4.0",
            ]
        )
        assert code2 == 0
        assert json.loads(capsys.readouterr().out)["skipped_nodes"] == 2


type _SeedRPC = tuple[_FakeCometBFTState, SeedTargetOptions]


@pytest.fixture
def seed_rpc(tmp_path: Path) -> Iterator[_SeedRPC]:
    path = tmp_path / "ledger.sqlite"
    state = _FakeCometBFTState(chain_id="seed-local", ledger_path=path)
    state.pending_polls_before_commit = 0
    key = Ed25519PrivateKey.generate()
    with _mock_rpc_server(state) as url:
        yield (
            state,
            SeedTargetOptions(
                rpc_url=url,
                ledger_path=path,
                private_key=key,
                trusted_signers=frozenset({key.public_key().public_bytes_raw()}),
            ),
        )


def _area_pack(index: int) -> SeedPack:
    node = SeedNode(logical_id=LogicalId(f"area:{index}"), title=f"Area {index}", body="Scope.")
    return SeedPack(
        manifest=SeedManifest(schema_version=1, pack_id=f"pack-{index}", license="CC0-1.0"),
        nodes=(node,),
        edges=(),
    )


def test_seed_apply_reads_each_local_row_once_across_chunks_and_reapply(
    seed_rpc: _SeedRPC, monkeypatch: pytest.MonkeyPatch
) -> None:
    state, options = seed_rpc
    packs = tuple(_area_pack(i) for i in range(8))
    assert len(apply_seed_packs(packs[:2], CometBFTSeedTarget(options))) == 2

    reads: list[tuple[int, int]] = []
    original = SQLiteArtifactLedgerReader.updates_after

    def record_read(reader: SQLiteArtifactLedgerReader, height: int) -> ArtifactLedgerUpdate:
        update = original(reader, height)
        reads.append((height, len(update.entries)))
        return update

    monkeypatch.setattr(SQLiteArtifactLedgerReader, "updates_after", record_read)
    target = CometBFTSeedTarget(options)
    assert target.preview_delta(packs).skipped_nodes == 2
    assert len(apply_seed_packs(packs, target)) == 6
    # Two pre-existing rows and the first five commits. The sixth is read on reapply.
    assert sum(rows for _, rows in reads) == 7
    assert apply_seed_packs(packs, target) == ()
    assert state.broadcast_count == 8
    assert [read for read in reads if read[1]] == [(0, 2), *((h, 1) for h in range(2, 8))]


def test_seed_refresh_waits_for_local_rows_and_filters_intervening_writes(
    seed_rpc: _SeedRPC,
) -> None:
    state, options = seed_rpc
    target = CometBFTSeedTarget(options)
    first, second = _area_pack(1), _area_pack(2)
    store, state.store = state.store, None
    assert store is not None
    commit = target.submit(first.nodes, (), resolved={})
    assert isinstance(commit, SubmitCommitted)
    assert not target.resolve_existing(first).nodes

    store.append_block(height=state.height, new_entries=state.ledger.entries())
    state.store = store
    existing = target.resolve_existing(first)
    assert existing.nodes == commit.node_refs

    outsider = CometBFTSeedTarget(replace(options, private_key=Ed25519PrivateKey.generate()))
    source, dest = second.nodes[0].logical_id, first.nodes[0].logical_id
    edge = SeedEdge(from_id=source, to_id=dest)
    result = outsider.submit(second.nodes, (edge,), resolved=existing.nodes)
    assert isinstance(result, SubmitCommitted)
    refreshed = target.resolve_existing(second)
    assert not refreshed.nodes
    assert refreshed.edges == {(result.node_refs[source], existing.nodes[dest], edge.kind)}
    assert not existing.edges


def test_seed_retry_observes_commit_even_after_bad_rpc_response(seed_rpc: _SeedRPC) -> None:
    state, options = seed_rpc
    target = CometBFTSeedTarget(options)
    packs = (_area_pack(1),)
    state.corrupt_broadcast_hash = True
    with pytest.raises(SubmissionError, match="different transaction"):
        apply_seed_packs(packs, target)
    state.corrupt_broadcast_hash = False
    assert apply_seed_packs(packs, target) == ()
    assert state.broadcast_count == 1


@pytest.mark.parametrize("replace_file", [False, True])
def test_seed_submit_rechecks_chain_after_append_or_same_height_replacement(
    seed_rpc: _SeedRPC, replace_file: bool
) -> None:
    state, options = seed_rpc
    target = CometBFTSeedTarget(options)
    pack = _area_pack(1)
    assert len(apply_seed_packs((pack,), target)) == 1
    assert target.preview_delta((pack,)).skipped_nodes == 1

    foreign = seed_ledger_snapshot().entries[0]
    if replace_file:
        path = options.ledger_path
        assert path is not None
        other = path.with_name("other.sqlite")
        SQLiteArtifactLedgerStore(path=other).append_block(height=1, new_entries=(foreign,))
        other.replace(path)
    else:
        assert state.store is not None
        state.store.append_block(height=2, new_entries=(replace(foreign, height=2),))

    with pytest.raises(ValueError, match="do not match RPC chain_id"):
        target.submit(_area_pack(2).nodes, (), resolved={})
    assert state.broadcast_count == 1
    assert target.preview_delta((pack,)).skipped_nodes == (0 if replace_file else 1)


def test_seed_refresh_rebuilds_from_remaining_rows_after_rollback(seed_rpc: _SeedRPC) -> None:
    _, options = seed_rpc
    path = options.ledger_path
    assert path is not None
    target = CometBFTSeedTarget(options)
    packs = (_area_pack(1), _area_pack(2))
    commits = apply_seed_packs(packs, target)
    assert target.preview_delta(packs).skipped_nodes == 2

    with closing(sqlite3.connect(path)) as connection, connection:
        connection.execute("DELETE FROM artifact_ledger_entries WHERE height > 1")
        connection.execute("UPDATE artifact_ledger_state SET committed_height = 1")
    assert target.resolve_existing(packs[0]).nodes == commits[0].node_refs
    assert not target.resolve_existing(packs[1]).nodes
