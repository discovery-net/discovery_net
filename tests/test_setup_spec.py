"""Unit tests for ``discovery_net.setup.spec`` models, JSON/TOML I/O, and replay formatting."""

from __future__ import annotations

import json
import shlex
from pathlib import Path

import pytest
from pydantic import ValidationError

from discovery_net.setup.spec import (
    MAX_CHAIN_ID_CHARACTERS,
    ChainSetupSpec,
    DockerLocalnetBackend,
    InspectorSpec,
    KeyPolicy,
    SeedingSpec,
    compose_project_name,
    default_p2p_network,
    dump_setup_spec,
    format_replay_command,
    load_setup_spec,
    safe_docker_slug,
    write_setup_spec,
)


def test_spec_json_roundtrip_never_persists_accepted_licenses(tmp_path: Path) -> None:
    spec = ChainSetupSpec(
        chain_id="discovery-local-1",
        moniker="node-a",
        data_dir=tmp_path / "run" / "discovery-local-1",
        backend=DockerLocalnetBackend(rpc_port=26657, egress=False),
        seeding=SeedingSpec(
            packs_dir=tmp_path / "packs",
            pack_ids=("arxiv-math", "formal-conjectures-arxiv"),
            key_policy=KeyPolicy.GENERATE,
        ),
        inspector=InspectorSpec(enabled=True, listen_host="127.0.0.1", listen_port=8765),
    )
    raw = dump_setup_spec(spec)
    decoded = json.loads(raw)
    assert "accepted_licenses" not in decoded
    assert "accepted_licenses" not in decoded["seeding"]

    path = write_setup_spec(spec, tmp_path / "chain-setup.json")
    reloaded = load_setup_spec(path)
    assert reloaded == spec


def test_spec_rejects_accepted_licenses_and_invalid_fields(tmp_path: Path) -> None:
    poisoned = tmp_path / "poisoned.json"
    poisoned.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "chain_id": "ok-1",
                "data_dir": str(tmp_path / "d"),
                "seeding": {"accepted_licenses": ["CC-BY-NC-SA-4.0"]},
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValidationError, match="accepted_licenses"):
        load_setup_spec(poisoned)

    with pytest.raises(ValidationError, match="50 characters"):
        ChainSetupSpec(chain_id="a" * (MAX_CHAIN_ID_CHARACTERS + 1), data_dir=tmp_path)

    with pytest.raises(ValidationError, match="private_key_path is required"):
        SeedingSpec(key_policy=KeyPolicy.EXISTING, private_key_path=None)

    with pytest.raises(ValidationError, match="only valid when key_policy is 'existing'"):
        SeedingSpec(key_policy=KeyPolicy.EPHEMERAL, private_key_path=tmp_path / "k.pem")

    with pytest.raises(ValidationError):
        DockerLocalnetBackend(rpc_port=True)


def test_load_setup_spec_reads_toml_via_stdlib_tomllib(tmp_path: Path) -> None:
    toml_path = tmp_path / "chain-setup.toml"
    toml_path.write_text(
        "\n".join(
            (
                "schema_version = 1",
                'chain_id = "toml-chain-1"',
                'moniker = "val-1"',
                f'data_dir = "{(tmp_path / "state").as_posix()}"',
                "",
                "[backend]",
                'kind = "docker-localnet"',
                "rpc_port = 26677",
                "egress = true",
                "",
                "[seeding]",
                'pack_ids = ["arxiv-math"]',
                'key_policy = "ephemeral"',
            )
        ),
        encoding="utf-8",
    )
    loaded = load_setup_spec(toml_path)
    assert loaded.chain_id == "toml-chain-1"
    assert loaded.moniker == "val-1"
    assert loaded.backend.rpc_port == 26677
    assert loaded.backend.egress is True
    assert loaded.seeding.pack_ids == ("arxiv-math",)


def test_docker_slugs_and_non_clobbering_replay_command(tmp_path: Path) -> None:
    assert safe_docker_slug("discovery-local-1") == "discovery-local-1"
    assert safe_docker_slug("chain.1") != safe_docker_slug("chain_1")
    assert compose_project_name("chain-a", "node-a") != compose_project_name("chain-b", "node-a")
    assert default_p2p_network("chain-a") != default_p2p_network("chain-b")

    spec = ChainSetupSpec(chain_id="demo-1", data_dir=tmp_path / "demo-1")
    cfg = (tmp_path / "demo-1" / "chain-setup.json").resolve()
    replay = format_replay_command(
        spec,
        config_path=cfg,
        required_licenses=("CC0-1.0", "Apache-2.0 AND CC-BY-4.0"),
        reuse_existing=False,
    )
    tokens = shlex.split(replay)
    assert "--config" in tokens and str(cfg) in tokens
    assert "--data-dir" in tokens and f"{spec.data_dir.resolve()}-copy" in tokens
    assert "--chain-id" in tokens and "demo-1-2" in tokens
    assert "--accept-license" in tokens and "Apache-2.0 AND CC-BY-4.0" in tokens
    assert "CC0-1.0" not in tokens
    assert "--yes" in tokens

    resume = format_replay_command(
        spec, config_path=cfg, required_licenses=("CC-BY-NC-SA-4.0",), reuse_existing=True
    )
    resume_tokens = shlex.split(resume)
    assert "--reuse-existing" in resume_tokens
    assert "--data-dir" not in resume_tokens
