"""Unit tests for ``discovery_net.setup.spec`` models, JSON I/O, and replay formatting."""

from __future__ import annotations

import json
import shlex
from pathlib import Path

import pytest
from pydantic import ValidationError

from discovery_net.setup.intent import SeedIntent
from discovery_net.setup.spec import (
    MAX_CHAIN_ID_CHARACTERS,
    MAX_MONIKER_CHARACTERS,
    ChainSetupSpec,
    DockerLocalnetBackend,
    InspectorSpec,
    KeyPolicy,
    SeedingSpec,
    compose_project_name,
    default_p2p_network,
    dump_setup_spec,
    format_replay_command,
    format_seed_resume_command,
    load_setup_spec,
    safe_docker_slug,
    write_setup_spec,
)


def test_spec_json_roundtrip_never_persists_accepted_licenses(tmp_path: Path) -> None:
    spec = ChainSetupSpec(
        chain_id="discovery-local-1",
        moniker="node-a",
        data_dir=tmp_path / "run" / "discovery-local-1",
        backend=DockerLocalnetBackend(rpc_port=26657),
        seeding=SeedingSpec(
            packs_dir=tmp_path / "packs",
            intent=SeedIntent(taxonomy="arxiv", include_formal_conjectures=True),
            key_policy=KeyPolicy.EPHEMERAL,
        ),
        inspector=InspectorSpec(listen_host="127.0.0.1", listen_port=8765),
    )
    raw = dump_setup_spec(spec)
    decoded = json.loads(raw)
    assert "accepted_licenses" not in decoded
    assert "accepted_licenses" not in decoded["seeding"]
    assert "pack_ids" not in decoded["seeding"]

    path = write_setup_spec(spec, tmp_path / "chain-setup.json")
    assert load_setup_spec(path) == spec


def test_spec_rejects_removed_or_invalid_fields(tmp_path: Path) -> None:
    with pytest.raises(ValidationError, match="50 characters"):
        ChainSetupSpec(chain_id="a" * (MAX_CHAIN_ID_CHARACTERS + 1), data_dir=tmp_path)
    with pytest.raises(ValidationError, match="63 characters"):
        ChainSetupSpec(moniker="m" * (MAX_MONIKER_CHARACTERS + 1), data_dir=tmp_path)
    with pytest.raises(ValidationError, match="must start with a letter/digit"):
        ChainSetupSpec(chain_id="-bad", data_dir=tmp_path)
    with pytest.raises(ValidationError, match="private_key_path is required"):
        SeedingSpec(key_policy=KeyPolicy.EXISTING, private_key_path=None)
    with pytest.raises(ValidationError, match="only valid when key_policy is 'existing'"):
        SeedingSpec(key_policy=KeyPolicy.EPHEMERAL, private_key_path=tmp_path / "k.pem")
    with pytest.raises(ValidationError):
        DockerLocalnetBackend(rpc_port=True)
    with pytest.raises(ValidationError):
        DockerLocalnetBackend(rpc_port=0)
    assert tuple(policy.value for policy in KeyPolicy) == ("ephemeral", "existing")


def test_load_setup_spec_rejects_forbidden_keys(tmp_path: Path) -> None:
    for name, seeding_obj, pattern in (
        ("poisoned.json", {"accepted_licenses": ["CC-BY-NC-SA-4.0"]}, "accepted_licenses"),
        ("legacy-packs.json", {"pack_ids": ["arxiv-math"]}, "pack_ids"),
    ):
        cfg = tmp_path / name
        cfg.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "chain_id": "ok-1",
                    "data_dir": str(tmp_path / "d"),
                    "seeding": seeding_obj,
                }
            ),
            encoding="utf-8",
        )
        with pytest.raises(ValidationError, match=pattern):
            load_setup_spec(cfg)


def test_load_setup_spec_rejects_malformed_json_schema_versions_and_toml(tmp_path: Path) -> None:
    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not-json", encoding="utf-8")
    with pytest.raises(ValueError):
        load_setup_spec(bad_json)

    not_object = tmp_path / "list.json"
    not_object.write_text("[1, 2, 3]\n", encoding="utf-8")
    with pytest.raises(ValueError, match="JSON object"):
        load_setup_spec(not_object)

    for fname, version in (("v2.json", 2), ("bool-v.json", True)):
        cfg = tmp_path / fname
        cfg.write_text(
            json.dumps({"schema_version": version, "data_dir": "/tmp/x"}), encoding="utf-8"
        )
        with pytest.raises(ValueError, match="unsupported chain setup schema_version"):
            load_setup_spec(cfg)

    toml_path = tmp_path / "chain-setup.toml"
    toml_path.write_text('schema_version = 1\nchain_id = "c1"\n', encoding="utf-8")
    with pytest.raises(ValueError):
        load_setup_spec(toml_path)


def test_docker_slugs_and_non_clobbering_replay_command(tmp_path: Path) -> None:
    assert safe_docker_slug("discovery-local-1") == "discovery-local-1"
    assert safe_docker_slug("chain.1") != safe_docker_slug("chain_1")
    assert compose_project_name("chain-a", "node-a") != compose_project_name("chain-b", "node-a")
    assert default_p2p_network("chain-a") != default_p2p_network("chain-b")

    spec = ChainSetupSpec(
        chain_id="demo-1",
        data_dir=tmp_path / "demo-1",
        seeding=SeedingSpec(
            intent=SeedIntent(taxonomy="msc2020_l2", include_formal_conjectures=True)
        ),
    )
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
    assert "--taxonomy" in tokens and "msc2020-l2" in tokens
    assert "--statements" in tokens and "fc" in tokens
    assert "--accept-license" in tokens and "Apache-2.0 AND CC-BY-4.0" in tokens
    assert "CC0-1.0" not in tokens and "--pack" not in tokens
    assert "--yes" in tokens

    max_spec = ChainSetupSpec(chain_id="a" * MAX_CHAIN_ID_CHARACTERS, data_dir=tmp_path / "max")
    max_tokens = shlex.split(format_replay_command(max_spec, config_path=cfg))
    replayed_id = max_tokens[max_tokens.index("--chain-id") + 1]
    assert len(replayed_id) <= MAX_CHAIN_ID_CHARACTERS and replayed_id.endswith("-2")


def test_replay_reuse_and_seed_resume_commands(tmp_path: Path) -> None:
    spec = ChainSetupSpec(chain_id="demo-1", data_dir=tmp_path / "demo-1")
    cfg = (tmp_path / "demo-1" / "chain-setup.json").resolve()
    resume = format_replay_command(
        spec, config_path=cfg, required_licenses=("CC-BY-NC-SA-4.0",), reuse_existing=True
    )
    resume_tokens = shlex.split(resume)
    assert "--reuse-existing" in resume_tokens
    assert "--data-dir" not in resume_tokens

    seed_resume = format_seed_resume_command(
        pack_ids=("msc2020-l1",),
        rpc_url="http://127.0.0.1:26657",
        ledger_path=tmp_path / "ledger.sqlite",
        required_licenses=("CC0-1.0", "CC-BY-NC-SA-4.0"),
    )
    seed_tokens = shlex.split(seed_resume)
    assert "msc2020-l1" in seed_tokens
    assert "--accept-license" in seed_tokens and "CC-BY-NC-SA-4.0" in seed_tokens
    assert "CC0-1.0" not in seed_tokens
