# Verifies the CLI exposes the complete independent-validator formation workflow.

import hashlib
import json
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

from discovery_net.node.runtime._cometbft_process import _CometBFTProcess
from discovery_net.node.runtime.formation_process import main
from tests.runtime_test_support import write_generated_home, write_validator_identity


def test_failed_binary_output_is_not_echoed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    result = subprocess.CompletedProcess((), 17, stdout="private data", stderr="private error")
    with patch("subprocess.run", return_value=result):
        assert main(("initialize-validator", "--home", str(tmp_path / "home"))) == 1
    assert capsys.readouterr() == ("", "error: CometBFT inspection failed with code 17\n")


@pytest.mark.parametrize(
    ("name", "power", "flag"), [(" ", "1", "--name"), ("a", "0", "--voting-power")]
)
def test_invalid_export_reports_the_offending_flag(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], name: str, power: str, flag: str
) -> None:
    write_validator_identity(tmp_path)
    export = ("export-validator", "--home", str(tmp_path), "--output", str(tmp_path / "v.json"))
    assert main((*export, "--name", name, "--voting-power", power)) == 1
    out, err = capsys.readouterr()
    assert not out and err.startswith(f"error: {flag} ") and len(err.splitlines()) == 1


def _initialize_valid_home(_process: _CometBFTProcess, *, home: Path) -> None:
    write_generated_home(home)
    (home / "config" / "priv_validator_key.json").unlink()
    (home / "data" / "priv_validator_state.json").unlink()
    write_validator_identity(home, seed_byte=23)
    (home / "config" / "genesis.json").write_text(
        json.dumps(
            {
                "chain_id": "placeholder",
                "consensus_params": {
                    "block": {"max_bytes": "1000", "max_gas": "-1"},
                    "validator": {"pub_key_types": ["ed25519"]},
                },
            }
        )
    )


def test_cli_initializes_exports_forms_and_installs(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    home = tmp_path / "validator"
    descriptor = tmp_path / "validator.json"
    genesis = tmp_path / "genesis.json"

    with (
        patch.object(
            _CometBFTProcess,
            "require_compatible_command_surface",
            autospec=True,
        ),
        patch.object(
            _CometBFTProcess,
            "initialize",
            autospec=True,
            side_effect=_initialize_valid_home,
        ),
    ):
        assert main(("initialize-validator", "--home", str(home))) == 0
        assert (
            main(
                (
                    "export-validator",
                    "--home",
                    str(home),
                    "--output",
                    str(descriptor),
                    "--name",
                    "validator-a",
                )
            )
            == 0
        )
        assert (
            main(
                (
                    "create-genesis",
                    "--output",
                    str(genesis),
                    "--chain-id",
                    "discovery-1",
                    "--genesis-time",
                    "2026-08-27T12:00:00Z",
                    "--validator",
                    str(descriptor),
                )
            )
            == 0
        )

    digest = hashlib.sha256(genesis.read_bytes()).hexdigest()
    assert (
        main(
            (
                "install-genesis",
                "--home",
                str(home),
                "--genesis",
                str(genesis),
                "--chain-id",
                "discovery-1",
                "--genesis-sha256",
                digest,
            )
        )
        == 0
    )

    outputs = tuple(json.loads(line) for line in capsys.readouterr().out.splitlines())
    assert len(outputs) == 4
    assert outputs[1]["descriptor"] == str(descriptor)
    assert outputs[2]["genesis_sha256"] == digest
    assert (home / "config" / "genesis.json").read_bytes() == genesis.read_bytes()
