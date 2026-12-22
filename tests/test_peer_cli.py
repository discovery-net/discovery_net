"""Check operator input and diagnostics without launching a node."""

from pathlib import Path

import pytest

from discovery_net.entrypoints._cli_parser import build_argument_parser
from discovery_net.entrypoints.cli import main


def test_explicit_binary_path_is_not_reinterpreted_as_a_path_lookup() -> None:
    parsed = build_argument_parser().parse_args(
        ("init-peer", "--home", "alice", "--cometbft-binary", "./cometbft")
    )
    assert parsed.cometbft_binary == Path.cwd() / "cometbft"


def test_invalid_validator_input_is_not_echoed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    wrong_file = tmp_path / "key.json"
    wrong_file.write_text('{"priv_key":"private material"}')
    assert main(("create-chain", "--chain-id", "pilot", "--validator", str(wrong_file))) == 1
    error = capsys.readouterr().err
    assert "invalid public validator descriptor" in error
    assert "private material" not in error
