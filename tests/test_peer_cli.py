"""Check operator input and diagnostics without launching a node."""

import fcntl
from pathlib import Path

import pytest

from discovery_net.entrypoints._cli_parser import build_argument_parser
from discovery_net.entrypoints._peer import locked_directory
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


def test_install_requires_exclusive_access_before_reading_peer(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    home = tmp_path / "alice"
    install = ("install-genesis", "--home", str(home), "--chain-id", "pilot")
    command = (*install, "--genesis", "genesis.json", "--sha256", "0" * 64)
    assert main(command) == 1
    assert "peer is not initialized" in capsys.readouterr().err
    assert not home.exists()

    home.mkdir()
    with locked_directory(home, fcntl.LOCK_SH):
        assert main(command) == 1
        assert "peer home is in use" in capsys.readouterr().err
    assert not any(home.iterdir())
