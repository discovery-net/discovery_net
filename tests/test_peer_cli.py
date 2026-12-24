"""Check operator input and diagnostics without launching a node."""

import fcntl
from pathlib import Path

import pytest

from discovery_net.entrypoints._cli_parser import build_argument_parser
from discovery_net.entrypoints._peer import locked_directory
from discovery_net.entrypoints.cli import main


@pytest.mark.parametrize(
    ("options", "message"),
    [
        (("--rpc-port", "65536"), "--rpc-port must be an integer between 1 and 65535"),
        (("--p2p-advertise", "0.0.0.0:1234"), "--p2p-advertise must be dialable (host:port)"),
        (
            ("--peer", "a" * 40 + "@one:1234", "--peer", "A" * 40 + "@two:1234"),
            "--peer: persistent peers must not contain duplicate node identities",
        ),
    ],
)
def test_invalid_start_options_report_one_error_before_creating_a_peer(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], options: tuple[str, ...], message: str
) -> None:
    home = tmp_path / "alice"
    assert main(("quick-start", "--home", str(home), "--chain-id", "pilot", *options)) == 1
    assert capsys.readouterr() == ("", f"error: {message}\n")
    assert not home.exists()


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


def test_uninitialized_start_does_not_create_a_home_or_unlink_unrelated_sockets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import socket

    monkeypatch.chdir(tmp_path)
    assert main(("start", "--home", "missing")) == 1
    assert main(("status", "--home", "missing")) == 1
    assert not Path("missing").exists()
    with socket.socket(socket.AF_UNIX) as unrelated:
        unrelated.bind(".stop.sock")
        assert main(("start", "--home", ".")) == 1
        assert main(("stop", "--home", ".")) == 1
        assert Path(".stop.sock").is_socket()


def test_setup_rejects_redirected_input(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(("setup",)) == 1
    assert capsys.readouterr() == ("", "error: setup requires an interactive terminal\n")
