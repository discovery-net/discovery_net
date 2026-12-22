"""Check that startup only configures an existing, bound CometBFT home."""

from pathlib import Path
from unittest.mock import patch

import pytest

from discovery_net.node.runtime import CometBFTNodeLauncher
from discovery_net.node.runtime._cometbft_process import _CometBFTProcess
from tests.runtime_test_support import launch_settings, write_generated_home


class _ExecCalled(Exception):
    pass


def test_launcher_preserves_identity_on_start_and_restart(tmp_path: Path) -> None:
    settings = launch_settings(tmp_path)
    write_generated_home(settings.home)
    config = settings.home / "config"
    (config / "genesis.json").write_bytes(settings.genesis_path.read_bytes())
    node_key = (config / "node_key.json").read_bytes()
    validator_key = (config / "priv_validator_key.json").read_bytes()

    with (
        patch.object(_CometBFTProcess, "require_compatible_command_surface"),
        patch.object(_CometBFTProcess, "initialize") as initialize,
        patch.object(_CometBFTProcess, "exec", side_effect=_ExecCalled) as execute,
    ):
        launcher = CometBFTNodeLauncher()
        with pytest.raises(_ExecCalled):
            launcher.start(settings)
        with pytest.raises(_ExecCalled):
            launcher.start(settings)
        execute.assert_called_with(
            home=settings.home, genesis_sha256=settings.genesis_trust_anchor.expected_sha256
        )
        initialize.assert_not_called()

    assert (config / "node_key.json").read_bytes() == node_key
    assert (config / "priv_validator_key.json").read_bytes() == validator_key
    assert (config / "genesis.json").read_bytes() == settings.genesis_path.read_bytes()


def test_invalid_genesis_fails_before_binary_or_home_mutation(tmp_path: Path) -> None:
    settings = launch_settings(tmp_path)
    settings.genesis_path.write_bytes(b"different")

    with (
        patch.object(
            _CometBFTProcess,
            "require_compatible_command_surface",
            autospec=True,
        ) as inspect,
        pytest.raises(ValueError, match="SHA-256"),
    ):
        CometBFTNodeLauncher(binary=Path("missing-cometbft")).start(settings)

    inspect.assert_not_called()
    assert not settings.home.exists()


@pytest.mark.parametrize("reason", ["missing", "incomplete", "unbound", "different genesis"])
def test_launcher_rejects_unprepared_home_without_mutation(tmp_path: Path, reason: str) -> None:
    settings = launch_settings(tmp_path)
    home = settings.home
    if reason == "incomplete":
        home.mkdir()
    elif reason != "missing":
        write_generated_home(home)
        if reason == "unbound":
            (home / "config" / "genesis.json").write_bytes(b"{}\n")
    before = {path: path.read_bytes() for path in home.rglob("*") if path.is_file()}

    with (
        patch.object(_CometBFTProcess, "require_compatible_command_surface"),
        patch.object(_CometBFTProcess, "initialize") as initialize,
        patch.object(_CometBFTProcess, "exec") as execute,
        pytest.raises(ValueError, match=reason),
    ):
        CometBFTNodeLauncher().start(settings)

    initialize.assert_not_called()
    execute.assert_not_called()
    assert home.exists() == (reason != "missing")
    assert before == {path: path.read_bytes() for path in home.rglob("*") if path.is_file()}
