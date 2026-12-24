# Prepares one complete CometBFT home while preserving its durable identities.

from __future__ import annotations

import base64
import fcntl
import os
import shutil
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import final

from discovery_net.node.runtime._atomic_files import replace_file, sync_path
from discovery_net.node.runtime._cometbft_config import _CometBFTConfig
from discovery_net.node.runtime._cometbft_process import _CometBFTProcess
from discovery_net.node.runtime._validator_identity_files import _VerifiedValidatorIdentity
from discovery_net.node.runtime.genesis import _VerifiedGenesis
from discovery_net.node.runtime.node_launch_settings import NodeLaunchSettings
from discovery_net.node.runtime.validator_identity import ValidatorIdentity

_REQUIRED_HOME_FILES = (
    Path("config/config.toml"),
    Path("config/node_key.json"),
    Path("config/priv_validator_key.json"),
    Path("data/priv_validator_state.json"),
)
_UNBOUND_GENESIS = b"{}\n"


@final
class _CometBFTHome:
    """Owns crash-safe initialization and verification of one persistent node home."""

    __slots__ = ("_path",)

    def __init__(self, *, path: Path) -> None:
        self._path = path

    @property
    def _lock_path(self) -> Path:
        return self._path.parent / f".{self._path.name}.initialize.lock"

    def prepare(self, *, genesis: _VerifiedGenesis, settings: NodeLaunchSettings) -> None:
        """Configure an existing home only after matching its installed genesis."""
        if not self._path.is_dir():
            raise ValueError("CometBFT home is missing; initialize it and install genesis first")
        with _exclusive_lock(self._lock_path):
            _require_complete_home(self._path)
            installed = (self._path / "config" / "genesis.json").read_bytes()
            if installed == _UNBOUND_GENESIS:
                raise ValueError("CometBFT home is unbound; install genesis first")
            if installed != genesis.content:
                raise ValueError("CometBFT home belongs to a different genesis")
            _CometBFTConfig().apply_and_verify(
                path=self._path / "config" / "config.toml",
                settings=settings,
            )

    def provision(self, *, process: _CometBFTProcess) -> ValidatorIdentity:
        """Create an unbound home with fresh node and signing keys."""
        parent = self._path.parent
        parent.mkdir(parents=True, exist_ok=True)
        with _exclusive_lock(self._lock_path):
            if self._path.exists():
                raise FileExistsError(f"CometBFT home already exists: {self._path}")
            staging = Path(tempfile.mkdtemp(prefix=f".{self._path.name}.", dir=parent))
            try:
                process.initialize(home=staging)
                _require_complete_home(staging)
                _VerifiedValidatorIdentity.from_identity(ValidatorIdentity(directory=staging))
                _replace_genesis(staging, _UNBOUND_GENESIS)
                _sync_tree(staging)
                staging.rename(self._path)
                sync_path(parent)
            finally:
                if staging.exists():
                    shutil.rmtree(staging)
        return ValidatorIdentity(directory=self._path)

    def is_genesis_validator(self, genesis: _VerifiedGenesis) -> bool:
        """Match this home's verified signing key against the initial validator set."""
        identity = _VerifiedValidatorIdentity.from_identity(ValidatorIdentity(directory=self._path))
        encoded_public_key = base64.b64encode(identity.public_key).decode("ascii")
        return (
            "tendermint/PubKeyEd25519",
            encoded_public_key,
        ) in genesis.document.validator_public_keys

    def install_genesis(self, *, genesis: _VerifiedGenesis, as_validator: bool) -> None:
        """Bind a pristine home only if the key has the requested genesis role."""
        with _exclusive_lock(self._lock_path):
            _require_complete_home(self._path)
            _require_unstarted_home(self._path)
            member = self.is_genesis_validator(genesis)
            if as_validator and not member:
                raise ValueError("validator identity is not a member of the genesis validator set")
            if not as_validator and member:
                raise ValueError("nonvalidator identity is already in the genesis validator set")
            installed_genesis = (self._path / "config" / "genesis.json").read_bytes()
            if installed_genesis == genesis.content:
                return
            if installed_genesis != _UNBOUND_GENESIS:
                raise ValueError("CometBFT home is not awaiting its network genesis")
            _replace_genesis(self._path, genesis.content)


def _require_complete_home(home: Path) -> None:
    if home.is_symlink() or not home.is_dir():
        raise ValueError("CometBFT home must be a real directory")
    missing = tuple(str(path) for path in _REQUIRED_HOME_FILES if not (home / path).is_file())
    if not (home / "config" / "genesis.json").is_file():
        missing += ("config/genesis.json",)
    if missing:
        raise ValueError("CometBFT home is incomplete: " + ", ".join(sorted(missing)))


def _require_unstarted_home(home: Path) -> None:
    data = home / "data"
    if set(data.iterdir()) != {data / "priv_validator_state.json"}:
        raise ValueError("CometBFT home has already created runtime state")


def _replace_genesis(home: Path, content: bytes) -> None:
    replace_file(home / "config" / "genesis.json", content, mode=0o644)


@contextmanager
def _exclusive_lock(path: Path) -> Iterator[None]:
    descriptor = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        yield
    finally:
        fcntl.flock(descriptor, fcntl.LOCK_UN)
        os.close(descriptor)


def _sync_tree(root: Path) -> None:
    for path in sorted(root.rglob("*"), reverse=True):
        if path.is_file() or path.is_dir():
            sync_path(path)
    sync_path(root)
