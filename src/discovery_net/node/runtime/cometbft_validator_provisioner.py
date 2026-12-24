# Generates validator identities and provisions them into fresh CometBFT homes.

from __future__ import annotations

from pathlib import Path
from typing import final

from discovery_net.node.runtime._cometbft_home import _CometBFTHome
from discovery_net.node.runtime._cometbft_process import _CometBFTProcess
from discovery_net.node.runtime._validator_identity_files import _VerifiedValidatorIdentity
from discovery_net.node.runtime.genesis import GenesisTrustAnchor, _VerifiedGenesis
from discovery_net.node.runtime.genesis_validator import GenesisValidator
from discovery_net.node.runtime.validator_identity import ValidatorIdentity


@final
class CometBFTValidatorProvisioner:
    """Owns fresh validator identity generation and one-time home provisioning."""

    __slots__ = ("_process",)

    def __init__(self, *, binary: Path = Path("cometbft")) -> None:
        if not isinstance(binary, Path):
            raise TypeError("binary must be a Path")
        self._process = _CometBFTProcess(binary=binary)

    def initialize_home(self, *, home: Path) -> ValidatorIdentity:
        """Atomically create an unstarted home with a new validator identity."""
        if not isinstance(home, Path):
            raise TypeError("home must be a Path")
        if home.exists():
            raise FileExistsError(f"CometBFT home already exists: {home}")
        self._process.require_compatible_command_surface()
        return _CometBFTHome(path=home).provision(process=self._process)

    def node_id(self, identity: ValidatorIdentity) -> str:
        """Return the public P2P node ID of a provisioned home."""
        return self._process.node_id(home=identity.directory)

    def genesis_validator(
        self,
        identity: ValidatorIdentity,
        *,
        name: str,
        voting_power: int,
    ) -> GenesisValidator:
        """Return the shareable public descriptor of one pristine identity."""
        if not isinstance(identity, ValidatorIdentity):
            raise TypeError("identity must be a ValidatorIdentity")
        return _VerifiedValidatorIdentity.from_identity(identity).genesis_validator(
            name=name,
            voting_power=voting_power,
        )

    def is_genesis_validator(
        self,
        *,
        identity: ValidatorIdentity,
        genesis_path: Path,
        genesis_trust_anchor: GenesisTrustAnchor,
    ) -> bool:
        """Preview a pristine identity's membership without installing genesis.

        Installation checks the trusted bytes and the confirmed role again under lock.
        """
        genesis = _VerifiedGenesis.from_path(path=genesis_path, trust_anchor=genesis_trust_anchor)
        return _CometBFTHome(path=identity.directory).is_genesis_validator(genesis)

    def install_genesis(
        self,
        *,
        identity: ValidatorIdentity,
        genesis_path: Path,
        genesis_trust_anchor: GenesisTrustAnchor,
        as_validator: bool = True,
    ) -> None:
        """Bind a pristine home to the trusted genesis for its intended role.

        The default requires membership. Set ``as_validator=False`` to require
        a joining peer whose signing key is absent from the validator set.
        """
        if not isinstance(identity, ValidatorIdentity):
            raise TypeError("identity must be a ValidatorIdentity")
        if not isinstance(genesis_path, Path):
            raise TypeError("genesis_path must be a Path")
        if not isinstance(genesis_trust_anchor, GenesisTrustAnchor):
            raise TypeError("genesis_trust_anchor must be a GenesisTrustAnchor")

        genesis = _VerifiedGenesis.from_path(
            path=genesis_path,
            trust_anchor=genesis_trust_anchor,
        )
        _CometBFTHome(path=identity.directory).install_genesis(
            genesis=genesis, as_validator=as_validator
        )
