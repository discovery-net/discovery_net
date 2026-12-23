"""Expose explicit commands for forming a genesis validator network."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from datetime import datetime
from pathlib import Path

from pydantic import BaseModel, ConfigDict, ValidationError

from discovery_net.node.runtime._atomic_files import create_file
from discovery_net.node.runtime._cometbft_limits import MAX_TOTAL_VOTING_POWER
from discovery_net.node.runtime._cometbft_process import CometBFTCommandError
from discovery_net.node.runtime.cometbft_genesis_writer import CometBFTGenesisWriter
from discovery_net.node.runtime.cometbft_validator_provisioner import (
    CometBFTValidatorProvisioner,
)
from discovery_net.node.runtime.genesis import GenesisTrustAnchor
from discovery_net.node.runtime.genesis_validator import GenesisValidator
from discovery_net.node.runtime.validator_identity import ValidatorIdentity


class _HomeOutput(BaseModel):
    model_config = ConfigDict(frozen=True)

    home: str


class _ValidatorOutput(BaseModel):
    model_config = ConfigDict(frozen=True)

    address: str
    descriptor: str


class _GenesisOutput(BaseModel):
    model_config = ConfigDict(frozen=True)

    chain_id: str
    genesis: str
    genesis_sha256: str


class _InstalledGenesisOutput(BaseModel):
    model_config = ConfigDict(frozen=True)

    genesis_sha256: str
    home: str


def main(arguments: Sequence[str] | None = None) -> int:
    """Run one explicit network-formation operation and return its exit code."""
    parsed = _argument_parser().parse_args(arguments)
    try:
        match parsed.command:
            case "initialize-validator":
                _initialize_validator(parsed)
            case "export-validator":
                _export_validator(parsed)
            case "create-genesis":
                _create_genesis(parsed)
            case "install-genesis":
                _install_genesis(parsed)
            case _:
                raise AssertionError("unknown network-formation command")
    except (CometBFTCommandError, OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0


def _initialize_validator(arguments: argparse.Namespace) -> None:
    identity = CometBFTValidatorProvisioner(binary=arguments.cometbft_binary).initialize_home(
        home=arguments.home
    )
    _emit(_HomeOutput(home=str(identity.directory)))


def _export_validator(arguments: argparse.Namespace) -> None:
    try:
        validator = CometBFTValidatorProvisioner().genesis_validator(
            ValidatorIdentity(directory=arguments.home),
            name=arguments.name,
            voting_power=arguments.voting_power,
        )
    except ValidationError as error:
        if error.errors()[0]["loc"] == ("name",):
            raise ValueError("--name must not be blank") from error
        raise ValueError(
            f"--voting-power must be between 1 and {MAX_TOTAL_VOTING_POWER}"
        ) from error
    path: Path = arguments.output
    content = (validator.model_dump_json(indent=2) + "\n").encode()
    path.parent.mkdir(parents=True, exist_ok=True)
    create_file(
        path,
        content,
        mode=0o644,
        exists_message=f"validator descriptor already exists: {path}",
    )
    _emit(
        _ValidatorOutput(
            address=validator.address,
            descriptor=str(path),
        )
    )


def _create_genesis(arguments: argparse.Namespace) -> None:
    validators = tuple(_read_validator(path) for path in arguments.validators)
    trust_anchor = CometBFTGenesisWriter(binary=arguments.cometbft_binary).write(
        path=arguments.output,
        chain_id=arguments.chain_id,
        genesis_time=arguments.genesis_time,
        validators=validators,
    )
    _emit(
        _GenesisOutput(
            chain_id=trust_anchor.expected_chain_id,
            genesis=str(arguments.output),
            genesis_sha256=trust_anchor.expected_sha256,
        )
    )


def _install_genesis(arguments: argparse.Namespace) -> None:
    trust_anchor = GenesisTrustAnchor(
        expected_chain_id=arguments.chain_id,
        expected_sha256=arguments.genesis_sha256,
    )
    CometBFTValidatorProvisioner().install_genesis(
        identity=ValidatorIdentity(directory=arguments.home),
        genesis_path=arguments.genesis,
        genesis_trust_anchor=trust_anchor,
        as_validator=not arguments.non_validator,
    )
    _emit(
        _InstalledGenesisOutput(
            genesis_sha256=trust_anchor.expected_sha256,
            home=str(arguments.home),
        )
    )


def _read_validator(path: Path) -> GenesisValidator:
    try:
        return GenesisValidator.model_validate_json(path.read_bytes())
    except OSError as error:
        raise ValueError(f"validator descriptor could not be read: {path}") from error
    except ValidationError as error:
        raise ValueError(f"validator descriptor is invalid: {path}") from error


def _emit(value: BaseModel) -> None:
    sys.stdout.write(f"{value.model_dump_json()}\n")


def _datetime(value: str) -> datetime:
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as error:
        raise argparse.ArgumentTypeError("must be an ISO-8601 datetime") from error


def _argument_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="discovery-network",
        description="Form a Discovery Net validator network from independent identities.",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    initialize = commands.add_parser(
        "initialize-validator",
        help="create an unbound home with fresh node and validator keys",
    )
    initialize.add_argument("--home", required=True, type=Path)
    initialize.add_argument("--cometbft-binary", default=Path("cometbft"), type=Path)

    export = commands.add_parser(
        "export-validator",
        help="write the public genesis descriptor for one validator home",
    )
    export.add_argument("--home", required=True, type=Path)
    export.add_argument("--output", required=True, type=Path)
    export.add_argument("--name", required=True)
    export.add_argument("--voting-power", default=10, type=int)

    create = commands.add_parser(
        "create-genesis",
        help="form one shared genesis from public validator descriptors",
    )
    create.add_argument("--output", required=True, type=Path)
    create.add_argument("--chain-id", required=True)
    create.add_argument("--genesis-time", required=True, type=_datetime)
    create.add_argument("--validator", dest="validators", action="append", required=True, type=Path)
    create.add_argument("--cometbft-binary", default=Path("cometbft"), type=Path)

    install = commands.add_parser(
        "install-genesis",
        help="bind one unstarted home to the exact shared genesis",
    )
    install.add_argument(
        "--non-validator", action="store_true", help="require a key outside the validator set"
    )
    install.add_argument("--home", required=True, type=Path)
    install.add_argument("--genesis", required=True, type=Path)
    install.add_argument("--chain-id", required=True)
    install.add_argument("--genesis-sha256", required=True)
    return parser


if __name__ == "__main__":
    raise SystemExit(main())
