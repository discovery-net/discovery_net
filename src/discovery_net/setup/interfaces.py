"""Provisioning results, recovery state and the interface to the node launcher."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Protocol

if TYPE_CHECKING:
    from discovery_net.setup.spec import ChainSetupSpec


class SetupError(RuntimeError):
    """Raised for actionable chain setup, preflight, or runtime provisioning failures."""


@dataclass(frozen=True, slots=True, kw_only=True)
class ProvisionedChain:
    """Running chain coordinates returned by a ``ChainProvisioner``."""

    chain_id: str
    data_dir: Path
    rpc_url: str
    ledger_path: Path
    env_file: Path
    stop_command: tuple[str, ...]


@dataclass(frozen=True, slots=True, kw_only=True)
class PartialProvisionState:
    """Resources created before an interruption or failure, for exact recovery hints.

    ``accepted_licenses`` is runtime-only (never written to ``chain-setup.json``)
    so printed Resume commands remain directly runnable for non-CC0 seed packs.
    """

    data_dir: Path
    spec: ChainSetupSpec | None = None
    config_path: Path | None = None
    containers_started: bool = False
    chain: ProvisionedChain | None = None
    pack_ids: tuple[str, ...] = ()
    accepted_licenses: tuple[str, ...] = ()
    stop_command: tuple[str, ...] | None = None


class ProvisioningInterruptedError(SetupError):
    """Raised when live provisioning or seeding fails or is interrupted after side effects."""

    def __init__(
        self,
        message: str,
        *,
        state: PartialProvisionState,
        interrupted: bool = False,
    ) -> None:
        super().__init__(message)
        self.state = state
        self.interrupted = interrupted


class ChainProvisioner(Protocol):
    """Launch a configured chain and report its RPC endpoint."""

    def provision(
        self,
        spec: ChainSetupSpec,
        *,
        on_progress: Callable[[str], None] | None = None,
    ) -> ProvisionedChain:
        """Provision and start the chain described by ``spec`` and wait for RPC readiness."""
        ...
