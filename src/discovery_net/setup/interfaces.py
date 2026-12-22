"""Dependency-inversion seam and shared result types for ``discovery_net.setup``.

Defines ``ChainProvisioner`` for chain runtime provisioning (Docker localnet,
test fakes) plus structured progress and partial-failure state types.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Protocol

from discovery_net.setup.preflight import EnvironmentReport
from discovery_net.setup.spec import ChainSetupSpec


class ProvisionPhase(StrEnum):
    """Ordered lifecycle phases emitted during live chain provisioning."""

    PREFLIGHT = "preflight"
    CONFIG = "config"
    DOCKER = "docker"
    RPC_WAIT = "rpc_wait"
    SEEDING = "seeding"
    READY = "ready"


@dataclass(frozen=True, slots=True)
class ProvisionEvent:
    """Structured progress event powering CLI logs and the Textual execution view."""

    phase: ProvisionPhase
    message: str
    completed: int | None = None
    total: int | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class ProvisionedChain:
    """Running chain coordinates returned by a ``ChainProvisioner``."""

    chain_id: str
    moniker: str
    data_dir: Path
    rpc_url: str
    ledger_path: Path
    genesis_path: Path
    genesis_sha256: str
    env_file: Path
    compose_file: Path
    compose_project_name: str
    p2p_network: str
    bootstrap_peer: str | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class PartialProvisionState:
    """Resources created before an interruption or failure, for exact recovery hints.

    ``accepted_licenses`` is runtime-only (never written to ``chain-setup.json``)
    so printed Resume commands remain directly runnable for non-CC0 seed packs.
    """

    data_dir: Path
    spec: ChainSetupSpec | None = None
    config_path: Path | None = None
    env_file: Path | None = None
    compose_file: Path | None = None
    p2p_network: str | None = None
    containers_started: bool = False
    created_network: bool = False
    chain: ProvisionedChain | None = None
    pack_ids: tuple[str, ...] = ()
    accepted_licenses: tuple[str, ...] = ()


class ProvisioningInterruptedError(RuntimeError):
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
    """Runtime backend seam for validating prerequisites and bringing a chain online."""

    def check_ready(self, spec: ChainSetupSpec, env: EnvironmentReport) -> tuple[str, ...]:
        """Return blocking prerequisite errors for ``spec`` under ``env`` (empty when ready)."""
        ...

    def provision(
        self,
        spec: ChainSetupSpec,
        *,
        on_progress: Callable[[str], None] | None = None,
    ) -> ProvisionedChain:
        """Provision and start the chain described by ``spec`` and wait for RPC readiness."""
        ...
