"""Dependency-inversion seams and shared result types for ``discovery_net.setup``.

Retains exactly two ``Protocol`` seams:
1. ``Prompter`` for interactive terminal UI (TUI, plain stdin, test fakes).
2. ``ChainProvisioner`` for chain runtime provisioning (Docker localnet, fakes).
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from contextlib import AbstractContextManager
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
    """Structured progress event powering both plain logs and the Textual execution view."""

    phase: ProvisionPhase
    message: str
    completed: int | None = None
    total: int | None = None


class WizardCancelled(Exception):
    """Raised when the user aborts the interactive wizard (Ctrl-C, Esc, or Cancel)."""


class WizardBack(Exception):
    """Raised internally when the user selects ``← Back`` inside a wizard step."""


@dataclass(frozen=True, slots=True)
class Choice[T]:
    """One selectable item rendered by ``Prompter.select`` or ``Prompter.multiselect``."""

    value: T
    label: str
    hint: str = ""
    disabled: str | None = None
    group: str | None = None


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


class Prompter(Protocol):
    """Interactive terminal prompt boundary implemented by TUI, plain stdin, and test fakes."""

    def banner(self, title: str, subtitle: str = "") -> None:
        """Render the wizard opening header."""
        ...

    def note(self, title: str, body: str) -> None:
        """Render a framed informational card."""
        ...

    def text(
        self,
        prompt: str,
        *,
        default: str = "",
        validate: Callable[[str], str | None] | None = None,
    ) -> str:
        """Prompt for a single line of text, re-prompting while ``validate`` returns an error."""
        ...

    def select[T](
        self,
        prompt: str,
        choices: Sequence[Choice[T]],
        *,
        default: T | None = None,
    ) -> T:
        """Prompt for one enabled choice from ``choices``."""
        ...

    def multiselect[T](
        self,
        prompt: str,
        choices: Sequence[Choice[T]],
        *,
        instruction: str = "",
    ) -> tuple[T, ...]:
        """Prompt for zero or more enabled choices (all choices start unchecked)."""
        ...

    def confirm(self, prompt: str, *, default: bool = False) -> bool:
        """Prompt for a yes/no confirmation."""
        ...

    def status(self, message: str) -> AbstractContextManager[None]:
        """Display progress feedback while a blocking operation runs."""
        ...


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
