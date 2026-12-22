"""Versioned configuration schema, JSON/TOML I/O, and replay formatting for ``discovery-net init``.

All models are frozen with ``extra="forbid"``. ``SeedingSpec`` intentionally
omits ``accepted_licenses`` and private key material so saved configuration
files can never silently accept non-CC0 licenses or leak credentials.
"""

from __future__ import annotations

import hashlib
import json
import re
import shlex
import tomllib
from collections.abc import Mapping, Sequence
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Final, Literal, Self

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    model_validator,
)

from discovery_net.setup.intent import SeedIntent, intent_to_cli_flags

MAX_CHAIN_ID_CHARACTERS: Final[int] = 50
MAX_MONIKER_CHARACTERS: Final[int] = 63
_PUBLIC_DOMAIN_LICENSE: Final[str] = "CC0-1.0"
_SAFE_IDENTIFIER_RE: Final = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
_DOCKER_SLUG_STRIP_RE: Final = re.compile(r"[^a-z0-9-]+")
_NO_WHITESPACE_RE: Final = re.compile(r"^\S+$")


def _validate_chain_id(value: str) -> str:
    if len(value) > MAX_CHAIN_ID_CHARACTERS:
        raise ValueError(f"chain_id must not exceed {MAX_CHAIN_ID_CHARACTERS} characters")
    if _SAFE_IDENTIFIER_RE.fullmatch(value) is None:
        raise ValueError(
            "chain_id must start with a letter/digit and contain only "
            "letters, digits, '.', '_', '-'"
        )
    return value


def _validate_moniker(value: str) -> str:
    if len(value) > MAX_MONIKER_CHARACTERS:
        raise ValueError(f"moniker must not exceed {MAX_MONIKER_CHARACTERS} characters")
    if _SAFE_IDENTIFIER_RE.fullmatch(value) is None:
        raise ValueError(
            "moniker must start with a letter/digit and contain only letters, digits, '.', '_', '-'"
        )
    return value


def _validate_p2p_network(value: str | None) -> str | None:
    if value is None:
        return None
    if (
        not value
        or len(value) > MAX_MONIKER_CHARACTERS
        or _SAFE_IDENTIFIER_RE.fullmatch(value) is None
    ):
        raise ValueError("p2p_network must be a safe Docker network name (<= 63 chars)")
    return value


def _validate_path_value(value: Path) -> Path:
    raw = str(value)
    if not raw.strip() or "\x00" in raw or "\n" in raw or "\r" in raw:
        raise ValueError("path must be a non-blank path without NUL or newline characters")
    return value


def _validate_optional_path(value: Path | None) -> Path | None:
    return None if value is None else _validate_path_value(value)


def _validate_pack_id(value: str) -> str:
    if (
        not value
        or Path(value).name != value
        or value in {".", ".."}
        or "/" in value
        or "\\" in value
    ):
        raise ValueError(f"invalid seed pack_id: {value!r}")
    return value


type NonBlankStr = Annotated[str, StringConstraints(pattern=r"\S")]
type NoSpaceStr = Annotated[str, StringConstraints(pattern=_NO_WHITESPACE_RE.pattern)]
type ChainIdStr = Annotated[NonBlankStr, AfterValidator(_validate_chain_id)]
type MonikerStr = Annotated[NonBlankStr, AfterValidator(_validate_moniker)]
type PackIdStr = Annotated[NonBlankStr, AfterValidator(_validate_pack_id)]
type StrictPort = Annotated[int, Field(strict=True, ge=1, le=65535)]
type SafePath = Annotated[Path, AfterValidator(_validate_path_value)]
type OptionalSafePath = Annotated[Path | None, AfterValidator(_validate_optional_path)]
type OptionalNetworkStr = Annotated[str | None, AfterValidator(_validate_p2p_network)]


class KeyPolicy(StrEnum):
    """How ``discovery-net init`` obtains the Ed25519 key used to sign seed transactions."""

    EPHEMERAL = "ephemeral"
    GENERATE = "generate"
    EXISTING = "existing"


class _SetupModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class DockerLocalnetBackend(_SetupModel):
    """Docker Compose single-validator localnet backend settings."""

    kind: Literal["docker-localnet"] = "docker-localnet"
    image: NoSpaceStr = "discovery-net-node:local"
    p2p_network: OptionalNetworkStr = None
    rpc_port: StrictPort = 26657
    egress: bool = False


class SeedingSpec(_SetupModel):
    """Opt-in seed intent / pack selection and key policy (never persists license acceptances)."""

    packs_dir: OptionalSafePath = None
    intent: SeedIntent | None = None
    pack_ids: tuple[PackIdStr, ...] = ()
    key_policy: KeyPolicy = KeyPolicy.EPHEMERAL
    private_key_path: OptionalSafePath = None

    @model_validator(mode="after")
    def _validate_coherence(self) -> Self:
        if len(set(self.pack_ids)) != len(self.pack_ids):
            raise ValueError("pack_ids must not contain duplicates")
        if self.key_policy is KeyPolicy.EXISTING and self.private_key_path is None:
            raise ValueError("private_key_path is required when key_policy is 'existing'")
        if self.key_policy is not KeyPolicy.EXISTING and self.private_key_path is not None:
            raise ValueError("private_key_path is only valid when key_policy is 'existing'")
        return self


class InspectorSpec(_SetupModel):
    """Read-only local Web Inspector binding preferences."""

    enabled: bool = True
    listen_host: NoSpaceStr = "127.0.0.1"
    listen_port: StrictPort = 8765
    open_browser: bool = False


class ChainSetupSpec(_SetupModel):
    """Versioned, replayable specification for bootstrapping a local Discovery Net chain."""

    schema_version: Literal[1] = 1
    chain_id: ChainIdStr = "discovery-local-1"
    moniker: MonikerStr = "node-a"
    data_dir: SafePath
    backend: DockerLocalnetBackend = Field(default_factory=DockerLocalnetBackend)
    seeding: SeedingSpec = Field(default_factory=SeedingSpec)
    inspector: InspectorSpec = Field(default_factory=InspectorSpec)


def validate_chain_id_text(value: str) -> str | None:
    """Return a validation error message for ``chain_id``, or ``None`` when valid."""
    try:
        _validate_chain_id(value.strip())
    except ValueError as error:
        return str(error)
    return None


def validate_moniker_text(value: str) -> str | None:
    """Return a validation error message for ``moniker``, or ``None`` when valid."""
    try:
        _validate_moniker(value.strip())
    except ValueError as error:
        return str(error)
    return None


def safe_docker_slug(value: str) -> str:
    """Convert an identifier into a collision-resistant lowercase Docker slug."""
    lowered = value.lower()
    cleaned = _DOCKER_SLUG_STRIP_RE.sub("-", lowered).strip("-")
    needs_suffix = (
        not cleaned or not cleaned[0].isalnum() or cleaned != lowered or len(cleaned) > 40
    )
    if not needs_suffix:
        return cleaned
    digest = hashlib.sha256(value.encode("utf-8")).hexdigest()[:6]
    base = (cleaned or "chain")[:33].rstrip("-")
    if not base or not base[0].isalnum():
        base = f"c-{base}" if base else "c"
    return f"{base}-{digest}"


def compose_project_name(chain_id: str, moniker: str) -> str:
    """Return a multi-chain-safe Docker Compose project name."""
    return f"discovery-{safe_docker_slug(chain_id)}-{safe_docker_slug(moniker)}"


def default_p2p_network(chain_id: str) -> str:
    """Return the default per-chain Docker P2P network name."""
    return f"{safe_docker_slug(chain_id)}-p2p"


def dump_setup_spec(spec: ChainSetupSpec) -> str:
    """Serialize ``spec`` as canonical, human-readable ``chain-setup.json`` text."""
    return f"{json.dumps(spec.model_dump(mode='json'), indent=2)}\n"


def write_setup_spec(spec: ChainSetupSpec, path: Path) -> Path:
    """Write ``spec`` as UTF-8 JSON to ``path``, creating parent directories if needed."""
    resolved = path.resolve()
    resolved.parent.mkdir(parents=True, exist_ok=True)
    resolved.write_text(dump_setup_spec(spec), encoding="utf-8")
    return resolved


def load_setup_spec(path: Path) -> ChainSetupSpec:
    """Load and validate a ``ChainSetupSpec`` from JSON (or TOML via stdlib ``tomllib``)."""
    raw_text = path.read_text(encoding="utf-8")
    if path.suffix.lower() == ".toml":
        decoded: object = tomllib.loads(raw_text)
    else:
        decoded = json.loads(raw_text)
    return _validate_raw_spec(decoded)


# lint-reason: untrusted config file deserialization boundary
def _validate_raw_spec(decoded: object) -> ChainSetupSpec:
    if not isinstance(decoded, Mapping):
        raise ValueError("chain setup config must be a JSON object or TOML table")
    version = decoded.get("schema_version", 1)
    if isinstance(version, bool) or version != 1:
        raise ValueError(f"unsupported chain setup schema_version: {version!r} (supported: 1)")
    return ChainSetupSpec.model_validate(decoded)


def format_replay_command(
    spec: ChainSetupSpec,
    *,
    config_path: Path,
    required_licenses: Sequence[str] = (),
    reuse_existing: bool = False,
) -> str:
    """Build a shell-safe ``discovery-net init`` replay command.

    By default generates a non-clobbering command with placeholder ``--data-dir``
    and ``--chain-id`` arguments so pasting it never collides with an existing
    chain directory. When ``reuse_existing=True``, generates a resume command.
    """
    argv: list[str] = ["discovery-net", "init", "--config", str(config_path.resolve())]
    if reuse_existing:
        argv.append("--reuse-existing")
    else:
        argv.extend(
            ("--data-dir", f"{spec.data_dir.resolve()}-copy", "--chain-id", f"{spec.chain_id}-2")
        )
    if spec.seeding.intent is not None:
        tax_cli, stmt_cli = intent_to_cli_flags(spec.seeding.intent)
        if tax_cli != "none":
            argv.extend(("--taxonomy", tax_cli))
        if stmt_cli != "none":
            argv.extend(("--statements", stmt_cli))
    elif spec.seeding.pack_ids:
        for pid in spec.seeding.pack_ids:
            argv.extend(("--pack", pid))
    for lic in dict.fromkeys(required_licenses):
        if lic and lic != _PUBLIC_DOMAIN_LICENSE:
            argv.extend(("--accept-license", lic))
    argv.append("--yes")
    return shlex.join(argv)


def format_seed_resume_command(
    *,
    pack_ids: Sequence[str],
    rpc_url: str,
    ledger_path: Path,
    required_licenses: Sequence[str] = (),
) -> str:
    """Build a shell-safe ``discovery-net seed`` resume command carrying non-CC0 licenses."""
    argv: list[str] = [
        "discovery-net",
        "seed",
        *(pack_ids or ("<PACK_ID>",)),
        "--rpc-url",
        rpc_url,
        "--ledger-path",
        str(ledger_path),
    ]
    for lic in dict.fromkeys(required_licenses):
        if lic and lic != _PUBLIC_DOMAIN_LICENSE:
            argv.extend(("--accept-license", lic))
    argv.append("--ephemeral-key")
    return shlex.join(argv)
