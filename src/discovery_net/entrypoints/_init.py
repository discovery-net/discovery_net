"""CLI wiring, output formatting, and lazy TUI/Inspector handoff for ``discovery-net init``.

Parses CLI flags once into frozen ``_InitCliOptions`` (Parse, Don't Validate),
keeps non-TTY usage errors (exit 2) and missing ``[tui]`` extra hints crisp,
renders dry-run / chain-ready / partial-state recovery cards, and lazily loads
both Textual and ``InspectorServer``.
"""

from __future__ import annotations

import argparse
import json
import shlex
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Final, assert_never

from discovery_net.seeding import PUBLIC_DOMAIN_LICENSE
from discovery_net.setup.intent import (
    STATEMENTS_CLI_CHOICES,
    TAXONOMY_OPTIONS,
    intent_from_cli,
    intent_to_cli_flags,
)
from discovery_net.setup.interfaces import (
    ProvisionedChain,
    ProvisionEvent,
    ProvisioningInterruptedError,
    SetupError,
)
from discovery_net.setup.preflight import probe_environment
from discovery_net.setup.runner import ProvisionOptions, ProvisionOutcome, provision_chain
from discovery_net.setup.spec import (
    ChainSetupSpec,
    DockerLocalnetBackend,
    InspectorSpec,
    KeyPolicy,
    SeedingSpec,
    format_replay_command,
    format_seed_resume_command,
    load_setup_spec,
)

if TYPE_CHECKING:
    from discovery_net.setup.tui import TuiOutcome

EXIT_USAGE_ERROR: Final[int] = 2
EXIT_CANCELLED: Final[int] = 130
_DEFAULT_RPC_PORT: Final[int] = 26657
_DEFAULT_INSPECTOR_PORT: Final[int] = 8765
_TAXONOMY_CLI_CHOICES: Final[tuple[str, ...]] = tuple(opt.cli_value for opt in TAXONOMY_OPTIONS)


@dataclass(frozen=True, slots=True, kw_only=True)
class _InitSpecOverrides:
    """Typed spec/config flag overrides parsed once from ``argparse.Namespace``."""

    config: Path | None
    chain_id: str | None
    moniker: str | None
    data_dir: Path | None
    rpc_port: int | None
    packs_dir: Path | None
    taxonomy: str | None
    statements: str | None
    key_policy: str | None
    private_key: Path | None
    inspector_host: str | None
    inspector_port: int | None

    @property
    def has_any(self) -> bool:
        """Return ``True`` when at least one spec/config CLI flag was provided."""
        return any(
            value is not None
            for value in (
                self.config,
                self.chain_id,
                self.moniker,
                self.data_dir,
                self.rpc_port,
                self.packs_dir,
                self.taxonomy,
                self.statements,
                self.key_policy,
                self.private_key,
                self.inspector_host,
                self.inspector_port,
            )
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class _InitCliOptions:
    """Typed CLI options for one ``discovery-net init`` invocation."""

    overrides: _InitSpecOverrides
    compose_file: Path | None
    accepted_licenses: frozenset[str]
    reuse_existing: bool
    yes: bool
    dry_run: bool
    write_config: bool
    json_output: bool

    @classmethod
    def from_namespace(cls, arguments: argparse.Namespace) -> _InitCliOptions:
        """Parse an ``argparse.Namespace`` once into frozen typed options."""
        return cls(
            overrides=_InitSpecOverrides(
                config=arguments.config,
                chain_id=arguments.chain_id,
                moniker=arguments.moniker,
                data_dir=arguments.data_dir,
                rpc_port=arguments.rpc_port,
                packs_dir=arguments.packs_dir,
                taxonomy=arguments.taxonomy,
                statements=arguments.statements,
                key_policy=arguments.key_policy,
                private_key=arguments.private_key,
                inspector_host=arguments.inspector_host,
                inspector_port=arguments.inspector_port,
            ),
            compose_file=arguments.compose_file,
            accepted_licenses=frozenset(arguments.accepted_licenses),
            reuse_existing=bool(arguments.reuse_existing),
            yes=bool(arguments.yes),
            dry_run=bool(arguments.dry_run),
            write_config=bool(arguments.write_config),
            json_output=bool(arguments.json_output),
        )

    @property
    def has_inputs(self) -> bool:
        """Return ``True`` when the user provided any explicit configuration option."""
        return (
            self.overrides.has_any
            or self.compose_file is not None
            or bool(self.accepted_licenses)
            or self.reuse_existing
            or self.write_config
        )


def add_init_command(
    commands: argparse._SubParsersAction[argparse.ArgumentParser],
) -> None:
    """Register the ``discovery-net init`` subcommand parser."""
    init = commands.add_parser(
        "init",
        allow_abbrev=False,
        help="interactively configure and bootstrap a local Discovery Net chain",
        description=(
            "Full-screen split-pane setup wizard (or scripted intent CLI) for a local "
            "Docker Compose Discovery Net chain, opt-in math seeding, and Web Inspector."
        ),
    )
    _add_source_and_backend_args(init)
    _add_seeding_and_runtime_args(init)


def _add_source_and_backend_args(init: argparse.ArgumentParser) -> None:
    init.add_argument("--config", type=Path, help="load chain setup from .json file")
    init.add_argument("--chain-id", help="chain ID (<= 50 chars)")
    init.add_argument("--moniker", help="validator node moniker")
    init.add_argument("--data-dir", type=Path, help="directory for chain state and config")
    init.add_argument("--compose-file", type=Path, help="override path to localnet/compose.yaml")
    init.add_argument("--rpc-port", type=int, help="host TCP port for CometBFT RPC")


def _add_seeding_and_runtime_args(init: argparse.ArgumentParser) -> None:
    init.add_argument("--packs-dir", type=Path, help="directory containing seed pack folders")
    init.add_argument("--taxonomy", choices=_TAXONOMY_CLI_CHOICES, help="subject taxonomy to seed")
    init.add_argument(
        "--statements",
        choices=STATEMENTS_CLI_CHOICES,
        help="formal statement subsets to seed (auto-links with MSC2020)",
    )
    init.add_argument("--key-policy", choices=tuple(policy.value for policy in KeyPolicy))
    init.add_argument("--private-key", type=Path, help="existing Ed25519 PEM private key")
    init.add_argument(
        "--accept-license", dest="accepted_licenses", action="append", default=[], metavar="SPDX"
    )
    init.add_argument("--reuse-existing", action="store_true", help="reuse existing data directory")
    init.add_argument("--yes", "-y", action="store_true", help="run non-interactively")
    init.add_argument("--dry-run", action="store_true", help="validate with zero writes/Docker")
    init.add_argument("--write-config", action="store_true", help="write chain-setup.json")
    init.add_argument("--inspector-host", help="Web Inspector listen host (default: 127.0.0.1)")
    init.add_argument("--inspector-port", type=int, help="Web Inspector port (default: 8765)")
    init.add_argument("--json", dest="json_output", action="store_true", help="emit JSON summary")


def run_init(arguments: argparse.Namespace) -> int:
    """Execute ``discovery-net init`` and return its process exit code."""
    options = _InitCliOptions.from_namespace(arguments)
    if options.dry_run or (options.yes and options.has_inputs):
        return _run_non_interactive(options)
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        sys.stderr.write(
            "error: interactive setup requires a TTY; pass --config <path>, "
            "--taxonomy/--statements, or chain options with --yes or --dry-run\n"
        )
        return EXIT_USAGE_ERROR
    if options.yes:
        sys.stderr.write(
            "error: --yes requires --config <path>, --taxonomy/--statements, "
            "or explicit chain options\n"
        )
        return EXIT_USAGE_ERROR
    return _run_tui_interactive(options)


def _run_non_interactive(options: _InitCliOptions) -> int:
    try:
        spec = _build_spec_from_options(options)
        opts = ProvisionOptions(
            accepted_licenses=options.accepted_licenses,
            reuse_existing=options.reuse_existing,
            dry_run=options.dry_run,
            write_config=True if options.write_config else (not options.dry_run),
            compose_file=options.compose_file,
            on_event=None if options.json_output else _print_event,
        )
        outcome = provision_chain(spec, options=opts)
        emit_outcome(outcome, json_output=options.json_output)
    except ProvisioningInterruptedError as error:
        print_partial_state(error)
        return EXIT_CANCELLED if error.interrupted else 1
    except (OSError, SetupError, ValueError) as error:
        sys.stderr.write(f"error: {error}\n")
        return 1
    return 0


def _run_tui_interactive(options: _InitCliOptions) -> int:
    try:
        initial = _build_spec_from_options(options) if options.overrides.has_any else None
    except (OSError, SetupError, ValueError) as error:
        sys.stderr.write(f"error: {error}\n")
        return 1

    try:
        # Lazy import keeps textual out of sys.modules on non-TUI code paths (#111).
        from discovery_net.setup.tui import TuiLaunchConfig, run_tui_wizard
    except ImportError as error:
        if not _is_missing_textual(error):
            raise
        sys.stderr.write(
            "error: interactive TUI requires the 'tui' extra; "
            "install with: pip install 'discovery-net[tui]'\n"
        )
        return EXIT_USAGE_ERROR

    env = probe_environment(
        packs_dir=initial.seeding.packs_dir if initial is not None else None,
        compose_file=options.compose_file,
        rpc_port=initial.backend.rpc_port if initial is not None else _DEFAULT_RPC_PORT,
        inspector_port=(
            initial.inspector.listen_port if initial is not None else _DEFAULT_INSPECTOR_PORT
        ),
    )
    tui_result = run_tui_wizard(
        env,
        config=TuiLaunchConfig(
            initial_spec=initial, compose_file=options.compose_file or env.compose_file
        ),
    )
    return _finish_tui_outcome(tui_result)


def _is_missing_textual(error: ImportError) -> bool:
    if not isinstance(error, ModuleNotFoundError):
        return True
    return error.name is None or error.name == "textual" or error.name.startswith("textual.")


def _finish_tui_outcome(result: TuiOutcome) -> int:
    from discovery_net.setup.tui import (
        CancelledOutcome,
        CompletedOutcome,
        FailedOutcome,
        InterruptedOutcome,
    )

    match result:
        case CancelledOutcome():
            sys.stdout.write("Cancelled. No files were written.\n")
            return EXIT_CANCELLED
        case FailedOutcome(message=message):
            sys.stderr.write(f"error: {message}\n")
            return 1
        case InterruptedOutcome(error=error):
            print_partial_state(error)
            return EXIT_CANCELLED if error.interrupted else 1
        case CompletedOutcome(outcome=outcome, open_inspector=open_inspector):
            if open_inspector and outcome.chain is not None:
                # Lazy import keeps discovery_net.inspector unloaded on non-inspector paths.
                from discovery_net.entrypoints.inspector import serve_inspector

                serve_inspector(
                    ledger_path=outcome.chain.ledger_path,
                    cometbft_rpc_url=outcome.chain.rpc_url,
                    listen_host=outcome.spec.inspector.listen_host,
                    listen_port=outcome.spec.inspector.listen_port,
                )
            return 0
        case unreachable:
            assert_never(unreachable)


def _build_spec_from_options(options: _InitCliOptions) -> ChainSetupSpec:
    ov = options.overrides
    if ov.config is not None:
        spec = load_setup_spec(ov.config)
    else:
        chain_id = ov.chain_id if ov.chain_id is not None else "discovery-local-1"
        moniker = ov.moniker if ov.moniker is not None else "node-a"
        raw_dir = ov.data_dir if ov.data_dir is not None else Path.cwd() / "run" / chain_id
        spec = ChainSetupSpec(chain_id=chain_id, moniker=moniker, data_dir=raw_dir.resolve())
    backend = (
        DockerLocalnetBackend(rpc_port=ov.rpc_port) if ov.rpc_port is not None else spec.backend
    )
    insp_host = ov.inspector_host if ov.inspector_host is not None else spec.inspector.listen_host
    insp_port = ov.inspector_port if ov.inspector_port is not None else spec.inspector.listen_port
    return ChainSetupSpec(
        schema_version=1,
        chain_id=ov.chain_id if ov.chain_id is not None else spec.chain_id,
        moniker=ov.moniker if ov.moniker is not None else spec.moniker,
        data_dir=(ov.data_dir if ov.data_dir is not None else spec.data_dir).resolve(),
        backend=backend,
        seeding=_override_seeding(spec, ov),
        inspector=InspectorSpec(listen_host=insp_host, listen_port=insp_port),
    )


def _override_seeding(spec: ChainSetupSpec, ov: _InitSpecOverrides) -> SeedingSpec:
    packs_dir = ov.packs_dir.resolve() if ov.packs_dir is not None else spec.seeding.packs_dir
    if ov.taxonomy is not None or ov.statements is not None:
        base_tax, base_stmt = intent_to_cli_flags(spec.seeding.intent)
        intent = intent_from_cli(
            taxonomy=ov.taxonomy if ov.taxonomy is not None else base_tax,
            statements=ov.statements if ov.statements is not None else base_stmt,
        )
    else:
        intent = spec.seeding.intent
    key_policy, private_key_path = _resolve_key_override(spec, ov)
    return SeedingSpec(
        packs_dir=packs_dir,
        intent=intent,
        key_policy=key_policy,
        private_key_path=private_key_path,
    )


def _resolve_key_override(
    spec: ChainSetupSpec, ov: _InitSpecOverrides
) -> tuple[KeyPolicy, Path | None]:
    if ov.key_policy is not None:
        policy = KeyPolicy(ov.key_policy)
        if ov.private_key is not None:
            return policy, ov.private_key.resolve()
        key_path = spec.seeding.private_key_path if policy is KeyPolicy.EXISTING else None
        return policy, key_path
    if ov.private_key is not None:
        return KeyPolicy.EXISTING, ov.private_key.resolve()
    return spec.seeding.key_policy, spec.seeding.private_key_path


def _print_event(event: ProvisionEvent) -> None:
    sys.stdout.write(f"  {event.message}\n")
    sys.stdout.flush()


def emit_outcome(outcome: ProvisionOutcome, *, json_output: bool) -> None:
    """Render a dry-run or live chain-ready summary card (or machine-readable JSON)."""
    if json_output:
        payload = {
            "dry_run": outcome.dry_run,
            "chain_id": outcome.spec.chain_id,
            "moniker": outcome.spec.moniker,
            "data_dir": str(outcome.spec.data_dir),
            "config_path": str(outcome.config_path) if outcome.config_path is not None else None,
            "rpc_url": outcome.chain.rpc_url if outcome.chain is not None else None,
            "ledger_path": str(outcome.chain.ledger_path) if outcome.chain is not None else None,
            "packs": list(outcome.seeded_packs),
            "licenses": list(outcome.seed_licenses),
            "nodes_to_submit": outcome.nodes_to_submit,
            "edges_to_submit": outcome.edges_to_submit,
            "skipped_nodes": outcome.skipped_nodes,
            "skipped_edges": outcome.skipped_edges,
            "transactions_committed": outcome.transactions_committed,
        }
        sys.stdout.write(f"{json.dumps(payload)}\n")
        return

    if outcome.dry_run:
        title, body = "Dry-run summary", _format_dry_run_body(outcome)
    else:
        if outcome.chain is None:
            raise SetupError("live provisioning completed without chain coordinates")
        title, body = "Chain ready + Next steps", _format_chain_ready_body(outcome, outcome.chain)
    sys.stdout.write(f"\n=== {title} ===\n{body}\n")


def print_partial_state(error: ProvisioningInterruptedError) -> None:
    """Display exact teardown and resume commands after mid-execution interruption or failure."""
    state = error.state
    lines = [
        str(error),
        f"Data dir:       {state.data_dir}",
        f"Containers up:  {'yes' if state.containers_started else 'no'}",
    ]
    stop_cmd = state.stop_command or (state.chain.stop_command if state.chain is not None else None)
    if stop_cmd:
        lines.append(f"Stop stack:     {shlex.join(stop_cmd)}")
    if state.config_path is not None and state.spec is not None:
        resume = format_replay_command(
            state.spec,
            config_path=state.config_path,
            required_licenses=state.accepted_licenses,
            reuse_existing=True,
        )
        lines.append(f"Resume setup:   {resume}")
    if state.chain is not None:
        resume_seed = format_seed_resume_command(
            pack_ids=state.pack_ids,
            rpc_url=state.chain.rpc_url,
            ledger_path=state.chain.ledger_path,
            required_licenses=state.accepted_licenses,
        )
        lines.append(f"Resume seeding: {resume_seed}")
    sys.stderr.write("\n=== Partial state ===\n" + "\n".join(lines) + "\n")


def _format_dry_run_body(outcome: ProvisionOutcome) -> str:
    spec = outcome.spec
    config_line = str(outcome.config_path) if outcome.config_path is not None else "not written"
    packs_line = ", ".join(outcome.seeded_packs) if outcome.seeded_packs else "empty graph"
    lines = [
        f"Chain ID:     {spec.chain_id}",
        f"Moniker:      {spec.moniker}",
        f"Data dir:     {spec.data_dir}",
        f"Config file:  {config_line}",
        f"Seed packs:   {packs_line}",
        f"Seed delta:   +{outcome.nodes_to_submit:,} nodes, +{outcome.edges_to_submit:,} edges "
        f"(skipped {outcome.skipped_nodes:,} nodes, {outcome.skipped_edges:,} edges)",
    ]
    if outcome.config_path is not None:
        non_cc0 = [lic for lic in outcome.seed_licenses if lic != PUBLIC_DOMAIN_LICENSE]
        replay = format_replay_command(
            spec, config_path=outcome.config_path, required_licenses=non_cc0
        )
        lines.extend(("", "Replay command:", f"  {replay}"))
    return "\n".join(lines)


def _format_chain_ready_body(outcome: ProvisionOutcome, chain: ProvisionedChain) -> str:
    lines = [
        f"Chain ID:       {chain.chain_id}",
        f"RPC URL:        {chain.rpc_url}",
        f"Data dir:       {chain.data_dir}",
        f"Ledger path:    {chain.ledger_path}",
        f"Compose env:    {chain.env_file}",
    ]
    if outcome.config_path is not None:
        lines.append(f"Config file:    {outcome.config_path}")
    if outcome.seeded_packs:
        lines.append(
            f"Seeded packs:   {', '.join(outcome.seeded_packs)} "
            f"({outcome.transactions_committed} tx committed)"
        )
    lines.extend(_next_step_lines(outcome, chain))
    return "\n".join(lines)


def _next_step_lines(outcome: ProvisionOutcome, chain: ProvisionedChain) -> list[str]:
    insp = outcome.spec.inspector
    ledger = shlex.quote(str(chain.ledger_path))
    query_cmd = f"discovery-net query --ledger-path {ledger} contributions"
    gql_cmd = (
        f"discovery-net graphql --ledger-path {ledger} '{{ contributions(last: 10) {{ title }} }}'"
    )
    insp_cmd = (
        f"discovery-inspector --ledger-path {ledger} "
        f"--cometbft-rpc-url {shlex.quote(chain.rpc_url)} "
        f"--listen-host {shlex.quote(insp.listen_host)} --listen-port {insp.listen_port}"
    )
    lines = ["", "Next steps:"]
    if chain.stop_command:
        lines.append(f"  Stop node:  {shlex.join(chain.stop_command)}")
    lines.extend((f"  Query:      {query_cmd}", f"  GraphQL:    {gql_cmd}"))
    lines.append(f"  Inspector:  {insp_cmd}")
    if outcome.has_lean_packs:
        lines.append(f"  Verify:     discovery-net verify --ledger-path {ledger} <artifact_ref>")
    return lines
