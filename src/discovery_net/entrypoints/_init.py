"""CLI wiring for ``discovery-net init`` (Textual split-pane TUI + intent CLI flags).

Keeps ``WizardCancelled`` (exit 130), non-TTY usage errors (exit 2), partial
failure recovery cards, lazy Textual TUI loading, and post-card ``InspectorServer``
handoff isolated from ``entrypoints/cli.py``.
"""

from __future__ import annotations

import argparse
import os
import signal
import sys
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from pydantic import ValidationError

from discovery_net.entrypoints._init_output import (
    emit_outcome,
    maybe_prompt_inspector,
    offer_interactive_teardown,
    print_partial_state,
    serve_demo_inspector,
    serve_live_inspector,
)
from discovery_net.seeding import discover_seed_catalog
from discovery_net.setup.intent import (
    TAXONOMY_OPTIONS,
    SeedIntent,
    intent_from_cli,
    resolve_seed_intent,
)
from discovery_net.setup.interfaces import (
    Prompter,
    ProvisioningInterruptedError,
    WizardCancelled,
)
from discovery_net.setup.preflight import (
    EnvironmentReport,
    discover_packs_dir,
    probe_environment,
)
from discovery_net.setup.prompter_plain import PlainStdinPrompter
from discovery_net.setup.runner import ProvisionOptions, provision_chain
from discovery_net.setup.spec import (
    ChainSetupSpec,
    DockerLocalnetBackend,
    InspectorSpec,
    KeyPolicy,
    SeedingSpec,
    load_setup_spec,
)
from discovery_net.setup.wizard import WizardAction, WizardResult, run_wizard

EXIT_USAGE_ERROR: Final[int] = 2
EXIT_CANCELLED: Final[int] = 130
_TAXONOMY_CLI_CHOICES: Final[tuple[str, ...]] = tuple(opt.cli_value for opt in TAXONOMY_OPTIONS)
_STATEMENTS_CLI_CHOICES: Final[tuple[str, ...]] = ("none", "fc", "fc+sa", "fc+arxiv", "all")


@dataclass(frozen=True, slots=True, kw_only=True)
class _PlainLaunch:
    prompter: Prompter
    wizard_result: WizardResult
    arguments: argparse.Namespace
    env: EnvironmentReport


def add_init_command(
    commands: argparse._SubParsersAction[argparse.ArgumentParser],
) -> None:
    """Register the ``discovery-net init`` subcommand parser."""
    init = commands.add_parser(
        "init",
        help="interactively configure and bootstrap a local Discovery Net chain",
        description=(
            "Full-screen split-pane setup wizard (or scripted intent CLI) for a local "
            "Docker Compose Discovery Net chain, opt-in math seeding, and Web Inspector."
        ),
    )
    _add_source_and_backend_args(init)
    _add_seeding_and_runtime_args(init)


def _add_source_and_backend_args(init: argparse.ArgumentParser) -> None:
    init.add_argument("--config", type=Path, help="load chain setup from .json (or .toml) file")
    init.add_argument("--preset", choices=("quickstart",), help="named preset (quickstart)")
    init.add_argument("--chain-id", help="chain ID (<= 50 chars)")
    init.add_argument("--moniker", help="validator node moniker")
    init.add_argument("--data-dir", type=Path, help="directory for chain state and config")
    init.add_argument("--compose-file", type=Path, help="override path to localnet/compose.yaml")
    init.add_argument("--image", help="Docker image tag for Discovery Net node containers")
    init.add_argument("--p2p-network", help="Docker P2P network name")
    init.add_argument("--rpc-port", type=int, help="host TCP port for CometBFT RPC")
    egress = init.add_mutually_exclusive_group()
    egress.add_argument("--egress", dest="egress", action="store_true", default=None)
    egress.add_argument("--no-egress", dest="egress", action="store_false")


def _add_seeding_and_runtime_args(init: argparse.ArgumentParser) -> None:
    init.add_argument("--packs-dir", type=Path, help="directory containing seed pack folders")
    init.add_argument(
        "--taxonomy",
        choices=_TAXONOMY_CLI_CHOICES,
        help="mathematical subject organization to seed",
    )
    init.add_argument(
        "--statements",
        choices=_STATEMENTS_CLI_CHOICES,
        help="formal statement subsets to seed (auto-links with MSC2020)",
    )
    init.add_argument(
        "--pack",
        "--seed",
        dest="seed_packs",
        action="append",
        default=None,
        metavar="PACK_ID",
        help="advanced override: explicit seed pack ID(s)",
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
    init.add_argument("--plain", action="store_true", help="use minimal plain stdin/stdout prompts")
    init.add_argument("--no-inspector", action="store_true", help="disable Web Inspector in spec")
    init.add_argument("--inspector-host", help="Web Inspector listen host (default: 127.0.0.1)")
    init.add_argument(
        "--inspector-port", type=int, help="Web Inspector listen port (default: 8765)"
    )
    init.add_argument("--serve-inspector", action="store_true", help="serve Inspector after setup")
    init.add_argument("--json", dest="json_output", action="store_true", help="emit JSON summary")


def _has_cli_inputs(arguments: argparse.Namespace) -> bool:
    return any(
        val is not None
        for val in (
            arguments.config,
            arguments.preset,
            arguments.taxonomy,
            arguments.statements,
            arguments.seed_packs,
        )
    )


def run_init(arguments: argparse.Namespace) -> int:
    """Execute ``discovery-net init`` and return its process exit code."""
    is_tty = bool(sys.stdin.isatty() and sys.stdout.isatty())
    has_inputs = _has_cli_inputs(arguments)
    if not is_tty:
        if has_inputs and (arguments.yes or arguments.dry_run):
            return _run_non_interactive(arguments)
        sys.stderr.write(
            "error: interactive setup requires a TTY; pass --config <path>, --preset quickstart, "
            "--taxonomy/--statements, or --pack with --yes or --dry-run\n"
        )
        return EXIT_USAGE_ERROR

    if arguments.yes or (arguments.dry_run and has_inputs):
        if not has_inputs:
            sys.stderr.write(
                "error: --yes requires --config <path>, --preset quickstart, "
                "--taxonomy/--statements, or --pack\n"
            )
            return EXIT_USAGE_ERROR
        return _run_non_interactive(arguments)

    use_plain = bool(arguments.plain) or os.environ.get("TERM", "").lower() == "dumb"
    return _run_plain_interactive(arguments) if use_plain else _run_tui_interactive(arguments)


def _run_non_interactive(arguments: argparse.Namespace) -> int:
    try:
        spec = _build_spec_from_args(arguments)
        opts = ProvisionOptions(
            accepted_licenses=frozenset(arguments.accepted_licenses),
            reuse_existing=bool(arguments.reuse_existing),
            dry_run=bool(arguments.dry_run),
            write_config=True if arguments.write_config else (not arguments.dry_run),
            compose_file=arguments.compose_file,
            on_progress=None if arguments.json_output else _print_progress,
        )
        outcome = provision_chain(spec, options=opts)
    except ProvisioningInterruptedError as error:
        print_partial_state(error, prompter=None)
        return EXIT_CANCELLED if error.interrupted else 1
    except (
        FileExistsError,
        FileNotFoundError,
        OSError,
        RuntimeError,
        ValidationError,
        ValueError,
    ) as error:
        sys.stderr.write(f"error: {error}\n")
        return 1

    emit_outcome(outcome, json_output=bool(arguments.json_output), prompter=None)
    if not outcome.dry_run and outcome.chain is not None and arguments.serve_inspector:
        serve_live_inspector(outcome.chain, outcome.spec.inspector)
    return 0


def _run_tui_interactive(arguments: argparse.Namespace) -> int:
    # Lazy import keeps textual out of sys.modules on non-TUI code paths (#111).
    from discovery_net.setup.tui import TuiLaunchConfig, run_tui_wizard

    env = probe_environment(
        packs_dir=arguments.packs_dir,
        compose_file=arguments.compose_file,
        rpc_port=arguments.rpc_port or 26657,
        inspector_port=arguments.inspector_port or 8765,
    )
    initial = _build_spec_from_args(arguments) if _has_cli_inputs(arguments) else None
    tui_result = run_tui_wizard(
        env,
        config=TuiLaunchConfig(
            initial_spec=initial, compose_file=arguments.compose_file or env.compose_file
        ),
    )
    if tui_result.cancelled:
        sys.stdout.write("Cancelled. No files were written.\n")
        return EXIT_CANCELLED
    if tui_result.demo_inspector:
        serve_demo_inspector(
            host=arguments.inspector_host or "127.0.0.1", port=arguments.inspector_port or 8765
        )
        return 0
    if tui_result.interrupted_error is not None:
        print_partial_state(tui_result.interrupted_error, prompter=None)
        return EXIT_CANCELLED if tui_result.interrupted_error.interrupted else 1
    if (
        tui_result.open_inspector
        and tui_result.outcome is not None
        and tui_result.outcome.chain is not None
    ):
        serve_live_inspector(tui_result.outcome.chain, tui_result.outcome.spec.inspector)
    return 0


def _run_plain_interactive(arguments: argparse.Namespace) -> int:
    prompter = PlainStdinPrompter()
    env = probe_environment(
        packs_dir=arguments.packs_dir,
        compose_file=arguments.compose_file,
        rpc_port=arguments.rpc_port or 26657,
        inspector_port=arguments.inspector_port or 8765,
    )
    try:
        initial = _build_spec_from_args(arguments) if _has_cli_inputs(arguments) else None
        wizard_result = run_wizard(prompter, env, initial_spec=initial)
    except WizardCancelled:
        sys.stdout.write("Cancelled. No files were written.\n")
        return EXIT_CANCELLED
    except (OSError, ValidationError, ValueError) as error:
        sys.stderr.write(f"error: {error}\n")
        return 1

    if wizard_result.action is WizardAction.DEMO_INSPECTOR:
        serve_demo_inspector(
            host=arguments.inspector_host or "127.0.0.1",
            port=arguments.inspector_port or 8765,
        )
        return 0

    return _execute_plain_result(
        _PlainLaunch(
            prompter=prompter,
            wizard_result=wizard_result,
            arguments=arguments,
            env=env,
        )
    )


def _execute_plain_result(launch: _PlainLaunch) -> int:
    assert launch.wizard_result.spec is not None
    effective_dry_run = (
        bool(launch.arguments.dry_run) or launch.wizard_result.action is WizardAction.DRY_RUN
    )
    opts = ProvisionOptions(
        accepted_licenses=(
            launch.wizard_result.accepted_licenses | frozenset(launch.arguments.accepted_licenses)
        ),
        reuse_existing=launch.wizard_result.reuse_existing or bool(launch.arguments.reuse_existing),
        dry_run=effective_dry_run,
        write_config=launch.wizard_result.write_config or bool(launch.arguments.write_config),
        compose_file=launch.arguments.compose_file or launch.env.compose_file,
        on_progress=_print_progress,
    )
    prev_handler = _save_sigint_handler()
    try:
        outcome = provision_chain(launch.wizard_result.spec, options=opts, env=launch.env)
    except ProvisioningInterruptedError as error:
        _restore_sigint_handler(prev_handler)
        print_partial_state(error, prompter=launch.prompter)
        offer_interactive_teardown(launch.prompter, error.state)
        return EXIT_CANCELLED if error.interrupted else 1
    except (FileExistsError, FileNotFoundError, OSError, RuntimeError, ValueError) as error:
        _restore_sigint_handler(prev_handler)
        sys.stderr.write(f"error: {error}\n")
        return 1

    emit_outcome(outcome, json_output=bool(launch.arguments.json_output), prompter=launch.prompter)
    _restore_sigint_handler(prev_handler)
    if not outcome.dry_run and outcome.chain is not None:
        maybe_prompt_inspector(
            prompter=launch.prompter,
            chain=outcome.chain,
            inspector=outcome.spec.inspector,
            force_serve=bool(launch.arguments.serve_inspector),
        )
    return 0


def _build_spec_from_args(arguments: argparse.Namespace) -> ChainSetupSpec:
    if arguments.config is not None:
        spec = load_setup_spec(arguments.config)
    else:
        chain_id = arguments.chain_id or "discovery-local-1"
        data_dir = (arguments.data_dir or (Path.cwd() / "run" / chain_id)).resolve()
        spec = ChainSetupSpec(
            chain_id=chain_id,
            moniker=arguments.moniker or "node-a",
            data_dir=data_dir,
        )
    return ChainSetupSpec(
        schema_version=1,
        chain_id=arguments.chain_id if arguments.chain_id is not None else spec.chain_id,
        moniker=arguments.moniker if arguments.moniker is not None else spec.moniker,
        data_dir=(
            arguments.data_dir.resolve()
            if arguments.data_dir is not None
            else spec.data_dir.resolve()
        ),
        backend=_override_backend(spec, arguments),
        seeding=_override_seeding(spec, arguments),
        inspector=_override_inspector(spec, arguments),
    )


def _override_backend(spec: ChainSetupSpec, arguments: argparse.Namespace) -> DockerLocalnetBackend:
    updates: dict[str, object] = {}
    if arguments.image is not None:
        updates["image"] = arguments.image
    if arguments.p2p_network is not None:
        updates["p2p_network"] = arguments.p2p_network
    if arguments.rpc_port is not None:
        updates["rpc_port"] = arguments.rpc_port
    if arguments.egress is not None:
        updates["egress"] = arguments.egress
    return spec.backend.model_copy(update=updates) if updates else spec.backend


def _override_seeding(spec: ChainSetupSpec, arguments: argparse.Namespace) -> SeedingSpec:
    packs_dir = (
        arguments.packs_dir.resolve() if arguments.packs_dir is not None else spec.seeding.packs_dir
    )
    intent = spec.seeding.intent
    pack_ids = spec.seeding.pack_ids
    if arguments.seed_packs is not None:
        intent = None
        pack_ids = tuple(arguments.seed_packs)
    elif arguments.taxonomy is not None or arguments.statements is not None:
        intent = intent_from_cli(taxonomy=arguments.taxonomy, statements=arguments.statements)
        packs_dir, pack_ids = _resolve_cli_intent_packs(intent, packs_dir)
    key_policy, private_key_path = _resolve_key_override(spec, arguments)
    return SeedingSpec(
        packs_dir=packs_dir,
        intent=intent,
        pack_ids=pack_ids,
        key_policy=key_policy,
        private_key_path=private_key_path,
    )


def _resolve_cli_intent_packs(
    intent: SeedIntent, packs_dir: Path | None
) -> tuple[Path | None, tuple[str, ...]]:
    if intent.taxonomy == "none" and not intent.include_formal_conjectures:
        return packs_dir, ()
    catalog_root = packs_dir if packs_dir is not None else discover_packs_dir()
    if catalog_root is None:
        raise FileNotFoundError(
            "seed packs directory not found; pass --packs-dir or run from a repository checkout"
        )
    plan = resolve_seed_intent(intent, discover_seed_catalog(catalog_root))
    if plan.missing_or_broken:
        raise FileNotFoundError(
            "requested seed pack(s) are unavailable:\n- " + "\n- ".join(plan.missing_or_broken)
        )
    return catalog_root, plan.pack_ids


def _resolve_key_override(
    spec: ChainSetupSpec, arguments: argparse.Namespace
) -> tuple[KeyPolicy, Path | None]:
    if arguments.private_key is not None:
        return KeyPolicy.EXISTING, arguments.private_key.resolve()
    if arguments.key_policy is not None:
        policy = KeyPolicy(arguments.key_policy)
        key_path = spec.seeding.private_key_path if policy is KeyPolicy.EXISTING else None
        return policy, key_path
    return spec.seeding.key_policy, spec.seeding.private_key_path


def _override_inspector(spec: ChainSetupSpec, arguments: argparse.Namespace) -> InspectorSpec:
    return InspectorSpec(
        enabled=False if arguments.no_inspector else spec.inspector.enabled,
        listen_host=(
            arguments.inspector_host
            if arguments.inspector_host is not None
            else spec.inspector.listen_host
        ),
        listen_port=(
            arguments.inspector_port
            if arguments.inspector_port is not None
            else spec.inspector.listen_port
        ),
        open_browser=spec.inspector.open_browser,
    )


def _save_sigint_handler() -> object:
    if threading.current_thread() is not threading.main_thread():
        return None
    return signal.getsignal(signal.SIGINT)


# lint-reason: signal handler opaque stdlib type boundary
def _restore_sigint_handler(previous: object) -> None:
    if threading.current_thread() is not threading.main_thread() or previous is None:
        return
    if callable(previous) or isinstance(previous, int):
        signal.signal(signal.SIGINT, previous)


def _print_progress(message: str) -> None:
    sys.stdout.write(f"  {message}\n")
    sys.stdout.flush()
