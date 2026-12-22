"""Card formatting, partial-state recovery, and lazy Inspector launch for ``discovery-net init``."""

from __future__ import annotations

import json
import shlex
import shutil
import sys
from contextlib import suppress
from typing import Final

from discovery_net.setup.docker_localnet import compose_down_command, run_compose_down
from discovery_net.setup.interfaces import (
    PartialProvisionState,
    Prompter,
    ProvisionedChain,
    ProvisioningInterruptedError,
    WizardCancelled,
)
from discovery_net.setup.runner import ProvisionOutcome
from discovery_net.setup.spec import (
    InspectorSpec,
    format_replay_command,
    format_seed_resume_command,
)

_PUBLIC_DOMAIN_LICENSE: Final[str] = "CC0-1.0"


def emit_outcome(
    outcome: ProvisionOutcome,
    *,
    json_output: bool,
    prompter: Prompter | None,
) -> None:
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

    title = "Dry-run summary" if outcome.dry_run else "Chain ready + Next steps"
    body = _format_dry_run_body(outcome) if outcome.dry_run else _format_chain_ready_body(outcome)
    if prompter is not None:
        prompter.note(title, body)
    else:
        sys.stdout.write(f"\n=== {title} ===\n{body}\n")


def print_partial_state(
    error: ProvisioningInterruptedError,
    *,
    prompter: Prompter | None,
) -> None:
    """Display exact teardown and resume commands after mid-execution interruption or failure."""
    body = _format_partial_state_body(error)
    if prompter is not None:
        prompter.note("Partial state (nothing auto-deleted)", body)
    else:
        sys.stderr.write(f"\n=== Partial state ===\n{body}\n")


def offer_interactive_teardown(prompter: Prompter, state: PartialProvisionState) -> None:
    """Offer confirmed ``docker compose down -v`` before any optional directory removal."""
    if not state.containers_started or state.env_file is None or state.compose_file is None:
        return
    try:
        stop = prompter.confirm(
            "Stop started Docker containers now (docker compose down -v)?", default=False
        )
    except WizardCancelled:
        return
    if not stop:
        return
    run_compose_down(state.env_file, state.compose_file, remove_volumes=True)
    try:
        remove_dir = prompter.confirm(
            f"Containers stopped. Remove partial data directory {state.data_dir}?",
            default=False,
        )
    except WizardCancelled:
        return
    if remove_dir and state.data_dir.is_dir():
        shutil.rmtree(state.data_dir)


def maybe_prompt_inspector(
    *,
    prompter: Prompter,
    chain: ProvisionedChain,
    inspector: InspectorSpec,
    force_serve: bool,
) -> None:
    """Prompt interactively to launch the foreground Web Inspector after the Ready card."""
    if not force_serve and not inspector.enabled:
        return
    url = f"http://{inspector.listen_host}:{inspector.listen_port}"
    should_serve = force_serve
    if not should_serve:
        try:
            should_serve = prompter.confirm(
                f"Launch Inspector now at {url}? "
                "(blocks terminal; Ctrl-C stops Inspector only, node keeps running)",
                default=True,
            )
        except WizardCancelled:
            return
    if should_serve:
        serve_live_inspector(chain, inspector)


def serve_live_inspector(chain: ProvisionedChain, inspector: InspectorSpec) -> None:
    """Start the foreground ``InspectorServer`` against a provisioned node (lazy import)."""
    from discovery_net.inspector import (
        CometBFTObservationSource,
        InspectorService,
        SQLiteArtifactLedgerReader,
    )
    from discovery_net.inspector.server import InspectorServer

    service = InspectorService(
        node_source=CometBFTObservationSource(url=chain.rpc_url),
        ledger_reader=SQLiteArtifactLedgerReader(path=chain.ledger_path),
    )
    with InspectorServer(
        service=service,
        listen_host=inspector.listen_host,
        listen_port=inspector.listen_port,
    ) as server:
        sys.stdout.write(
            f"Discovery Net inspector listening at "
            f"http://{server.listen_host}:{server.listen_port} (Ctrl-C to stop)\n"
        )
        sys.stdout.flush()
        with suppress(KeyboardInterrupt):
            server.serve_forever()


def serve_demo_inspector(*, host: str, port: int) -> None:
    """Start the foreground ``InspectorServer`` with deterministic ``--demo`` data."""
    from discovery_net.inspector.seed import seeded_inspector_service
    from discovery_net.inspector.server import InspectorServer

    with InspectorServer(
        service=seeded_inspector_service(),
        listen_host=host,
        listen_port=port,
    ) as server:
        sys.stdout.write(
            f"Discovery Net demo inspector listening at "
            f"http://{server.listen_host}:{server.listen_port} (Ctrl-C to stop)\n"
        )
        sys.stdout.flush()
        with suppress(KeyboardInterrupt):
            server.serve_forever()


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
        non_cc0 = [lic for lic in outcome.seed_licenses if lic != _PUBLIC_DOMAIN_LICENSE]
        replay = format_replay_command(
            spec,
            config_path=outcome.config_path,
            required_licenses=non_cc0,
            reuse_existing=False,
        )
        lines.extend(("", "Replay command:", f"  {replay}"))
    return "\n".join(lines)


def _format_chain_ready_body(outcome: ProvisionOutcome) -> str:
    assert outcome.chain is not None
    chain = outcome.chain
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
    down_cmd = shlex.join(compose_down_command(chain.env_file, chain.compose_file))
    ledger = shlex.quote(str(chain.ledger_path))
    query_cmd = f"discovery-net query --ledger-path {ledger} contributions"
    gql_cmd = (
        f"discovery-net graphql --ledger-path {ledger} '{{ contributions(last: 10) {{ title }} }}'"
    )
    insp_cmd = shlex.join(
        [
            "discovery-inspector",
            "--ledger-path",
            str(chain.ledger_path),
            "--cometbft-rpc-url",
            chain.rpc_url,
            "--listen-host",
            insp.listen_host,
            "--listen-port",
            str(insp.listen_port),
        ]
    )
    lines = [
        "",
        "Next steps:",
        f"  Stop node:  {down_cmd}",
        f"  Query:      {query_cmd}",
        f"  GraphQL:    {gql_cmd}",
        f"  Inspector:  {insp_cmd}",
    ]
    if outcome.has_lean_packs:
        lines.append(f"  Verify:     discovery-net verify --ledger-path {ledger} <artifact_ref>")
    return lines


def _format_partial_state_body(error: ProvisioningInterruptedError) -> str:
    state = error.state
    lines = [
        str(error),
        f"Data dir:       {state.data_dir}",
        f"Containers up:  {'yes' if state.containers_started else 'no'}",
    ]
    if state.env_file is not None and state.compose_file is not None:
        down_cmd = shlex.join(compose_down_command(state.env_file, state.compose_file))
        lines.append(f"Stop stack:     {down_cmd}")
    if state.config_path is not None:
        lines.append(f"Resume setup:   {_resume_init_command(state)}")
    if state.chain is not None:
        resume_seed = format_seed_resume_command(
            pack_ids=state.pack_ids,
            rpc_url=state.chain.rpc_url,
            ledger_path=state.chain.ledger_path,
            required_licenses=state.accepted_licenses,
        )
        lines.append(f"Resume seeding: {resume_seed}")
    return "\n".join(lines)


def _resume_init_command(state: PartialProvisionState) -> str:
    assert state.config_path is not None
    if state.spec is not None:
        return format_replay_command(
            state.spec,
            config_path=state.config_path,
            required_licenses=state.accepted_licenses,
            reuse_existing=True,
        )
    argv = ["discovery-net", "init", "--config", str(state.config_path), "--reuse-existing"]
    for lic in dict.fromkeys(state.accepted_licenses):
        if lic and lic != _PUBLIC_DOMAIN_LICENSE:
            argv.extend(("--accept-license", lic))
    argv.append("--yes")
    return shlex.join(argv)
