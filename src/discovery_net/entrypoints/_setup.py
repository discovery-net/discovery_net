"""Guide an operator through offline peer formation.

The menu collects one confirmed action at a time. The same formation functions
as the noninteractive CLI own the keys, public descriptors and trusted genesis.
"""

from collections.abc import Callable
from functools import partial
from pathlib import Path

from discovery_net.entrypoints import _setup_ui as ui
from discovery_net.entrypoints._formation import create_chain, initialize_peer, install_genesis
from discovery_net.node.runtime import GenesisTrustAnchor

_VALIDATOR_HOME = "run/validator"


def run_setup(*, binary: Path) -> int:
    """Run the offline menu until the operator exits or interrupts a prompt."""
    actions: dict[str, Callable[[], None]] = {
        "Create a node": partial(_node, binary),
        "Create a chain": partial(_chain, binary),
        "Install genesis": _install,
    }
    ui.intro()
    try:
        while (selected := ui.select("What would you like to do?", *actions, "Exit")) != "Exit":
            actions[selected]()
        print("└  Setup complete.")
        return 0
    except (EOFError, KeyboardInterrupt):
        print("└  Setup interrupted.")
        return 130


def _node(binary: Path) -> None:
    role = ui.select("Node role", "Genesis validator", "Follower")
    validator = role == "Genesis validator"
    home = ui.path("New node home", _VALIDATOR_HOME if validator else "run/follower")
    ui.note(role, str(home), "This creates private keys and an empty local ledger.")
    if ui.select("Initialize this node?", "Create node", "Back") == "Back":
        return
    node_id = initialize_peer(home, validator=validator, binary=binary)
    next_step = (
        f"Public validator file  {home / 'validator.json'}"
        if validator
        else "Install the trusted genesis before starting this follower."
    )
    ui.note("Node created", f"Node ID  {node_id}", next_step, "Keep the rest of the home private.")


def _chain(binary: Path) -> None:
    ui.note("Genesis validators", "Each founding validator supplies its public validator.json.")
    chain_id = ui.field("Chain ID")
    validators = [ui.path("Public validator file", f"{_VALIDATOR_HOME}/validator.json")]
    while ui.select("Validator set", "Continue", "Add another validator") != "Continue":
        validators.append(ui.path("Public validator file"))
    path = ui.path("New genesis file", "genesis.json")
    ui.note(f"Chain  {chain_id}", *(str(v) for v in validators), f"Output  {path}")
    if ui.select("Write genesis?", "Create chain", "Back") == "Back":
        return
    trust = create_chain(path, chain_id=chain_id, validators=tuple(validators), binary=binary)
    ui.note(
        "Chain created",
        f"Genesis  {path}",
        f"Chain ID  {chain_id}",
        "SHA-256",
        trust.expected_sha256,
    )
    if ui.select("Install this genesis on a local node?", "Install now", "Later") == "Install now":
        _bind(path, trust)


def _install() -> None:
    ui.note("Trusted genesis", "Get the chain ID and SHA-256 independently from the operator.")
    path = ui.path("Genesis file", "genesis.json")
    trust = GenesisTrustAnchor(
        expected_chain_id=ui.field("Trusted chain ID"), expected_sha256=ui.field("Trusted SHA-256")
    )
    _bind(path, trust)


def _bind(path: Path, trust: GenesisTrustAnchor) -> None:
    home = ui.path("Initialized node home", _VALIDATOR_HOME)
    ui.note(
        "Install genesis",
        f"Node  {home}",
        f"Chain  {trust.expected_chain_id}",
        str(path),
        trust.expected_sha256,
    )
    if ui.select("Bind this node to the chain?", "Install genesis", "Back") == "Back":
        return
    install_genesis(home, genesis=path, trust=trust)
    ui.note(
        "Genesis installed",
        f"{home} is ready to start on {trust.expected_chain_id}.",
        "Run discovery-net start with this home. Supply --peer to connect to another node.",
    )
