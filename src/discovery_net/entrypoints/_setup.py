"""Browse local nodes and chains and guide operators through offline formation.

The lists reflect files under the working directory's run/ tree. Formation
and trust checks use the same operations as the noninteractive CLI.
"""

import hashlib
from pathlib import Path

from discovery_net.entrypoints import _setup_ui as ui
from discovery_net.entrypoints._formation import (
    create_chain,
    initialize_peer,
    install_genesis,
    is_genesis_validator,
    local_validator,
    read_validator,
)
from discovery_net.entrypoints._peer import Peer
from discovery_net.node.runtime import GenesisTrustAnchor, GenesisValidator

_RUN = Path("run")
_CHAINS = _RUN / "chains"


def run_setup(*, binary: Path) -> int:
    """Run the offline menu until the operator exits or interrupts a prompt."""
    ui.header()
    try:
        _menu(binary)
    except (EOFError, KeyboardInterrupt):
        print("\n└  Setup interrupted.")
        return 130
    print("\n└  Setup complete.")
    return 0


def _menu(binary: Path) -> None:
    while True:
        match ui.navigate("", "My Nodes", "My Chains", "Exit"):
            case "My Nodes":
                _nodes_menu(binary)
            case "My Chains":
                _chains_menu(binary)
            case "Exit":
                return


def _nodes() -> dict[Path, Peer]:
    return {
        marker.parent: Peer.load(marker.parent)
        for marker in sorted(_RUN.glob("*/peer.json"))
        if not marker.parent.name.startswith(".") and not marker.parent.is_symlink()
    }


def _chains() -> list[Path]:
    return sorted(path for path in _CHAINS.glob("*.json") if path.is_file())


def _role(validator: bool) -> str:
    return "Validator" if validator else "Regular node"


def _node_label(home: Path, peer: Peer) -> str:
    if peer.trust is None:
        return f"{home.name}  ·  Unbound"
    return f"{home.name}  ·  {peer.trust.expected_chain_id}  ·  {_role(peer.validator)}"


def _nodes_menu(binary: Path) -> None:
    while True:
        nodes = _nodes()
        if not nodes:
            _create_node(binary)
            return
        entries = {_node_label(home, peer): (home, peer) for home, peer in nodes.items()}
        selected = ui.navigate("My Nodes", "Create a node", *entries, "Back")
        if selected == "Back":
            return
        if selected == "Create a node":
            _create_node(binary)
            continue
        home, peer = entries[selected]
        ui.note(selected, f"Home  {home}", f"Node ID  {peer.node_id}")
        if peer.trust is None and ui.navigate("Node actions", "Bind to a chain", "Back") != "Back":
            _choose_genesis(home)


def _create_node(binary: Path) -> None:
    used = {path.name for path in _RUN.glob("*")} | {_CHAINS.name}
    home = _RUN / ui.name("Node name", used)
    ui.note("New node", f"Home  {home}")
    if ui.navigate("Initialize this node?", "Create node", "Back") == "Back":
        return
    node_id = initialize_peer(home, binary=binary)
    ui.note("Node created", f"Home  {home}", f"Node ID  {node_id}")


def _bound_nodes(path: Path, nodes: dict[Path, Peer]) -> list[str]:
    """Match both the ID and exact genesis bytes for display only."""
    with path.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    return [
        home.name
        for home, peer in nodes.items()
        if peer.trust
        and peer.trust.expected_chain_id == path.stem
        and peer.trust.expected_sha256 == digest
    ]


def _chains_menu(binary: Path) -> None:
    while True:
        chains = _chains()
        if not chains:
            _create_chain(binary)
            return
        nodes = _nodes()
        entries = {}
        for path in chains:
            bound = _bound_nodes(path, nodes)
            count = f"{len(bound)} node" + ("" if len(bound) == 1 else "s")
            entries[f"{path.stem}  ·  {count}"] = (path, bound)
        selected = ui.navigate("My Chains", "Create a chain", *entries, "Back")
        if selected == "Back":
            return
        if selected == "Create a chain":
            _create_chain(binary)
            continue
        path, bound = entries[selected]
        details = [f"Genesis  {path}"]
        if bound:
            details.append("Local nodes  " + ", ".join(bound))
        ui.note(path.stem, *details)
        if ui.navigate("Chain actions", "Bind a node", "Back") != "Back":
            _choose_home(path, _trusted_genesis(path.stem))


def _unbound_nodes() -> dict[str, Path]:
    return {home.name: home for home, peer in _nodes().items() if peer.trust is None}


def _initial_validators() -> tuple[GenesisValidator, ...]:
    available = _unbound_nodes()
    validators = []
    while True:
        selected = ui.select(
            "Initial validator", *available, "Use a public validator file", "Back to menu"
        )
        if selected == "Back to menu":
            return ()
        if selected in available:
            validators.append(local_validator(available.pop(selected), name=selected))
        else:
            validators.append(read_validator(ui.path("Public validator file")))
        if ui.select("Validator set", "Continue", "Add another validator") == "Continue":
            return tuple(validators)


def _create_chain(binary: Path) -> None:
    chain_id = ui.name("Chain name (chain ID)", {path.stem for path in _chains()})
    path = _CHAINS / f"{chain_id}.json"
    validators = _initial_validators()
    if not validators:
        ui.header()
        return
    ui.note(f"Chain  {chain_id}", *(f"Validator  {v.name}" for v in validators), f"Output  {path}")
    if ui.navigate("Write genesis?", "Create chain", "Back") == "Back":
        return
    trust = create_chain(path, chain_id=chain_id, validators=validators, binary=binary)
    ui.note(
        "Chain created",
        f"Genesis  {path}",
        f"Chain ID  {chain_id}",
        "SHA-256",
        trust.expected_sha256,
    )
    if ui.select("Bind a local node to this chain?", "Bind now", "Later") == "Bind now":
        _choose_home(path, trust)


def _choose_home(path: Path, trust: GenesisTrustAnchor) -> None:
    homes = _unbound_nodes()
    selected = (
        ui.select("Unbound node", *homes, "Enter a node home", "Back to menu")
        if homes
        else "Enter a node home"
    )
    if selected == "Back to menu":
        ui.header()
        return
    home = homes[selected] if selected in homes else ui.path("Initialized node home")
    _bind(home, path, trust)


def _choose_genesis(home: Path) -> None:
    files = {path.stem: path for path in _chains()}
    selected = ui.select("Chain", *files, "Use a genesis file", "Back to node")
    if selected == "Back to node":
        ui.header()
        return
    if selected in files:
        path = files[selected]
        chain_id = path.stem
    else:
        path = ui.path("Genesis file")
        chain_id = ui.field("Trusted chain ID")
    _bind(home, path, _trusted_genesis(chain_id))


def _trusted_genesis(chain_id: str) -> GenesisTrustAnchor:
    return GenesisTrustAnchor(
        expected_chain_id=chain_id, expected_sha256=ui.field("Trusted SHA-256")
    )


def _bind(home: Path, path: Path, trust: GenesisTrustAnchor) -> None:
    validator = is_genesis_validator(home, genesis=path, trust=trust)
    ui.note(
        "Bind to a chain",
        f"Node  {home}",
        f"Chain  {trust.expected_chain_id}",
        f"Role  {_role(validator)}",
        str(path),
        trust.expected_sha256,
    )
    if ui.navigate("Bind this node to the chain?", "Bind node", "Back") == "Back":
        return
    install_genesis(home, genesis=path, trust=trust, confirmed_validator=validator)
    ui.note(
        "Node bound",
        f"{home}  →  {trust.expected_chain_id}",
        f"Role  {_role(validator)}",
        "SHA-256",
        trust.expected_sha256,
    )
