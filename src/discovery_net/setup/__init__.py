"""Interactive Textual TUI and programmatic chain setup orchestration for ``discovery-net init``.

Uses PEP 562 lazy re-exports so importing standalone submodules such as
``discovery_net.setup.seeding_targets`` or ``discovery_net.setup.intent``
never eagerly imports ``docker``, ``preflight``, ``node``,
``inspector``, ``grpc``, ``google.protobuf``, ``tomlkit``, or ``textual``.
"""

from importlib import import_module
from typing import TYPE_CHECKING, Final

if TYPE_CHECKING:
    from discovery_net.setup.intent import ResolvedSeedPlan, SeedIntent, resolve_seed_intent
    from discovery_net.setup.interfaces import (
        ProvisionedChain,
        ProvisionEvent,
        ProvisionPhase,
        SetupError,
    )
    from discovery_net.setup.runner import ProvisionOptions, ProvisionOutcome, provision_chain
    from discovery_net.setup.spec import (
        ChainSetupSpec,
        DockerBackend,
        DockerLocalnetBackend,
        InspectorSpec,
        KeyPolicy,
        SeedingSpec,
    )

__all__ = [
    "ChainSetupSpec",
    "DockerBackend",
    "DockerLocalnetBackend",
    "InspectorSpec",
    "KeyPolicy",
    "ProvisionEvent",
    "ProvisionOptions",
    "ProvisionOutcome",
    "ProvisionPhase",
    "ProvisionedChain",
    "ResolvedSeedPlan",
    "SeedIntent",
    "SeedingSpec",
    "SetupError",
    "provision_chain",
    "resolve_seed_intent",
]

_EXPORT_MODULES: Final[dict[str, str]] = {
    "ChainSetupSpec": "discovery_net.setup.spec",
    "DockerBackend": "discovery_net.setup.spec",
    "DockerLocalnetBackend": "discovery_net.setup.spec",
    "InspectorSpec": "discovery_net.setup.spec",
    "KeyPolicy": "discovery_net.setup.spec",
    "ProvisionEvent": "discovery_net.setup.interfaces",
    "ProvisionOptions": "discovery_net.setup.runner",
    "ProvisionOutcome": "discovery_net.setup.runner",
    "ProvisionPhase": "discovery_net.setup.interfaces",
    "ProvisionedChain": "discovery_net.setup.interfaces",
    "ResolvedSeedPlan": "discovery_net.setup.intent",
    "SeedIntent": "discovery_net.setup.intent",
    "SeedingSpec": "discovery_net.setup.spec",
    "SetupError": "discovery_net.setup.interfaces",
    "provision_chain": "discovery_net.setup.runner",
    "resolve_seed_intent": "discovery_net.setup.intent",
}


def __getattr__(name: str) -> object:
    module_name = _EXPORT_MODULES.get(name)
    if module_name is not None:
        module = import_module(module_name)
        value: object = vars(module)[name]
        globals()[name] = value
        return value
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted((*globals(), *__all__))
