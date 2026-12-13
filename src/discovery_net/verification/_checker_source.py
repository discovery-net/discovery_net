# Loads the bundled trusted Lean 4 kernel checker source.

from __future__ import annotations

from importlib import resources
from typing import Final

CHECKER_MODULE_PATH: Final = "DiscoveryVerify/Checker.lean"
CHECKER_MODULE_NAME: Final = "DiscoveryVerify.Checker"
CHECKER_RUNNER_SOURCE: Final = """import DiscoveryVerify.Checker

def main (args : List String) : IO Unit :=
  DiscoveryVerify.runChecker args
"""


def load_checker_lean_source() -> str:
    """Return the bundled Lean 4 source for the trusted kernel checker."""
    return (
        resources.files("discovery_net.verification")
        .joinpath("_discovery_verify.lean")
        .read_text(encoding="utf-8")
    )
