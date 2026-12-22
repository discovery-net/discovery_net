"""Full-screen split-pane Textual TUI package for ``discovery-net init``.

Imported lazily from ``discovery_net.entrypoints._init`` only when launching an
interactive terminal session so importing ``discovery_net.setup`` keeps
``textual`` out of ``sys.modules``.
"""

from discovery_net.setup.tui.app import ChainSetupApp, TuiLaunchConfig, TuiOutcome, run_tui_wizard

__all__ = [
    "ChainSetupApp",
    "TuiLaunchConfig",
    "TuiOutcome",
    "run_tui_wizard",
]
