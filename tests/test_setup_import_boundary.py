"""Import-boundary and DN008 layer tests for ``discovery_net.setup``."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from tools.python_policy import diagnostics

_SRC_ROOT = Path(__file__).resolve().parent.parent / "src"
_FORBIDDEN_ON_IMPORT = (
    "grpc",
    "google.protobuf",
    "tomlkit",
    "textual",
    "discovery_net.node",
    "discovery_net.inspector",
    "discovery_net.setup.tui",
)


@pytest.mark.parametrize(
    "module_name",
    (
        "discovery_net.setup",
        "discovery_net.setup.intent",
        "discovery_net.setup.seeding_targets",
        "discovery_net.setup.wizard",
        "discovery_net.entrypoints._init",
    ),
)
def test_setup_imports_do_not_load_heavy_or_ui_modules(module_name: str) -> None:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(_SRC_ROOT)
    script = (
        f"import importlib, json, sys; "
        f"importlib.import_module({module_name!r}); "
        f"loaded = [m for m in {_FORBIDDEN_ON_IMPORT!r} if m in sys.modules]; "
        f"print(json.dumps(loaded))"
    )
    completed = subprocess.run(
        [sys.executable, "-c", script],
        capture_output=True,
        text=True,
        env=env,
        check=True,
    )
    assert completed.stdout.strip() == "[]"


@pytest.mark.parametrize(
    ("rel_path", "source"),
    (
        ("seeding/catalog.py", "import discovery_net.setup"),
        ("seeding/loader.py", "from discovery_net.setup import intent"),
        ("node/process.py", "from discovery_net.setup import runner"),
        ("wire/codec.py", "import discovery_net.setup.spec"),
        ("knowledge_graph/models.py", "from .. import setup"),
        ("ledger/reader.py", "import discovery_net.setup"),
    ),
)
def test_dn008_blocks_lower_layers_from_importing_setup(rel_path: str, source: str) -> None:
    findings = list(diagnostics(source, path=Path("src/discovery_net") / rel_path))
    assert len(findings) == 1
    assert findings[0][1].startswith("DN008")
