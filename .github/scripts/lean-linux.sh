#!/usr/bin/env bash
# Only for disposable Linux CI machines. Delegate a subtree to this test shell.
set -euo pipefail
base="/sys/fs/cgroup/lean-tests-$$"
scratch="$(mktemp -d)"
sudo mkdir "$base"
sudo mkdir "$base/driver"
sudo chown "$UID" "$base" "$base/cgroup.procs"
printf '%s\n' '+cpu +memory +pids' | sudo tee "$base/cgroup.subtree_control"
echo "$$" | sudo tee "$base/driver/cgroup.procs"
sudo mount -t tmpfs -o "size=128m,nosuid,nodev,noexec,mode=0700,uid=$UID" tmpfs "$scratch"
export DISCOVERY_NET_SCRATCH="$scratch"
export DISCOVERY_NET_CGROUP_ROOT="$base"
export DISCOVERY_NET_TEST_MATHLIB="$HOME/.cache/discovery-net/mathlib4-v4.36.0"
bwrap --version
lean --version
test "$(git -C "$DISCOVERY_NET_TEST_MATHLIB" rev-parse HEAD)" = fc4f59e577feb1a4956671bc04ac18aaaf8cd842
pytest -vv -n 2 tests/test_lean*.py --junitxml=lean.xml
pytest -vv tests/test_cli.py -k "test_cli_verify or test_mathlib" --junitxml=cli.xml
python -c '
from xml.etree import ElementTree as ET
for path in ("lean.xml", "cli.xml"):
    root = ET.parse(path)
    if not root.findall(".//testcase") or root.findall(".//skipped"):
        raise SystemExit(f"empty or skipped suite in {path}")
'
