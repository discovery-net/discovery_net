#!/usr/bin/env bash
set -euo pipefail

CGROUP_ROOT="${1:-/sys/fs/cgroup/discovery-net-ci}"

if ! bwrap --unshare-net --unshare-pid --ro-bind / / true 2>/dev/null; then
  sudo tee /etc/apparmor.d/bwrap >/dev/null <<'APPARMOR_EOF'
abi <abi/4.0>,
include <tunables/global>
profile bwrap /usr/bin/bwrap flags=(unconfined) {
  userns,
}
APPARMOR_EOF
  sudo apparmor_parser -r /etc/apparmor.d/bwrap
fi

bwrap --unshare-net --unshare-pid --size 16777216 --tmpfs /tmp --ro-bind / / true

if [ ! -f /sys/fs/cgroup/cgroup.controllers ]; then
  echo "cgroup v2 unified hierarchy not mounted at /sys/fs/cgroup" >&2
  exit 1
fi

sudo mkdir -p "$CGROUP_ROOT"
echo "+memory +pids +cpu" | sudo tee /sys/fs/cgroup/cgroup.subtree_control >/dev/null || true
echo "+memory +pids" | sudo tee "$CGROUP_ROOT/cgroup.subtree_control" >/dev/null || true
sudo chown -R "$(id -u):$(id -g)" "$CGROUP_ROOT"

test -r "$CGROUP_ROOT/cgroup.controllers"
grep -qw memory "$CGROUP_ROOT/cgroup.controllers"
grep -qw pids "$CGROUP_ROOT/cgroup.controllers"

echo "Verified Linux bwrap and delegated cgroup v2 root at $CGROUP_ROOT"
