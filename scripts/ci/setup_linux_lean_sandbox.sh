#!/usr/bin/env bash
set -euo pipefail

BASE_CG="${1:-/sys/fs/cgroup/discovery-net-ci}"
RUNNER_CG="$BASE_CG/runner"
WORKERS_CG="$BASE_CG/workers"
UID_GID="$(id -u):$(id -g)"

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

echo "+memory +pids +cpu" | sudo tee /sys/fs/cgroup/cgroup.subtree_control >/dev/null || true
sudo mkdir -p "$BASE_CG" "$RUNNER_CG" "$WORKERS_CG"
echo "+memory +pids +cpu" | sudo tee "$BASE_CG/cgroup.subtree_control" >/dev/null || true
echo "+memory +pids" | sudo tee "$BASE_CG/cgroup.subtree_control" >/dev/null
echo "+memory +pids +cpu" | sudo tee "$WORKERS_CG/cgroup.subtree_control" >/dev/null || true
echo "+memory +pids" | sudo tee "$WORKERS_CG/cgroup.subtree_control" >/dev/null
sudo chown -R "$UID_GID" "$BASE_CG"

# Prove unprivileged delegation from runner -> workers/dn-smoke works end-to-end.
SMOKE_CG="$WORKERS_CG/dn-smoke-$$"
mkdir "$SMOKE_CG"
cleanup_smoke() {
  if [ -n "${SMOKE_PID:-}" ]; then
    kill -9 "$SMOKE_PID" 2>/dev/null || true
    wait "$SMOKE_PID" 2>/dev/null || true
  fi
  rmdir "$SMOKE_CG" 2>/dev/null || true
}
trap cleanup_smoke EXIT

echo "$$" | sudo tee "$RUNNER_CG/cgroup.procs" >/dev/null
echo 67108864 > "$SMOKE_CG/memory.max"
echo 16 > "$SMOKE_CG/pids.max"
sleep 10 &
SMOKE_PID=$!
echo "$SMOKE_PID" > "$SMOKE_CG/cgroup.procs"
grep -qx "$SMOKE_PID" "$SMOKE_CG/cgroup.procs"
cleanup_smoke
trap - EXIT

if [ -n "${GITHUB_ENV:-}" ]; then
  echo "DISCOVERY_NET_CGROUP_ROOT=$WORKERS_CG" >> "$GITHUB_ENV"
  echo "DISCOVERY_NET_RUNNER_CGROUP=$RUNNER_CG" >> "$GITHUB_ENV"
fi

echo "Verified Linux bwrap and delegated cgroup v2 root at $WORKERS_CG"
