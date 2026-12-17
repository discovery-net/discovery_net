#!/usr/bin/env bash
set -euo pipefail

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

UID_GID="$(id -u):$(id -g)"
CUR_REL="$(awk -F: '$1 == "0" { print $3; exit }' /proc/self/cgroup)"
CUR_CG="/sys/fs/cgroup${CUR_REL%/}"

# Delegate a child subtree under the runner's own cgroup so the common ancestor's
# cgroup.procs is owned by the unprivileged runner user (required by cgroup v2).
if [ "$CUR_CG" = "/sys/fs/cgroup" ]; then
  PARENT_CG="/sys/fs/cgroup/discovery-net-root"
  sudo mkdir -p "$PARENT_CG"
  echo "+memory +pids +cpu" | sudo tee /sys/fs/cgroup/cgroup.subtree_control >/dev/null || true
else
  PARENT_CG="$CUR_CG"
fi

HOST_CG="$PARENT_CG/runner-host"
WORKERS_CG="$PARENT_CG/discovery-net-ci"

sudo mkdir -p "$HOST_CG" "$WORKERS_CG"
if [ -f "$PARENT_CG/cgroup.procs" ]; then
  while read -r pid; do
    [ -n "$pid" ] || continue
    echo "$pid" | sudo tee "$HOST_CG/cgroup.procs" >/dev/null 2>&1 || true
  done < "$PARENT_CG/cgroup.procs"
fi

echo "+memory +pids +cpu" | sudo tee "$PARENT_CG/cgroup.subtree_control" >/dev/null || true
echo "+memory +pids" | sudo tee "$PARENT_CG/cgroup.subtree_control" >/dev/null
echo "+memory +pids +cpu" | sudo tee "$WORKERS_CG/cgroup.subtree_control" >/dev/null || true
echo "+memory +pids" | sudo tee "$WORKERS_CG/cgroup.subtree_control" >/dev/null

sudo chown "$UID_GID" "$PARENT_CG/cgroup.procs" "$HOST_CG/cgroup.procs"
sudo chown -R "$UID_GID" "$WORKERS_CG"

# Prove unprivileged delegation works end-to-end before running pytest.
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
fi

echo "Verified Linux bwrap and delegated cgroup v2 root at $WORKERS_CG"
