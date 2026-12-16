#!/bin/sh
# Build the pinned CometBFT CLI with the local PEX shutdown fix. Work on a
# private copy so the Go module cache remains identical to upstream.
set -eu

out=${1:?Usage: build.sh OUTPUT}
case "$out" in
    /*) ;;
    *) out="$PWD/$out" ;;
esac
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export GOWORK=off CGO_ENABLED=0

module=github.com/cometbft/cometbft@v0.40.0
cd "$work"
go mod download "$module"
cp -R "$(go env GOMODCACHE)/$module" "$work/src"
chmod -R u+w "$work/src"
cp "$here/addrbook_stop.go" "$here/addrbook_stop_test.go" "$work/src/p2p/pex/"

cd "$work/src"
go test -mod=readonly ./p2p/pex -run '^TestDiscoveryShutdownWaitsForAddressBook$' -count=1
go build -mod=readonly -buildvcs=false -trimpath -o "$out" ./cmd/cometbft
