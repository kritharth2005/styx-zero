#!/usr/bin/env bash
# Cross-check tests/vectors/handshake_*.json against wireguard-go at the
# commit pinned in go.mod (see README.md). Needs Go 1.23.1 or newer.
#
# `go mod download` verifies the module against go.sum; the source is then
# copied to a temporary directory, prepared (hooks + test) and tested there
# as its own module, under its own go.sum. The module cache is not touched.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
work=$(mktemp -d)
trap 'chmod -R u+w "$work"; rm -rf "$work"' EXIT
cd "$here"
export GOTOOLCHAIN=local GOFLAGS=-mod=readonly
moddir=$(go mod download -json golang.zx2c4.com/wireguard | sed -n 's/^\t"Dir": "\(.*\)",$/\1/p')
test -d "$moddir"
cp -R "$moddir" "$work/wireguard"
chmod -R u+w "$work/wireguard"
go run ./prepare -dir "$work/wireguard"
cd "$work/wireguard"
STYX_VECTORS_DIR="${STYX_VECTORS_DIR:-$root/tests/vectors}" \
    go test -count=1 -run '^TestStyxXcheck' -v ./device
