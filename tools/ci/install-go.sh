#!/usr/bin/env bash
# Install the pinned Go toolchain for the xcheck job (tools/xcheck) into
# <dest>/go. Used by .github/workflows/ci.yml and tools/ci/Dockerfile, so
# both run the same Go. The hash is go.dev's published sha256.
#
# Usage: tools/ci/install-go.sh <dest>
set -euo pipefail
version=go1.27.4
sha256=7226736c2339719cda28fbf3a54d71aa63bcefe376e98cef00034268dab24840
dest=${1:?usage: install-go.sh <dest>}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
curl -fsSL --retry 5 -o "$tmp/go.tgz" "https://go.dev/dl/$version.linux-amd64.tar.gz"
echo "$sha256  $tmp/go.tgz" | sha256sum -c -
mkdir -p "$dest"
tar -C "$dest" -xzf "$tmp/go.tgz"
"$dest/go/bin/go" version
