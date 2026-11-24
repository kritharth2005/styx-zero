#!/usr/bin/env bash
# Run EverParse's everparse.sh in the pinned toolchain image, with the
# repository mounted at /repo (the working directory inside the container).
# Paths given as arguments must be relative to the repository root.
#
# Usage: tools/regen/everparse/run.sh --api lowstar --odir <out> <file.3d>...
set -euo pipefail
root=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
exec docker run --rm -v "$root:/repo" -w /repo \
    --user "$(id -u):$(id -g)" -e HOME=/tmp \
    styx-everparse:v2026.11.13 bash /opt/everparse/everparse.sh "$@"
