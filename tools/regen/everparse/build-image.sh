#!/usr/bin/env bash
# Build the pinned EverParse 3d toolchain image (see Dockerfile beside this
# script and docs/decisions/0009-everparse-toolchain.md). A cold build
# compiles OCaml, F*, KaRaMeL and Pulse: about 20-25 minutes with JOBS=6 on
# a 20-thread laptop. Pass --build-arg JOBS=<n> to bound memory use.
#
# Usage: tools/regen/everparse/build-image.sh [extra docker build args...]
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
exec docker build -t styx-everparse:v2026.11.13 "$@" "$here"
