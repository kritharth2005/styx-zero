#!/usr/bin/env bash
# Run CI jobs locally in an ubuntu:24.04 container (tools/ci/Dockerfile).
# The working tree (uncommitted changes included, build dirs excluded) is
# copied into the container, so host build directories are never touched.
# Logs are written to ./build/ci-logs.
#
# Usage: tools/ci/run-local.sh [job...]   (jobs: see tools/ci/jobs.sh)
#   TSAN_LAUNCH  optional wrapper for the tsan ctest step (e.g. "setarch -R"),
#                for hosts whose vm.mmap_rnd_bits cannot be lowered.
set -euo pipefail

root=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
docker build -q -t styx-ci:24.04 "$root/tools/ci" >/dev/null
mkdir -p "$root/build/ci-logs"

docker run --rm \
    -v "$root:/repo:ro" -v "$root/build/ci-logs:/logs" \
    -e LOGS=/logs -e TSAN_LAUNCH="${TSAN_LAUNCH:-}" \
    --user "$(id -u):$(id -g)" -e HOME=/tmp \
    styx-ci:24.04 bash -c '
        git config --global --add safe.directory "*"
        mkdir -p /tmp/src &&
        tar -C /repo --exclude=./build --exclude="./cmake-build-*" --exclude=./.idea -cf - . |
            tar -C /tmp/src -xf - &&
        exec /tmp/src/tools/ci/jobs.sh "$@"' _ "$@"
