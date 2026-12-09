#!/usr/bin/env bash
# Run CI jobs locally in an ubuntu:24.04 container (tools/ci/Dockerfile).
# The working tree (uncommitted changes included, build dirs excluded) is
# copied into the container, so host build directories are never touched.
# Logs are written to ./build/ci-logs.
#
# Usage: tools/ci/run-local.sh [job...]   (jobs: see tools/ci/jobs.sh)
#   TSAN_LAUNCH  leave unset here. It wraps the tsan ctest step (e.g.
#                "setarch -R", for hosts whose vm.mmap_rnd_bits cannot be
#                lowered), but setarch -R cannot run under Docker's default
#                seccomp profile (personality(ADDR_NO_RANDOMIZE) is refused),
#                so in this container it fails the tsan job before any test
#                runs. It is passed through only for jobs.sh run on a host
#                that allows it. Decision 0003.
#   CTEST_PARALLEL_LEVEL, CMAKE_BUILD_PARALLEL_LEVEL, JOBS  optional limits on
#                test, build and clang-tidy parallelism, passed to jobs.sh,
#                for hosts short of memory.
#
# The netns, netns-slow and netns-lifecycle jobs (run each on its own, e.g.
# tools/ci/run-local.sh netns) start a --privileged container as root. That
# changes the HOST kernel: the container's first WireGuard link and netem
# qdisc make the kernel load the wireguard and sch_netem modules, which stay
# loaded after the container exits (unload with `sudo modprobe -r wireguard
# sch_netem`). The namespaces, links and TUN devices it creates live in the
# container's network namespace and go away with it. Decision 0016.
set -euo pipefail

root=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
docker build -q -t styx-ci:24.04 "$root/tools/ci" >/dev/null
mkdir -p "$root/build/ci-logs"

# The netns job (feature 1 M5) needs root in a privileged container: network
# namespaces, TUN and WireGuard devices. Every other job runs as the caller.
run_as=(--user "$(id -u):$(id -g)")
for job in "$@"; do
    if [[ $job == netns || $job == netns-slow || $job == netns-lifecycle ]]; then
        if (($# > 1)); then
            echo "run the $job job on its own: tools/ci/run-local.sh $job" >&2
            exit 2
        fi
        run_as=(--privileged)
    fi
done

docker run --rm \
    -v "$root:/repo:ro" -v "$root/build/ci-logs:/logs" \
    -e LOGS=/logs -e TSAN_LAUNCH="${TSAN_LAUNCH:-}" \
    -e CTEST_PARALLEL_LEVEL="${CTEST_PARALLEL_LEVEL:-}" \
    -e CMAKE_BUILD_PARALLEL_LEVEL="${CMAKE_BUILD_PARALLEL_LEVEL:-}" \
    -e JOBS="${JOBS:-}" \
    -e STYX_ENGINE_OFFLOAD="${STYX_ENGINE_OFFLOAD:-}" \
    "${run_as[@]}" -e HOME=/tmp \
    styx-ci:24.04 bash -c '
        git config --global --add safe.directory "*"
        mkdir -p /tmp/src &&
        tar -C /repo --exclude=./build --exclude="./cmake-build-*" --exclude=./.idea -cf - . |
            tar -C /tmp/src -xf - &&
        exec /tmp/src/tools/ci/jobs.sh "$@"' _ "$@"
