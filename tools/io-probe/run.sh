#!/usr/bin/env bash
# Runs the Feature 4 M0 kernel probes (probe.py) as root in a privileged
# styx-ci container. Like the netns CI job, the first veth/TUN use may load
# kernel modules on the host (decision 0016). Installs ethtool in the
# throwaway container (needs network). Usage: tools/io-probe/run.sh [step...]
set -euo pipefail
root=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
docker run --rm --privileged -v "$root/tools/io-probe:/probe:ro" styx-ci:24.04 bash -c '
    (apt-get install -y -qq ethtool || (apt-get update -qq && apt-get install -y -qq ethtool)) >/dev/null 2>&1
    mkdir -p /run/netns
    gcc -O2 -o /tmp/burst /probe/burst.c
    python3 -I /probe/probe.py "$@"' _ "$@"
