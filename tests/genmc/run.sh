#!/usr/bin/env bash
# Runs every GenMC model here under RC11 (Feature 5 §11.1); fails on any error.
# Uses genmc on PATH, else the styx-genmc image built from ./Dockerfile.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
for m in "$here"/*.c; do
    echo "== $(basename "$m")"
    if command -v genmc >/dev/null; then
        genmc -rc11 --disable-estimation "$m"
    else
        docker run --rm -v "$here:/m:ro" styx-genmc genmc -rc11 --disable-estimation "/m/$(basename "$m")"
    fi
done
