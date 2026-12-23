#!/usr/bin/env bash
# Vendor HACL* generated C into src/styx/crypto/generated/hacl/.
#
# The only supported way to change that directory (docs/ENGINEERING.md, "Generated
# code"). Changing HACL_COMMIT must land together with a passing golden-vector
# run (from M1 on) and an updated docs/decisions/0001-k4-hacl-packaging.md.
#
# Copies upstream's dist/gcc-compatible (C, headers, Linux x86-64 assembly)
# and the karamel headers it includes. Leaves out: OCaml bindings, upstream
# Makefiles and configure (CMake replaces them, see the CMakeLists.txt
# beside the output), and assembly for other OSes and ISAs.
# Files are copied byte for byte; nothing is patched.
set -euo pipefail

HACL_REPO=https://github.com/hacl-star/hacl-star.git
HACL_COMMIT=504c2987452f87fe44bce9b9f12e19d6e051761f

root=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
dest="$root/src/styx/crypto/generated/hacl"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

git -C "$work" init -q
git -C "$work" remote add origin "$HACL_REPO"
git -C "$work" sparse-checkout set --no-cone \
    '/dist/gcc-compatible/' '/dist/karamel/include/' '/dist/karamel/krmllib/dist/minimal/' \
    '/dist/LICENSE.txt'
git -C "$work" fetch -q --depth 1 --filter=blob:none origin "$HACL_COMMIT"
git -C "$work" checkout -q FETCH_HEAD
src="$work/dist"

# Keep the hand-written build files that live beside the generated ones.
mkdir -p "$dest"
find "$dest" -mindepth 1 -maxdepth 1 ! -name CMakeLists.txt ! -name config.h.in ! -name VERSION -exec rm -rf {} +
mkdir -p "$dest/src/internal" "$dest/karamel/include" "$dest/karamel/krmllib/dist/minimal"

gc="$src/gcc-compatible"
cp "$gc"/*.c "$gc"/*.h "$dest/src/"
cp "$gc"/*-x86_64-linux.S "$dest/src/"
cp "$gc"/internal/*.h "$dest/src/internal/"
cp "$gc"/INFO.txt "$dest/"
cp "$src"/LICENSE.txt "$dest/"
cp -r "$src"/karamel/include/. "$dest/karamel/include/"
cp -r "$src"/karamel/krmllib/dist/minimal/. "$dest/karamel/krmllib/dist/minimal/"

# Drop helpers that are not part of the library (test/debug printing).
rm -f "$dest/src/TestLib.h" "$dest/src/Lib_PrintBuffer.c" "$dest/src/Lib_PrintBuffer.h"

echo "Vendored HACL* $HACL_COMMIT into ${dest#"$root"/}"
