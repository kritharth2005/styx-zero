#!/usr/bin/env bash
# Run clang-tidy (configured by .clang-tidy) on every first-party C/C++
# source tracked by git. Vendored (third_party/) and generated (*/generated/)
# code is skipped; their headers are -isystem and not analysed either. Files
# with netns test hooks get a second pass with the hooks enabled.
#
# Usage: tools/lint/run-clang-tidy.sh <build-dir> [extra clang-tidy args...]
#   CLANG_TIDY   clang-tidy binary (default: clang-tidy-19, else clang-tidy)
#   JOBS         parallel jobs (default: nproc)
#
# The build directory must already be built: liburcu's headers and HACL*'s
# config.h are produced by the build, and compile_commands.json must exist.
set -euo pipefail

build_dir=${1:?usage: $0 <build-dir> [extra clang-tidy args...]}
shift

root=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
tidy=${CLANG_TIDY:-$(command -v clang-tidy-19 || command -v clang-tidy)}
jobs=${JOBS:-$(nproc)}

[[ -f "$build_dir/compile_commands.json" ]] ||
    { echo "error: $build_dir/compile_commands.json not found" >&2; exit 2; }

"$tidy" --version | head -2

cd "$root"
# tools/io-probe is a stand-alone kernel probe (decision 0038), built by
# its own script inside a throwaway container, with no compile commands.
# tests/genmc/ holds C models GenMC compiles itself (decision 0056).
git ls-files -z --cached --others --exclude-standard -- '*.c' '*.cpp' ':!:third_party/' ':!:**/generated/**' \
    ':!:tools/io-probe/' ':!:tests/genmc/' |
    xargs -0 -r -n 1 -P "$jobs" "$tidy" -p "$build_dir" --quiet "$@"

# Second pass (decision 0016): code behind STYX_NETNS_TEST_HOOKS is compiled
# only in the netns build, which no lint build matches. Lint every source
# that names the hook again with it defined, so that code keeps coverage.
hooked=$(git grep -l --untracked -e STYX_NETNS_TEST_HOOKS -- '*.cpp' ':!:tools/' || true)
if [[ -n $hooked ]]; then
    echo "clang-tidy with -DSTYX_NETNS_TEST_HOOKS=1:" $hooked
    printf '%s\0' $hooked |
        xargs -0 -r -n 1 -P "$jobs" "$tidy" -p "$build_dir" --quiet \
            --extra-arg=-DSTYX_NETNS_TEST_HOOKS=1 "$@"
else
    echo "error: no source names STYX_NETNS_TEST_HOOKS; the second pass checks nothing" >&2
    exit 1
fi
