#!/usr/bin/env bash
# The steps of each job in .github/workflows/ci.yml, for running locally in
# the tools/ci container (tools/ci/run-local.sh). Keep in step with ci.yml.
#
# Usage: tools/ci/jobs.sh [job...]
#   jobs: gcc-13/<preset> clang-19/<preset> (preset: debug release asan tsan),
#         i386 fuzz fuzz-nightly clang-tidy release-audit format xcheck netns.
#         Default: all but netns (which needs root: run-local.sh starts a
#         privileged container for it) and fuzz-nightly (nightly.yml's job,
#         about 41 minutes: decision 0034 Part E).
#   CTEST_PARALLEL_LEVEL  optional: ctest -j, overriding the presets' 8
#   CMAKE_BUILD_PARALLEL_LEVEL, JOBS  optional: build and clang-tidy jobs
#   (all three are for hosts short of memory; CI leaves them unset)
set -uo pipefail

cd "$(git -C "$(dirname "$0")" rev-parse --show-toplevel)"
logs=${LOGS:-/tmp/styx-ci-logs}
mkdir -p "$logs"
# run-local.sh passes these through even when unset on the host; an empty
# CTEST_PARALLEL_LEVEL means "all CPUs" to CMake 3.29+, so drop empty ones.
for v in CTEST_PARALLEL_LEVEL CMAKE_BUILD_PARALLEL_LEVEL JOBS; do
    [[ -z ${!v:-} ]] && unset "$v"
done
ctest_j=()
[[ -n ${CTEST_PARALLEL_LEVEL:-} ]] && ctest_j=(-j "$CTEST_PARALLEL_LEVEL")

preset_job() { # <cc> <cxx> <preset>
    local launch=()
    if [[ $3 == tsan && -n ${TSAN_LAUNCH:-} ]]; then
        read -ra launch <<<"$TSAN_LAUNCH"
    fi
    rm -rf "build/$3"
    CC=$1 CXX=$2 cmake --preset "$3" &&
        cmake --build --preset "$3" &&
        "${launch[@]}" ctest --preset "$3" "${ctest_j[@]}"
}

run_job() {
    case $1 in
    gcc-13/*) preset_job gcc-13 g++-13 "${1#*/}" ;;
    clang-19/*) preset_job clang-19 clang++-19 "${1#*/}" ;;
    i386)
        rm -rf build/i386
        CC=gcc-13 CXX=g++-13 cmake --preset i386 &&
            cmake --build --preset i386 &&
            file build/i386/tests/styx_core_test | tee /dev/stderr | grep -q 'ELF 32-bit' &&
            ctest --preset i386 "${ctest_j[@]}"
        ;;
    fuzz-nightly)
        rm -rf build/fuzz
        cmake --preset fuzz -DCMAKE_C_COMPILER=clang-19 -DCMAKE_CXX_COMPILER=clang++-19 &&
            cmake --build --preset fuzz &&
            ctest --preset fuzz-nightly
        ;;
    fuzz | clang-tidy)
        rm -rf build/fuzz
        # clang-tidy also lints styx-engine-testhooks, built only with hooks on.
        local hooks=()
        [[ $1 == clang-tidy ]] && hooks=(-DSTYX_NETNS_TEST_HOOKS=ON)
        cmake --preset fuzz -DCMAKE_C_COMPILER=clang-19 -DCMAKE_CXX_COMPILER=clang++-19 "${hooks[@]}" &&
            cmake --build --preset fuzz &&
            if [[ $1 == fuzz ]]; then
                ctest --preset fuzz "${ctest_j[@]}" &&
                    ctest --preset fuzz-slow
            else
                CLANG_TIDY=clang-tidy-19 tools/lint/run-clang-tidy.sh build/fuzz
            fi
        ;;
    release-audit)
        rm -rf build/release
        CC=gcc-13 CXX=g++-13 cmake --preset release &&
            cmake --build --preset release &&
            ctest --preset release -L release-audit "${ctest_j[@]}"
        ;;
    format) CLANG_FORMAT=clang-format-19 tools/lint/check-format.sh ;;
    xcheck) tools/xcheck/run.sh ;;
    netns | netns-slow | netns-lifecycle)
        # Root, privileged container (tools/ci/run-local.sh netns). Not in
        # the default list: CI runs them as their own privileged jobs (M5).
        # netns-slow is the label-slow part of the matrix (decision 0024);
        # netns-lifecycle is Feature 3's (label lifecycle, decision 0033).
        rm -rf build/netns
        cmake --preset netns &&
            cmake --build --preset netns &&
            ctest --preset "$1" "${ctest_j[@]}"
        local rc=$?
        cp -r build/netns/tests/netns/logs "$logs/netns-logs" 2>/dev/null || true
        return $rc
        ;;
    *) echo "unknown job: $1" >&2; return 2 ;;
    esac
}

all=()
for c in gcc-13 clang-19; do
    for p in debug release asan tsan; do all+=("$c/$p"); done
done
all+=(i386 fuzz clang-tidy release-audit format xcheck)
(($#)) && all=("$@")

failed=0
for job in "${all[@]}"; do
    log="$logs/${job//\//_}.log"
    if run_job "$job" >"$log" 2>&1; then
        printf 'PASS  %-16s %s\n' "$job" "$(grep -ahE 'tests passed|^ok ' "$log" | tail -1)"
    else
        printf 'FAIL  %-16s see %s\n' "$job" "$log"
        failed=1
    fi
done
exit $failed
