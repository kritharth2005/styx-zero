# 0003: M0 build and CI choices

**Status:** decided for M0.
**Date:** 2026-10-19

## Context

Feature 1 M0 asks for CMake presets (debug, release, asan, tsan, fuzz),
warnings as errors, `STYX_ASSERT`, GoogleTest, and CI for GCC and Clang plus
a 32-bit build. These are the choices the document leaves open.

## Decisions

- **i386 preset and toolchain file** (`cmake/toolchains/i686-linux-gnu.cmake`).
  A3 asks for a 32-bit build in CI only. The smallest seam is one extra
  preset (`i386`, Debug, `-m32`), inheriting `debug`. i386 was chosen
  over armv7 because it runs natively on x86-64 CI runners through multilib,
  with no emulator.
- **Sanitizer flags apply directory-wide**, vendored code included
  (`cmake/StyxSanitizers.cmake`). Mixed instrumentation hides ASan bugs and
  gives TSan false positives. liburcu gets the same flags through its
  configure (decision 0002).
- **asan/tsan presets build RelWithDebInfo** (-O2 -g). Optimisation makes
  UBSan and TSan see the code that ships. Debug stays as its own preset.
- **UBSan is non-recoverable** (`-fno-sanitize-recover=all`) so every report
  fails the run, matching invariant 8. The single scoped exception is decision
  0002.
- **STYX_ASSERT** (`src/styx/core/assert.hpp`): an `[[unlikely]]`
  branch to a `[[gnu::cold, gnu::noinline, noreturn]]` function that
  formats the message into a stack buffer, emits it with one `write(2)` and
  calls `abort()`. It is independent of `NDEBUG`. The message carries only
  the expression text and location, never runtime values.
- **Engine targets build with `-fno-exceptions`** (`styx_engine_target`);
  tests do not.
- **C++20 module scanning is off** (`CMAKE_CXX_SCAN_FOR_MODULES OFF`).
  Nothing uses modules, and CMake 3.28+ otherwise adds a dependency-scan step
  per TU and `-fmodules-ts` to every GCC compile.
- **`fuzz_toolchain_smoke`** is a placeholder libFuzzer target that proves
  the fuzz preset links and runs before any parser exists. Delete it when
  the first validator target lands (M2).
- **GoogleTest tests are discovered with `DISCOVERY_MODE PRE_TEST`**, so
  building never executes a freshly linked binary. That keeps the i386 build
  from depending on running test binaries during the build.
- **CI** (`.github/workflows/ci.yml`) pins the minimum compilers (GCC 13,
  Clang 18; decision 0004) on `ubuntu-24.04`, so the floor stated in
  docs/ENGINEERING.md is what gets tested. `actions/checkout` is pinned by commit SHA. The tsan job
  lowers `vm.mmap_rnd_bits` to 28 because TSan's shadow layout fails with
  the runner kernel's default ASLR entropy.

- **Formatting and linting** (added at the owner's request):
  - `.clang-format` (clang-format 17+) matches the existing style: 4-space
    indent, 100 columns, east const, `T* p`, braces on their own line for
    functions. `third_party/.clang-format` and
    `src/styx/crypto/generated/.clang-format` disable formatting for vendored
    and generated code.
  - `.clang-tidy` (clang-tidy 18) enables bugprone, cert, clang-analyzer,
    concurrency, cppcoreguidelines, misc, modernize, performance,
    portability and readability, with every warning an error. Each disabled
    check and tuned option has its reason in the file. Code-level exceptions
    are individual `NOLINT`s with a reason beside them.
  - `tools/lint/run-clang-tidy.sh` runs it over first-party sources. CI runs it
    against the Clang 18 fuzz build, whose compile database is the only one
    containing every first-party file.
  - Linting only the fuzz build is sufficient; verified 2026-10-19 in the
    `ubuntu:24.04` container with Clang 18.1.3. The fuzz compile database
    has every first-party TU the release one has, plus `fuzz/` and the UBSan
    canary. For each shared TU, the preprocessed lines that come from
    first-party files are identical between release and fuzz. First-party code
    has only `NDEBUG` (defined in both) and architecture conditionals, and no
    sanitizer or fuzzing conditionals. So no first-party code is compiled out
    or changed in the fuzz build, and clang-tidy does not need a separate
    release run. Re-check if first-party code gains a build-variant
    conditional.
  - Locally, clang-tidy 18 cannot parse GCC 16's libstdc++. It was run with
    Ubuntu 24.04's libstdc++ 14 headers (`-nostdinc++ -isystem ...`), which
    matches what CI sees. It was clean with clang-tidy 18.1.1 and 18.1.8. A
    mutation (unbraced `if`) makes the script fail with exit 123.
  - CI checks formatting with clang-format 18 (`tools/lint/check-format.sh`,
    `--dry-run --Werror`).
- **Local CI** (`tools/ci/run-local.sh`): runs every CI job in an
  `ubuntu:24.04` container (`tools/ci/Dockerfile`) with the packages
  the workflow installs. It adds g++-14, because the runner image ships it
  and Clang 18 builds against the newest libstdc++ it finds. `tools/ci/jobs.sh`
  mirrors the job steps of `ci.yml` and must be kept in step with it. Known
  differences from the runner: CMake is Ubuntu's 3.28.3 (the project's
  minimum) instead of the runner's newer preinstalled CMake, and a container
  cannot lower `vm.mmap_rnd_bits` (a host-wide setting). If TSan fails for that
  reason, `TSAN_LAUNCH="setarch -R"` disables ASLR for the tsan tests only.
  *Corrected 2026-12-04:* that wrapper cannot run in the local CI container.
  `setarch -R` calls `personality(ADDR_NO_RANDOMIZE)`, which Docker's default
  seccomp profile refuses ("setarch: failed to set personality ...: Operation
  not permitted"), so the tsan job fails before any test runs. Leave
  `TSAN_LAUNCH` unset for `run-local.sh`: both tsan jobs pass in the container
  without it on the development host (GCC 13 and Clang 19, 2026-12-04). The
  variable only helps when `jobs.sh` runs directly on a host that allows
  `personality`.
  *Added 2026-12-01 (M5, decision 0016):* the `netns` job runs on its own
  (`tools/ci/run-local.sh netns`) in a `--privileged` container as root, and
  it loads the `wireguard` and `sch_netem` modules into the **host** kernel,
  where they stay after the container exits.
- **Test counts differ by preset on purpose.**
  `UbsanGate.UnlistedAlignmentReportHalts` checks that an unlisted UBSan
  alignment report halts the process, so it is built only when UBSan is on
  (asan, fuzz). Every other test runs in every preset, including the
  liburcu alignment regression test (decision 0002).

## M0 gate

M0 is complete only when CI is green on all of:
- GCC 13: debug, release, asan, tsan
- Clang 18: debug, release, asan, tsan
- i386 (GCC 13, `-m32`)
- fuzz (Clang 18, libFuzzer)
- clang-tidy 18
- clang-format 18 (`--dry-run --Werror`)

## Not done in M0

- No `netns` CI job yet. The first such test arrives in M5.
