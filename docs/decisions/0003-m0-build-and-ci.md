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
  Clang 17) on `ubuntu-24.04`, so the floor stated in CLAUDE.md is what
  gets tested. `actions/checkout` is pinned by commit SHA. The tsan job
  lowers `vm.mmap_rnd_bits` to 28 because TSan's shadow layout fails with
  the runner kernel's default ASLR entropy.

## Not done in M0

- `.clang-format` / `.clang-tidy` are listed in feature 1 §8, but M0 does not
  require them and their contents are style choices for the owner.
- No `netns` CI job yet. The first such test arrives in M5.
