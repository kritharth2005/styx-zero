# 0011: Minimum Clang raised from 18 to 19

**Status:** decided by the owner, 2026-11-24. docs/ENGINEERING.md updated. Supersedes
the floor (not the liburcu findings) of decision 0004.
**Date:** 2026-11-24

## Context

docs/ENGINEERING.md requires `std::expected` for fallible operations, and M2's crypto
wrappers are the first code to use it. In the local CI image (`ubuntu:24.04`
with the runner's packages), all seven Clang 18 jobs failed with
`no template named 'expected' in namespace 'std'`. GCC 13 and the i386 job
passed.

## What was checked (2026-11-24, in the CI image)

- libstdc++ 14's `<expected>` (`/usr/include/c++/14/expected:38`) declares
  `std::expected` only when `__cpp_lib_expected` is defined, which requires
  C++23 **and** `__cpp_concepts >= 202002L`. Clang 18 builds against
  libstdc++ 14, because the runner image ships g++-14 (decision 0003).
- `__cpp_concepts`: Clang 18.1.3 reports `201907L`, GCC 13 reports
  `202002L`, and Clang 19.1.1 reports `202002`.
- A three-line `std::expected` program fails to compile with clang++-18 and
  compiles and runs with clang++-19.
- Ubuntu 24.04 ships `clang-19` 1:19.1.1-1ubuntu1~24.04.2 (and clang-20).
  Decision 0004 already listed Clang 19.1.0 as passing liburcu's
  `__has_builtin` probe.

## Options considered

1. **Raise the floor to Clang 19 (chosen).**
2. Keep Clang 18 with libc++ 18. That works, but it means two standard
   libraries to support, and every C++ target, GoogleTest included, would
   have to agree on one.
3. A `styx::expected` stand-in. That contradicts docs/ENGINEERING.md and adds code to
   maintain.

## Outcome

- docs/ENGINEERING.md: "Clang 19+".
- `cmake/StyxToolchainCheck.cmake` fails configure on Clang < 19 and points
  here.
- CI, the local CI image and `tools/ci/jobs.sh` use clang-19, llvm-19,
  libclang-rt-19-dev, libfuzzer-19-dev, clang-tidy-19 and clang-format-19.
  clang-tidy has to move too: its Clang 18 front end would hit the same
  `<expected>` problem. clang-format moves with it, so one LLVM version is
  installed.
- The text of decision 0003 still describes the M0 setup with version 18. It
  is history; this record supersedes it where they differ.
