# 0004: Minimum Clang raised from 17 to 18

**Status:** decided by the owner, 2026-10-19. docs/ENGINEERING.md updated. The floor is now Clang 19 (decision 0011, 2026-11-24); the findings below still stand.
**Date:** 2026-10-19

## Context

liburcu is built with `--enable-compiler-atomic-builtins` (decision 0002;
kept by the owner). That defines `CONFIG_RCU_USE_ATOMIC_BUILTINS` in the
installed `urcu/config.h`, so `include/urcu/uatomic/builtins.h` checks
`__has_builtin()` for nine `__atomic_*` builtins and `#error`s if any is
missing. That header is included by every translation unit that includes liburcu,
Styx's C++23 code among them.

## What was checked

Clang 17's preprocessor reports `__has_builtin(__atomic_store_n)` (and the other
`__atomic_*` builtins) as **false in C++20 and C++23 mode**, although the
builtins exist: `static_assert(__has_builtin(__atomic_store_n))` passes in the
same file. C mode and C++17 mode report them correctly.

Checked with the Clang frontends shipped in the PyPI `clang-tidy` wheels, using
two probes: a minimal `#if !__has_builtin(__atomic_store_n) #error` file, and
the exact configure probe in `cmake/StyxLiburcu.cmake`.

| Clang | C | C++17 | C++20 | C++23 |
|---|---|---|---|---|
| 17.0.1 | ok | ok | **false** | **false** |
| 18.1.1 | ok | ok | ok | ok |
| 18.1.8 | ok | ok | ok | ok |
| 19.1.0 | ok | ok | ok | ok |
| 23 (CLion bundle) | ok | — | ok | ok |

CI uses Ubuntu 24.04's `clang-18` (18.1.3), which falls between two verified
18.1 releases.

Note: a `#warning` in each branch of `#if` is **not** a valid probe on
Clang 17 in C++23 mode, because it also emits `#warning`s from skipped branches.
The probes above use `#error`/`static_assert` instead.

Update 2026-11-18:
- **Probe rewritten.** The configure probe now has one `#if !__has_builtin(x)`
  block per builtin, with no line continuations, to avoid CMake's CMP0219
  warning. It tests the same nine builtins in the same C and C++23 modes.
  Verified: GCC 13 and Clang 18 pass, and a fake required builtin fails
  configure with both.
- **Clang 17.0.6 does not show the bug.** Ubuntu 24.04's `clang-17`
  (17.0.6) reports all nine builtins correctly in C++17/20/23, with both the
  old and the new probe, so the bug seen on 17.0.1 is gone there. The floor
  stays at 18, enforced by `cmake/StyxToolchainCheck.cmake`, until the owner
  decides otherwise.

## Outcome

- docs/ENGINEERING.md: "Clang 18+" (was 17+).
- `cmake/StyxToolchainCheck.cmake` fails configure on Clang < 18 with
  "Clang 18+ required", before any liburcu header is compiled.
- `cmake/StyxLiburcu.cmake` adds a configure-time check, in C and in C++23,
  that `__has_builtin` reports every `__atomic_*` builtin liburcu's header
  requires. This catches the problem on any compiler, not only Clang 17.
- CI: every Clang job (preset matrix, fuzz, clang-tidy) uses Clang 18. The
  i386 job is GCC only. clang-tidy is 18 as well.
- The M0 gate is GCC 13, Clang 18, i386 and fuzz, all green in CI (plus
  clang-tidy). See 0003.

## Alternatives rejected

- Keeping Clang 17 with a second liburcu patch to skip the `__has_builtin`
  checks. That is one more vendored patch to carry forward.
- Dropping compiler atomic builtins. liburcu's TSan annotations would then
  not take effect.
