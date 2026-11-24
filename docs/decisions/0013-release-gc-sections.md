# 0013: Release builds drop unreferenced code (--gc-sections)

**Status:** decided by the owner (2026-11-24).
**Date:** 2026-11-24

## Context

HACL\*'s HMAC-BLAKE2s (`Hacl_HMAC.c`) also defines HMAC over SHA-1/2/3, MD5
and BLAKE2b, so those hashes are compiled and, without help, linked into
every binary that uses HMAC (decision 0010). Styx never calls them.

## Decision

Release builds compile with `-ffunction-sections -fdata-sections` and link
with `-Wl,--gc-sections` (`cmake/StyxRelease.cmake`). The flags go through
`CMAKE_<LANG>_FLAGS_RELEASE`, so they also reach vendored HACL\* and
liburcu's own configure (checked: its `CFLAGS` carries them).

Chosen over LTO. On dead code the effect is the same. It works the same way
on GCC and Clang, needs no LTO-aware archiver for the static libraries
(liburcu is built by its own make), and does not change code generation
across translation units, which would be one more thing to verify for the
crypto and the hot path.

The other build types (debug, asan, tsan, fuzz, i386) are unchanged. They
are for checking, not shipping.

## Verification (2026-11-24, `tests/styx_crypto_test`, release preset)

| | Unused-hash functions (`.text`) | HMAC-BLAKE2s | Binary `.text` |
|---|---|---|---|
| GCC 16, before | 121 (75,109 bytes) | 1,271 bytes | 979,145 bytes |
| GCC 16, after | 0 | 1,271 bytes | 693,357 bytes |
| Clang 19.1.1 (CI image), after | 0 | 898 bytes | n/a |

All tests pass in both. That includes `DispatchTest.InitialisedBeforeMain`,
so the `[[gnu::constructor]]` CPU-dispatch initialisers survive garbage
collection (`.init_array` entries are always kept).
