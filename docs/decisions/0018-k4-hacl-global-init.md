# 0018: K4, HACL\* global initialisation (feature 2)

**Status:** checked. Recorded for feature 2 M0.
**Date:** 2026-12-03

## Context

Feature 2, Check K4: find the one-time CPU-feature initialisation entry
point in the vendored HACL\* distribution, and confirm that it is not safe
to call concurrently (the document assumes it is not). The engine runs it
in step 5 of the startup sequence (§8.1), before any thread starts.

## What was checked

The vendored source, `src/styx/crypto/generated/hacl/` at hacl-star
`504c2987` (decision 0001). Every C file that
`src/styx/crypto/generated/hacl/CMakeLists.txt` compiles was searched for
initialisation functions and for mutable file-scope state.

## Outcome

**The entry point is `EverCrypt_AutoConfig2_init()`** (`EverCrypt_AutoConfig2.c`).
It is the only global initialisation among the compiled files.

- It runs the Vale CPUID probes (`check_aesni`, `check_adx_bmi2`,
  `check_avx`, `check_avx2`, `check_osxsave`, `check_avx_xcr0`,
  `check_avx512`, ...) and stores each result in a file-scope
  `static bool cpu_has_*[1U]`. There are 11 such flags.
- On AArch64 and i686, `HACL_CAN_COMPILE_VALE` is 0 and the function body
  is empty. NEON is chosen at compile time through `has_vec128_not_avx()`.
- The dispatchers read the flags on every call:
  `EverCrypt_Chacha20Poly1305_aead_{encrypt,decrypt}` through
  `has_vec256`/`has_vec128`, and `EverCrypt_Curve25519_*` through
  `has_bmi2`/`has_adx`.
- The only other mutable file-scope arrays are `_h0` in
  `Hacl_Hash_MD5.c` and `Hacl_Hash_SHA1.c`. They hold initial hash values
  and are only read. (Those files are linked only because `Hacl_HMAC.c`
  refers to them; decision 0010.)

**Not safe to call concurrently, as the document assumed.** The flags
are plain `bool`s, written without atomics, locks or fences. Two
concurrent calls write the same object without synchronisation, which is a
data race in C11, and so is one call made while another thread runs a
dispatcher. The values written are the same each time (CPUID is stable),
so on x86-64 the race would probably be harmless in practice. That is not
something to depend on: it is undefined behaviour, and TSan would report
it.

**When it runs today.** Feature 1 already calls it from two
`[[gnu::constructor]]` functions, in `aead.cpp` and `x25519.cpp`. These
run during static initialisation, before `main` and before any thread
exists. The call is idempotent: a second call writes the same flags.

## Decision

- `styx::crypto::init_cpu_dispatch()` (`src/styx/crypto/cpu_dispatch.hpp`)
  wraps the call. `styx-engine` calls it in startup step 5, on the
  control thread, before any other thread is started. The engine
  therefore does not depend on the constructors having run, for example
  if a later link stops pulling in `aead.cpp`.
- The constructors stay. Tests, benchmarks and tools that never call
  `init_cpu_dispatch()` keep the dispatch they have today.
- `DispatchTest.ExplicitInitIsIdempotent` checks that calling it after the
  constructors changes no flag.
- If a later HACL\* update adds other global state (for example an
  AVX-512 flag that a dispatcher reads), this check is redone, and the
  new entry points are called from `init_cpu_dispatch()`.
