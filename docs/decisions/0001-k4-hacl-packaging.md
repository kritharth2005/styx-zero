# 0001: K4, HACL\* packaging and CPU dispatch

**Status:** decided. AVX-512 gap accepted by the owner for now (2026-10-19); revisit in feature 5.
**Date:** 2026-10-19

## Context

Feature 1, K4: choose the HACL\* distribution to vendor, and confirm it
provides runtime CPU dispatch for ChaCha20-Poly1305 (scalar, AVX2,
AVX-512 / NEON) and X25519 (with an ADX/BMI2 path).

## Candidates checked

| Distribution | Latest C code | Notes |
|---|---|---|
| `cryspen/hacl-packages` (CMake) | tag `c-v0.6.0`; last HACL\* sync merged 2024-06-18, last commit 2024-09-30 | Repackages upstream `dist/`; about two years behind upstream |
| `hacl-star/hacl-star` `dist/gcc-compatible` | commit `504c2987` on `main`, dist regenerated 2026-04-10 | Upstream source of truth; ships EverCrypt and Vale assembly; built with `configure` + Make |

Checked through the GitHub API (tags and commits) on 2026-10-19.

## Outcome: packaging

Vendor upstream `hacl-star` `dist/gcc-compatible` at commit
`504c2987452f87fe44bce9b9f12e19d6e051761f`. The generated code is the
same in both distributions; `hacl-packages` adds only a CMake wrapper, and its
code is two years older. Upstream's `configure` is replaced by a
small CMake file (`src/styx/crypto/generated/hacl/CMakeLists.txt` and
`config.h.in`) that reproduces its per-target decisions for x86-64,
AArch64 and i686. That CMake file is hand-maintained; the generated files are
copied unmodified by `tools/regen/vendor-hacl.sh`.

The whole C dist is vendored (4.1 MB) so later milestones can pick
primitives without re-vendoring. Only the files feature 1 §2.1 needs are
compiled.

## Outcome: dispatch, read from the vendored source

**ChaCha20-Poly1305:** `EverCrypt_Chacha20Poly1305_aead_{encrypt,decrypt}`
picks one of three implementations at runtime:

| Path | x86-64 | AArch64 | i686 |
|---|---|---|---|
| `Simd256` | if CPUID reports AVX2 (`has_avx2`) | not built | not built |
| `Simd128` | if CPUID reports AVX (`has_avx`) | always (NEON is mandatory in AArch64, chosen at compile time) | not built |
| scalar (`Hacl_AEAD_Chacha20Poly1305`) | fallback | not reached | always |

**X25519:** `EverCrypt_Curve25519_{scalarmult,secret_to_public}` uses
`Hacl_Curve25519_64`, the Vale-verified inline assembly, when CPUID reports
**both BMI2 and ADX**, and otherwise the portable `Hacl_Curve25519_51`. On AArch64
and i686, only `_51` is built.

The vector ISA flags (`-mavx`, `-mavx -mavx2`, `-march=armv8-a+simd`) are
applied only to the SIMD translation units, as upstream's Makefile does. If
they were global, the compiler could emit AVX2 in scalar code and fault on the
CPUs dispatch is meant to protect.

Verified at runtime on the dev machine (i7-12700H: AVX2, BMI2, ADX, no
AVX-512) by `HaclVendoredTest.CpuDetectionIsConsistent` under debug, release,
asan and tsan: `vec128=1 vec256=1 bmi2_adx=1`.

## Gap: no AVX-512 ChaCha20-Poly1305 (accepted for now)

K4 lists AVX-512 as an expected path. **HACL\* at this commit has no AVX-512
ChaCha20-Poly1305.** `EverCrypt_AutoConfig2` detects AVX-512
(`has_avx512`), but no Chacha20, Poly1305 or AEAD `Vec512`/`Simd512`
implementation exists, and the EverCrypt dispatcher's best path is
`Simd256`. `hacl-packages` has the same generated code, so switching
distributions does not help.

Mechanism of the cost: Simd256 processes 8 ChaCha20 blocks (512 bytes) per
pass over 256-bit registers. An AVX-512 implementation processes 16 blocks
per pass and can use `vprold` rotates instead of shuffle-based rotates, so on
cores with full-width 512-bit units it needs fewer instructions per byte. No
speed-up figure is claimed here: none has been measured on Styx's
hardware. M4's micro-benchmark provides the AVX2 baseline any comparison needs.

Options for the owner:
1. Accept AVX2 as the top x86-64 path for feature 1 (no code change). Revisit
   with feature 5 (parallel crypto pipeline) using measured numbers.
2. Add an unverified AVX-512 implementation behind the same dispatch. That
   would weaken the "verified crypto" property the dependency was chosen for.

**Decision (owner, 2026-10-19): option 1.** AVX2 (`Simd256`) is the top
x86-64 ChaCha20-Poly1305 path for now. **Revisit in feature 5 (parallel
crypto pipeline)**, with measured numbers: AVX2 cycles per byte from the
M4/feature 5 micro-benchmarks at 64, 512 and 1420-byte payloads, on
AVX-512-capable hardware, compared against a candidate AVX-512
implementation. Any AVX-512 path must also state what it does to the
"verified crypto" property.

## Other observations (for later checks, not decided here)

- **K2:** this HACL\* has no HChaCha20 or XChaCha20-Poly1305 (no match for
  `hchacha`/`xchacha` in `dist/gcc-compatible`). K2's fallback (HChaCha20 on top of
  HACL\* ChaCha20-Poly1305) will be needed. Record it formally in M1.
- **HMAC-BLAKE2s:** `Hacl_HMAC_compute_blake2s_32` exists, but `Hacl_HMAC.c`
  also links SHA-1/2/3 and MD5. It is not compiled in M0. M2 decides between it and
  building HMAC on HASH (§2.1 allows either).
- **Zeroize:** `Lib_Memzero0_memzero0` calls `explicit_bzero` on Linux
  (glibc ≥ 2.25), which satisfies invariant 6's "non-elidable" requirement.
- `lib_memzero0.h` has no `extern "C"` guard; C++ includers must wrap it.
- All vendored `.S` files carry `.note.GNU-stack`; the linked test binary has
  a non-executable stack (`readelf -l`: `GNU_STACK RW`).
