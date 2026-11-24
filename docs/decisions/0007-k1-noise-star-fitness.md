# 0007: K1, Noise\* fitness: hand-written handshake on vendored HACL\*

**Status:** path decided by the owner (2026-11-24). K1 closes when the C++
handshake (M3) reproduces every handshake golden vector byte for byte.
**Date:** 2026-11-24

## Context

Feature 1, K1: use Noise\*-generated C for `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`
only if (a) it produces messages byte-identical to the golden vectors and (b)
its API exposes the two transport keys after `Split()`. Otherwise, write the
handshake by hand on HACL\* primitives and hold it to the same tests.

## What was checked (2026-11-24)

`Inria-Prosecco/noise-star` at `ca2a3643821cb1433caf1d104f4020534b0d52c6`
(last commit 2023-11-03, last push 2024-06-18). It ships pre-generated C for
this exact pattern and suite in
`noise-all/api-IKpsk2/IKpsk2_25519_ChaChaPoly_BLAKE2s/`
(`Noise_IKpsk2.c`, `IKpsk2.c`, `Hacl.h`).

The code was generated against a HACL\* from that time, and our vendored
HACL\* (`504c2987`, decision 0001) no longer has those names. The 18
`Hacl_*`/`EverCrypt_*` symbols it uses were compared against the vendored
headers:

- **3 present:** `Hacl_Curve25519_64_ecdh`, `Hacl_Curve25519_64_secret_to_public`,
  `Hacl_HMAC_compute_blake2s_32`.
- **15 missing**, among them `Hacl_Blake2s_32_blake2s` (now
  `Hacl_Hash_Blake2s_*`), `Hacl_Chacha20Poly1305_32_aead_{encrypt,decrypt}`
  (now `Hacl_AEAD_Chacha20Poly1305_*`), and the `Hacl_Streaming_Blake2_*` and
  `Hacl_Impl_Blake2_Core_*` types.

Two further problems:

- `Noise_IKpsk2.c:37` calls `Hacl_Curve25519_64_ecdh` directly. That is the
  BMI2/ADX assembly path, which decision 0001 builds only on x86-64, behind
  runtime CPU detection. The generated code would not link on AArch64 or the
  i686 CI build (A3), and it would fault on x86-64 CPUs without ADX.
- It hard-codes the scalar `_32` ChaCha20-Poly1305 and BLAKE2s. That is
  acceptable for a handshake, but it bypasses the dispatch chosen in K4.

Using it would mean regenerating it from Noise\* sources with an F\* and
KaRaMeL toolchain matching our HACL\*, patching generated code (forbidden by
CLAUDE.md), or vendoring a second, older HACL\* next to ours. Each costs more
than the roughly 300 lines §2.2 needs. Criterion (b) was therefore not
pursued.

## Outcome

- **Primary path (owner, 2026-11-24):** write the IKpsk2 handshake by hand
  in `src/styx/session/` on the C++ wrappers over the vendored HACL\*
  primitives (M2), following §2.2.
- **Closing K1:** the hand-written handshake must reproduce every handshake
  golden vector in `tests/vectors/` byte for byte (M3's done-when). This
  record is updated with the commit that passes.
- **Oracle independence:** the vectors come from `tools/refimpl/`, written
  from the feature document alone in Python with the `cryptography`
  package and `hashlib`. It shares no code with the C++. §10.1's
  cross-check against a real WireGuard capture (M5) is the second oracle.
- Noise\* is no longer a dependency candidate for feature 1. Nothing from it
  is vendored.
