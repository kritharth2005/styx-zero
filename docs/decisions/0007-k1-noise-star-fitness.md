# 0007: K1, Noise\* fitness: hand-written handshake on vendored HACL\*

**Status:** closed (2026-11-24). The hand-written C++ handshake reproduces
every handshake golden vector byte for byte (decision 0014,
`tests/session/handshake_vectors_test.cpp`).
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
docs/ENGINEERING.md), or vendoring a second, older HACL\* next to ours. Each costs more
than the roughly 300 lines §2.2 needs. Criterion (b) was therefore not
pursued.

## Outcome

- **Primary path (owner, 2026-11-24):** write the IKpsk2 handshake by hand
  in `src/styx/session/` on the C++ wrappers over the vendored HACL\*
  primitives (M2), following §2.2.
- **Closing K1:** the hand-written handshake must reproduce every handshake
  golden vector in `tests/vectors/` byte for byte (M3's done-when). Closed
  on 2026-11-24 by commit `3f30c82`: through the real `HandshakeEngine`,
  both messages of the zero-PSK, non-zero-PSK and cookie vectors, the cookie
  reply, the retried initiation with mac2, the transport keys, and C and H
  after message 1 all match.
- **Oracle independence:** the vectors come from `tools/refimpl/`, written
  from the feature document alone in Python with the `cryptography`
  package and `hashlib`. It shares no code with the C++. The vectors are also
  cross-checked against wireguard-go (below). §10.1's cross-check against a
  real WireGuard capture (M5) remains the third oracle.
- Noise\* is no longer a dependency candidate for feature 1. Nothing from it
  is vendored.

## Cross-check against wireguard-go (added 2026-11-24, at the owner's request)

Both the Python oracle and the C++ are written by the same author from the
same document, so the handshake vectors are also checked against an
independent implementation before M2 builds on them.

`tools/xcheck/` runs a Go test inside wireguard-go at
`b3bc704ef0ee21a36298601a9e1e5ff90377ac52` (pseudo-version
`v0.0.0-20261024220952-b3bc704ef0ee`, verified by `go.sum`). The vectors'
static keys, PSK, ephemerals, sender indices and wall clock are injected
through three one-line edits, made where randomness and the clock enter the
handshake: the bytes `newPrivateKey` and `randUint32` read, and
`tai64n.Now()`. Each edit must match exactly once in the pinned source. The
protocol code is wireguard-go's own: KDFs, AEAD, MACs, TAI64N base and
rounding, message layout, mac1/mac2 and the cookie-reply XChaCha20-Poly1305.

For each of `handshake_psk_zero`, `handshake_psk_nonzero` and
`handshake_cookie`, wireguard-go:

- produces message 1 and message 2 equal to the vectors byte for byte;
- accepts the vector's messages (mac1, decryption, timestamp);
- has the vector's chaining key and hash after each message, on both sides;
- derives the vector's T1 and T2 with its own `KDF2`, and
  `BeginSymmetricSession` succeeds on both sides;
- for the cookie case, accepts the vector's cookie reply, decrypts the
  vector's cookie, and produces the retried initiation, mac2 included, byte for
  byte. The retry's clock is the first wall clock plus one 2^24 ns step (the
  Styx rule, §2.3).

**Result:** all three files pass (2026-11-24, Go 1.27.3 locally and the
pinned Go 1.27.4 in the `ubuntu:24.04` CI image).

**Negative controls** (each regenerates the vectors from a mutated
`styxref.py` into a temporary directory, and each was caught):

| Mutation | Detected at |
|---|---|
| TAI64N base 2^62 instead of 2^62 + 10 | message 1 differs (all files) |
| KDF built on keyed BLAKE2s instead of HMAC (§2.1's warning) | message 1 differs (all files) |
| PSK ignored in KDF3 | message 2 differs (non-zero PSK file only) |
| one flipped byte in a checked-in response | message 2 differs |

**Not covered:** the cookie value derived from the responder's secret. Spec
§2.4 and Linux feed the source port big-endian (`cookie.c:113`, `udp_hdr(skb)->source`, a
`__be16`). wireguard-go feeds `netip.AddrPort.MarshalBinary()`
(`conn/bind_std.go:114`), whose port is little-endian. Both interoperate,
since only the responder that made a cookie ever checks it. Styx follows the
spec, which matches the kernel.

CI runs this as the `xcheck` job, with Go pinned by `tools/ci/install-go.sh`
(go1.27.4, sha256 from go.dev). The local CI harness runs it too.
