# 0010: M2 crypto wrappers over HACL\*

**Status:** decided for M2.
**Date:** 2026-11-24

## Context

Feature 1 M2 asks for C++ wrappers over HACL\* for every primitive in §2.1,
tested against RFC 7748, RFC 8439, RFC 7693 and the XChaCha draft. These are
the choices the document leaves open. Decision 0001 deferred one of them,
HMAC, to M2.

## Decisions

**Layout.** `src/styx/crypto/` holds `secret.hpp`, `error.hpp`, `aead.hpp`,
`x25519.hpp`, `blake2s.hpp` (HASH, MAC, HMAC), `kdf.hpp` and `xaead.hpp`, in
one static library, `styx::crypto`, an engine target built with
`-fno-exceptions`. HACL\* is a private dependency. Callers never include its
headers.

**HMAC-BLAKE2s is HACL\*'s `Hacl_HMAC_compute_blake2s_32`**, not HMAC
hand-built on HASH. §2.1 allows either. The verified one wins, because
verification is the cost HACL\* was chosen to remove. Read from the vendored
source: it uses fixed 64-byte stack blocks and calls only BLAKE2s, with no
allocation. Cost: `Hacl_HMAC.c` also defines HMAC over SHA-1/2/3, MD5 and
BLAKE2b, so those hash sources are now compiled to satisfy its references.
Styx never calls them. They are 73 KB of `.text` in a release build (GCC
16, `-O3`), against 1.2 KB for HMAC-BLAKE2s, or 236 KB against 1.8 KB in
debug. That is binary size only: the code is never
executed, so it costs no i-cache or hot-path time. If size ever matters,
`-ffunction-sections -Wl,--gc-sections` would drop them.

**CPU dispatch is initialised before `main`.** EverCrypt chooses
AVX2/AVX/portable ChaCha20-Poly1305 and BMI2+ADX/portable X25519 from flags
that stay false until `EverCrypt_AutoConfig2_init()` runs. Forgetting the
call fails silently: everything still works, but on the slowest path.
`aead.cpp` and `x25519.cpp` each run it as a `[[gnu::constructor]]`. A
program that links either one gets it, with no per-call check.
`DispatchTest.InitialisedBeforeMain` runs in its own process with no explicit
init and compares the flags with `__builtin_cpu_supports`. It fails with the
constructors removed (negative control, 2026-11-24).

**In-place AEAD.** The scalar, SIMD128 and SIMD256 HACL\* AEADs all document
in-place encryption and decryption. On failure the output, here the
ciphertext itself, is left unchanged. The wrappers take one `data` span,
plus the tag as a separate span, so §5's "encrypt in place with headroom and
tailroom" and §6.1's "a forged packet changes nothing" map straight onto
them. `AeadTest.FailedDecryptionLeavesTheBufferUnchanged` checks the second.

**Per-call overhead.** `aead_encrypt` and `aead_decrypt` are out-of-line
functions, which add one call and a 12-byte nonce build per packet, a few
nanoseconds. At 1420 bytes the AEAD itself takes roughly a microsecond, so
the wrapper is well under 1 % of it. This is an estimate, not a measurement;
M4's micro-benchmark measures it. The batch API of §5 (one dispatch per
batch) is M4 work built on these calls.

**Secrets.** `Secret<N>` (with `SecretKey32 = Secret<32>`) stores its bytes
inline, is non-copyable, and zeroizes through `Lib_Memzero0_memzero0`
(`explicit_bzero` on Linux; decision 0001) on destruction, on `wipe()` and
when moved from. Functions that produce secrets (DH, KDF, HChaCha20) write
into caller-owned `SecretKey32` out-parameters rather than returning them, so
no temporary copy is left behind unzeroized. KDF intermediates (τ0 and the
`τ(i−1) ‖ i` block) and the HChaCha20 state are zeroized before returning.
The first KDF output may alias the key, because the handshake overwrites
the chaining key in place. `KdfTest.FirstOutputMayAliasTheKey` covers this.

**Deferred to M4:** the mlocked, `MADV_DONTDUMP` slab of §4.3. It holds
keypairs and is sized from the peer count, so it belongs with the keypairs.
`Secret` does not allocate, so a slab can store it as is.

**HACL\* never gets a null pointer.** An empty `std::span` may have a
null `data()`. HACL\* passes its inputs to `memcpy` and does pointer
arithmetic on them even at length 0, and both are undefined behaviour in C for a
null pointer. UBSan (asan preset) found this for an empty hash input and an
empty HMAC key. `detail::in()` substitutes a valid dummy pointer for empty
inputs. The AEAD does the same for an empty `data`, which is the keepalive case.

## Tests (tests/crypto/)

| Primitive | Known answers |
|---|---|
| X25519 | RFC 7748 §5.2 (both vectors; 1 and 1,000 iterations), §6.1; all-zero results rejected for u = 0, u = 1 and an order-8 point |
| ChaCha20-Poly1305 | RFC 8439 §2.8.2, Appendix A.5 (through the counter nonce) |
| BLAKE2s | RFC 7693 Appendix B, and the Appendix E self-test (on HACL\* directly, at every size it uses) |
| MAC, HMAC, KDF1..3 | `tests/vectors/primitives.json` (Python `hashlib`/`hmac`) |
| HChaCha20, XAEAD | draft-irtf-cfrg-xchacha-03 §2.2.1, A.3.1; the cookie-reply golden vector |

The long RFC hexdumps were extracted with a script, and each extraction was
checked against Python's `cryptography` (RFC 8439 §2.8.2 must encrypt to the
printed ciphertext and tag, and A.5 must decrypt to the printed plaintext)
before being copied into the tests.
