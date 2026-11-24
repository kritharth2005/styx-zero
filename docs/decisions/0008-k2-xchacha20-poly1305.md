# 0008: K2, XChaCha20-Poly1305 is HChaCha20 plus HACL\* ChaCha20-Poly1305

**Status:** decided. Python side done in M1; C++ side is M2.
**Date:** 2026-11-24

## Context

Feature 1, K2: the cookie reply (§1.4) encrypts with XAEAD
(XChaCha20-Poly1305). Check whether the pinned HACL\* has it. If not,
implement HChaCha20 and compose it with HACL\*'s ChaCha20-Poly1305, tested
against the IETF CFRG XChaCha draft's test vectors.

## What was checked

- **HACL\*** at `504c2987` (decision 0001), the vendored
  `src/styx/crypto/generated/hacl/`: no HChaCha20 or XChaCha20 (no
  `hchacha` or `xchacha` anywhere in the dist). First noted in decision 0001.
- **Python `cryptography`** (used by `tools/refimpl/`) has
  ChaCha20-Poly1305 but no XChaCha20-Poly1305 or HChaCha20 either.
- **Test vectors:** draft-irtf-cfrg-xchacha-03
  (https://www.ietf.org/archive/id/draft-irtf-cfrg-xchacha-03.txt), §2.2.1
  (HChaCha20 block function) and Appendix A.3.1 (AEAD_XCHACHA20_POLY1305,
  with ciphertext and tag).

## Outcome

XAEAD is built as the draft's §2.3 describes:

```
subkey = HChaCha20(key, nonce24[0:16])
XAEAD(key, nonce24, pt, ad) = ChaCha20-Poly1305(subkey, 4 zero bytes ‖ nonce24[16:24], pt, ad)
```

HChaCha20 is the ChaCha20 block function with the 16-byte nonce in words
12 to 15, 20 rounds, no final addition of the input state. It returns words
0 to 3 and 12 to 15, little-endian.

- **M1 (done):** `tools/refimpl/styxref.py` implements `hchacha20` in pure
  Python and composes it with `cryptography`'s ChaCha20-Poly1305.
  `tools/refimpl/test_styxref.py` checks §2.2.1 and A.3.1 (encrypt, decrypt,
  and a corrupted tag rejected). The cookie-reply golden vector
  (`tests/vectors/handshake_cookie.json`) uses it.
- **M2 (to do):** `src/styx/crypto/xaead.hpp`. HChaCha20 is about 30 lines of
  C++ on top of HACL\*'s dispatched `EverCrypt_Chacha20Poly1305`, with the
  same two draft vectors written as tests first, then the cookie-reply vector.
  This is not on the data path (only cookie replies use it), so a scalar
  HChaCha20 is enough. The 32-byte subkey is secret material and is zeroized
  after use (invariant 6).
- This unverified HChaCha20 is the only hand-written cryptographic primitive in
  feature 1. It is covered by the draft's known answers and by the
  cookie-reply vector from the independent Python implementation.
