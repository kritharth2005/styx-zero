# 0047: Feature 4 M5 closes; one-pass AEAD

**Status:** owner decisions, 2026-12-23. Answers to 0046 and the 0045
AEAD probe.

## 1. CF-4

The 50-cycle target moves to Feature 5, with the per-batch decrypt and
commit (a SessionTable interface change) and a segmenter restructure that
it needs (0046). Feature 4 closes with regression limits on the bulk
shape, engine to engine: **send ≤ 100, receive ≤ 165** cycles per packet,
counted as in 0044. The 3× throughput target is already Feature 5's (0045).

## 2. One-pass AEAD

EverCrypt's AVX2 AEAD runs the 8-block ChaCha20 once for the Poly1305 key
block and again for the message. `crypto/detail/aead_avx2.c` puts the key
block and the first 448 message bytes in one 8-block pass, through a
512-byte stack buffer, then runs the rest in place from block 8. Poly1305
is HACL*'s own `poly1305_do_256`, reached by including its generated file
with its two entry points renamed; no generated file is edited.

- **Same output:** RFC 8439 vectors, the golden vectors and a test against
  EverCrypt at every length 0 to 1,600, with and without AD.
- **Decrypt** checks the tag over the ciphertext, still in place, before
  writing anything, so a forged packet changes nothing (Feature 1 §6.1).
- **Dispatch:** used when EverCrypt reports vec256; otherwise EverCrypt as
  before. Built only where HACL* builds its AVX2 code (`STYX_AEAD_AVX2`).
  Where the last 512-byte chunk holds more than 448 bytes the one pass
  saves nothing, so those lengths call HACL*'s AVX2 AEAD directly.
- **Cycles** (P-core, user, empty AD; encrypt, then encrypt plus decrypt):

  | Bytes | HACL* | One pass |
  |---|---|---|
  | 64 | 1,809 / 3,714 | 1,119 / 2,288 |
  | 448 | 2,111 / 4,313 | 1,285 / 2,666 |
  | 1,000 | 3,143 / 6,411 | 3,116 / 6,353 |
  | 1,420 | 3,908 / 7,930 | 3,302 / 6,677 |

- **Engine** (M5 baseline, kernel WG peer, 3 runs, medians; 0044 before):
  process CPU 1.48 to 1.38 ns/byte sending, 1.67 to 1.56 receiving; TCP
  3.45 to 3.60 Gbit/s sending, 4.47 to 4.65 receiving. CF-4 does not count
  the AEAD, so it is unchanged.
- **Tests:** unit 406 of 406 (GCC 13 debug), the crypto and handshake tests
  under the clang-19 fuzz build, clang-tidy clean on the changed files;
  netns 59 of 60. The one failure, `Netns.kernel.cookie.styx_initiates`
  ("the flood never put the responder under load"), fails 3 of 4 runs
  on this laptop at 16e182a too, before this change: the kernel responder
  is not loaded enough by the flood here. Left for CI.
