# 0045: Feature 4, owner answers on the M5 baselines

**Status:** owner decisions, 2026-12-23. Answers to 0044.

1. **CF-4:** M5 stays open. Work on the segmenter and the per-batch
   receive path first, then measure again.
2. **Throughput 3×:** not accepted as 2.1× and 1.75×, and not reachable
   in Feature 4: the AEAD is about 90% of the worker's cycles (4,160 of
   about 4,600 for a 1,420-byte packet), so removing every other cycle
   gains about 10%. The 3× target moves to Feature 5's gate, with its
   parallel crypto started right after Feature 4. Meanwhile, two AEAD
   probes:
   - **Key block on the scalar ChaCha20.** EverCrypt runs the Vec256
     code, which computes 8 blocks to use the one Poly1305 key block:
     786 cycles against 481 on the scalar code (P-core, user cycles).
     Try composing the AEAD from HACL*'s verified parts to save that.
   - **libjade's verified AVX2 ChaCha20 and Poly1305,** measured on this
     machine against HACL*.
3. **Send syscalls (0.092 against 0.05):** not answered yet.
