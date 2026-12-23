# 0042: Feature 4, owner answers to the M3 questions

**Status:** owner decisions, 2026-12-10.

1. **0037:** its kernel numbers are the measured record, not a pass. The
   M1 targets they miss (segmenter 45 against 20, coalescer 40 against
   25 cycles) are revisited in M5.
2. **Coalescer key (C1):** the 5-tuple, with the TCP ack as a merge
   condition rather than part of the key. Accepted.
3. **M1 before M0:** accepted.
4. **A2:** single packets keep flags 0 on the TUN write. Accepted.
5. **0040 and 0041 deviations:** not reviewed yet. They stay as built
   and are listed in each milestone summary until reviewed.
6. **0039 F1:** Feature 1's `InnerIpv4` is tightened to IHL ≥ 5, in its
   own commit with a test.
7. **CI-kernel probe (0038) and real-NIC D3(f):** not blocking M4. The
   probe runs when the owner pushes; D3(f) is checked in the optional
   M5 phone trial.
8. **The 207 TCP retransmits of 0041:** investigated as the first step
   of M4.
9. **0036 Part B (B3, B14):** no answer yet; unchanged.
