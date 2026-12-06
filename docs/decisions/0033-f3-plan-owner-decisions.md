# 0033: Feature 3 plan, owner decisions of 2026-12-06

**Status:** owner decisions, 2026-12-06, made when the milestone plan for
Feature 3 was approved.

1. **The Feature 3 netns tests get their own CMake label and test preset,
   run as a third CI job.**
   - They do not join the `netns` or `netns-slow` jobs. Those take about
     25 and 22 minutes after decision 0024's 8/8 split.
   - Each job's `timeout-minutes` is decided in M2, from measured run
     times, when the first of these tests lands.
   - Tests over 2 minutes still carry `slow` (§11.3). Whether `slow`
     Feature 3 tests go to a fourth job or into the third is decided in
     M2 on the same basis.
2. **M5's per-packet gate uses decision 0029's method.**
   - The method is Feature 2's total as `baseline_report.py` counts it:
     engine, rt, os, liburcu and vdso symbols, user-mode cycles. It is
     measured at W = 1 on mains power, as the median of five profile-only
     `run.sh baseline` runs, against send ≤ 85 and receive ≤ 160 cycles
     per packet.
   - §13's wording, "over the Feature 1 baseline", is read as this method.
   - Feature 3's own delta (≤ 1 cycle per packet) is the difference
     between that total before and after Feature 3, by the same method.
3. **The strict local rekey rule stays.**
   - When a rekey or lifecycle stream test fails, it prints the engine's
     `socket_drops` (decision 0028) next to the kernel's `RcvbufErrors`.
     A failure caused by receive-buffer overflow (CF-6) is then
     recognisable at a glance.
   - The rule is neither relaxed nor skipped.
   - Implemented in M2 and noted in its decision. Today `run.sh` already
     prints the kernel's counts on loss (decision 0027); M2 adds the
     engine's figure from its summary.
4. **The design defaults are confirmed as written.** The owner confirmed
   "Q1–Q10". The Feature 3 document numbers its assumptions A1 to A10
   (§0), so this is read as A1 to A10. They are no longer assumptions, and
   §0 now says so.
   - Confirming them does not settle decisions 0030 and 0031. Those
     report places where §4.5 and §8.3 differ from WireGuard, and do not
     change A1 to A10.
