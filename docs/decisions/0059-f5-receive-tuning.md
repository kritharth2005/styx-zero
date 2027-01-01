# 0059: Feature 5, receive tuning before M3: W = 2 cost, drop limits

**Status:** built, 2026-12-25. Two picks are **provisional, not yet
confirmed by the owner** (the coordinator chose them while the owner was
away):
1. **Stalled helper (A1, 0058):** keep dropping only the stalled peer's new
   packets, and tune the limits so normal load drops nothing.
2. **Run commit (A3, §6.4):** not built. Build it only if M5 shows that the
   in-order stage limits throughput.

## Why

0058 left two gaps:
- W = 2 receive cost 228 to 239 cycles a packet (CF-4), above the owner's
  165 cap (0057);
- W = 4 lost 9 and 16 packets in 20 s to the per-peer share.

## Where the W = 2 cost went

A per-thread profile at W = 2 (owner 202, helper 30 cycles a packet) showed
two causes:
- cache lines moving between the two cores;
- an owner that woke far more often than at W = 1.

| Change | Where | Effect |
|---|---|---|
| Stage 2 writes one result mask per job, not a flag in each packet's entry | `RxJob::failed` | the helper only reads the entries, so they do not move back |
| The deque handle and the sleep flag each get their own cache line | `RxPipe` | the owner writes the flag every wakeup, and helpers read the handle |
| The owner skips `take()` when it pushed nothing since the last one | `take_own` | |
| An empty coalescer returns at once | `Coalescer::flush` | helper wakeups flush every time |
| Item lines are prefetched: for writing when a job opens, for reading when a job runs | `prefetch_items` | |
| **The owner no longer spins on a done job that waits behind its peer's open one** | `InflightTable::any_retirable` replaces `any_done` | owner wakeups fell from 672k to about 150k per profile |
| **J_min 16 → 32, T 1 → 2** | `rx_pipeline.hpp` | fewer, larger handoffs |
| A helper takes up to 8 jobs per wakeup | `steal_burst` | no measured gain alone; kept for backlogs (T = 2) |

The spin was a bug in M2. A done slot behind an open slot of its peer kept
the owner polling with `epoll_wait(0)` until the helper finished. The helper
that finishes the earlier slot already rings a sleeping owner, so the owner
can sleep.

J_min and T trials, same build otherwise (W = 2, CF-4 receive):

| J_min, T | CF-4 receive | single flow |
|---|---|---|
| 16, 1 | 206 to 209 | 6.5 to 6.9 Gbit/s |
| 32, 0 | 185 to 192 | |
| 32, 1 | 163 to 173 | 6.6 to 6.8 Gbit/s |
| **32, 2** | **155 to 161** | |
| 64, 1 | 136 (the helper got almost no jobs) | |

Throughput is the same for every setting. The sending engine still encrypts
on one core, so the receiver cannot show a gain until M3 (0058). J_min and T
therefore trade handoff cost against parallelism that this test cannot
show. M5 must recheck them once the send side is parallel.

## Drop limits

| Setting | W = 4 losses (`inflight_peer_full`) |
|---|---|
| 0058: 16 slots, 8 per peer, J_min 16 (128 packets in flight per peer) | 9 and 16 in 20 s, 239 in 60 s |
| 32 slots, 16 per peer, J_min 32 | 0 in 12 runs of 10 s |
| **32 slots, 8 per peer, J_min 32** (256 packets in flight per peer) | **0 in 12 runs of 10 s** |

The 50 µs wait stays, and so does the immediate drop for a peer that has
already timed out. With J_min = 32 the same 8 slots hold twice the packets.
32 slots leave room for four peers at their share.

## The stall test is flaky on both builds

The stall test runs jobs of one packet (StealAlways), so J_min does not
change it. It compares two p99s of 3,000 pings from the debug engine. The
baseline p99 itself ranges from 1.3 to 16 ms between phases.

| Build | Failures of the plain stall test (limit +100 µs) |
|---|---|
| M2 (9d39221), in alternation with today's | 2 of 16 |
| today's, 16 per peer | 3 of 29 |
| today's, 8 per peer (built) | 2 of 8 |
| SCHED_IDLE variant, today's | 0 of 8 |

The failures read +160 to +1,030 µs, with p50 unchanged. The other runs read
−1,420 to +80 µs. The test needs a sturdier measure, such as a median of
several runs or a release engine. That change is the owner's call, so I left
the test as it is.

## Measurements (release, engine to engine, veth with GRO, mains)

| | W = 1 | W = 2 | W = 4 |
|---|---|---|---|
| CF-4 receive (cap 165) | 133 to 135 | **155 to 161** | |
| CF-4 send (cap 95) | 74 to 78 | 74 to 78 | |
| single flow, Gbit/s | | 6.6 to 6.9 | 7.0 to 7.6 |

## Tests

- New unit test: `InflightTableTest.AnyRetirableSkipsDoneSlotsBehindOpenOnes`.
- Presets: debug, asan and tsan pass on GCC 13 and Clang 19; release passes
  on Clang 19; i386 passes. Release on GCC 13 fails only `TimerWheelJump`
  (the known 10 ms gate under load, 0058).
- clang-tidy (with and without fault points) and clang-format are clean on the
  changed files.
- Stall tests: see above.
