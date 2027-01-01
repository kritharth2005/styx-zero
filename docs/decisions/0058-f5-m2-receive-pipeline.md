# 0058: Feature 5 M2, the receive pipeline, the stall test and A3

**Status:** M2 code complete, 2026-12-25. Both items below have provisional
picks, and the W = 2 cost and the drop limits are tuned, in 0059. **Two items
for the owner:**
- the stall test (§11.3) failed as specified, and I replaced the trial with a
  per-peer share that drops the stalled peer's packets (A1, below);
- `commit()` costs 22 to 24 cycles a packet, above A3's bar of 15, so run
  commit (§6.4) may be built. That needs the owner's yes.

## What was built

| Spec | Where |
|---|---|
| §2 stages 1 to 3 on receive | `engine/worker.cpp` (`on_data`, `close_job`, `retire_job`, `commit_one`) |
| decrypt split for stage 1 and stage 2 | `SessionTable::prepare` (steps 2 to 5), `SessionTable::open` (step 6); `decrypt` = both |
| §3 jobs, §5.1 slots, §4 deque | `engine/rx_pipeline.hpp` (`RxPipe` in each `WorkerSlot`: table, packets, deque, sleep flag) |
| §4 stealing, doorbells | `steal_one`, `wake_helper`; the owner's sleep flag is seq_cst against the done flags |
| §5.3 | the replay pre-check is in `prepare`; tag failures are marked in stage 2 and dropped in stage 3 |
| §7 orderly stop | `stop_rx`: the owner runs its queued jobs and waits for stolen ones |
| §8 | `PoolLarge` default 256 |
| §9 counters | `jobs_inline`, `jobs_offloaded`, `jobs_stolen`, `steal_attempts_empty`, `inflight_full`, `doorbells_rung`, plus `inflight_peer_full` (A1); logged on a new `pipeline-summary` line, because `worker-summary` is at the log's length limit |
| §4 StealAlways, §11.3 stall | testhooks `--test-steal-always`, `--test-stall-peer P --test-stall-ms N` |

## How it differs from the spec

1. **W = 1 skips the pipeline.** With no helper, each packet is opened and
   committed at once, as in Feature 4 (§1 rule 3). StealAlways forces the
   pipeline at W = 1 too.
2. **Jobs never span a drain.** The open job closes when the `recvmmsg`
   drain ends. The owner then takes back whatever no helper took, and runs it.
3. **Buffers carry a reference count**, kept only by the owner: one for the
   receive, one per packet in a job or waiting for the TUN flush. A GRO
   buffer's packets can then be in several jobs.
4. **Keypairs across `epoll_wait`:** while slots are open, the owner holds an
   RCU read section (`rx_hold_`), so a keypair captured in stage 1 outlives a
   stolen job (invariant 6). Helpers steal inside their own wakeup's section.
5. **One doorbell per backlog.** A helper rings the owner only when the
   deque is empty after its job, not after every job (seq_cst emptiness check).
6. **The misrouted check comes before the AEAD.** A misrouted packet is still
   dropped and counted as `misrouted`.
7. **Drop reasons.** Accept and reject are identical to Feature 4
   (`SessionsTest.StagedReceiveMatchesDecryptAndCommit`). Two copies of one
   counter in the same job both pass the pre-check, so the second is refused
   at commit. A forged second copy counts as `auth_failed`, not `replay`.

## A1: the stall test

Three kernel peers A, B and C share owner worker 1 of 2. A sends TCP at
300 Mbit/s, and B and C ping through the engine. Helpers that steal A's job
sleep 10 ms, at most once every 100 ms.

- **As specified (one table, 16 slots, wait when full):** B's and C's p99 went
  up by **9.9 ms**. A's later jobs filled all 16 slots behind the stalled
  one, so stage 1 waited.
- **Replacement, behind the same interface:** each peer gets at most 8 slots
  while it has helpers. At its share, it waits up to 50 µs for its helpers,
  then its packets are dropped (`inflight_peer_full`). Once a peer has timed
  out, its packets are dropped without waiting until it is back under its
  share. I did not build per-peer rings: they face the same choice when a
  ring fills (drop, or stop reading the socket for every peer), and the
  share keeps memory fixed.
- **Result:** the stall test and the SCHED_IDLE plus CPU-hog variant passed
  in 6 runs out of 6.
  - B's and C's p99 changed by −570 to +30 µs (limit +100).
  - Peer A lost 7,000 to 8,100 packets per 12 s run (119 stalls), and TCP
    retransmitted them.
- **Noise:** the debug engine's baseline p99 is 1.7 to 3.0 ms, so the 100 µs
  limit is a comparison of noisy numbers. Expect the test to be flaky on
  shared CI.
- **Cost under normal load:** W = 4 engine to engine dropped 9 and 16 packets
  in 20 s, when a helper took longer than 50 µs.

## Measurements (release, engine to engine, veth with GRO, mains)

| | W = 1 | W = 2 | W = 4 |
|---|---|---|---|
| CF-4 receive (target 157 + handoff, cap 165) | **136** | 228 to 239 | not run |
| CF-4 send (target 86) | **81** | 73 to 83 | not run |
| single flow, Gbit/s | 6.6 | 6.9 | 6.1 to 6.8 |

- At W = 2 the owner wakes once per GRO message (8 packets per wakeup,
  against 105 at W = 1), because helpers do its AEAD and its drains end
  sooner. That wake and loop cost is the handoff cost (`loop()` alone is
  55 cycles a packet). It is over the 165 cap. M3 and M5 must cut it; the
  lever is fewer owner wakeups (memoise per drain, §14).
- Throughput cannot show the receive pipeline yet: the sending engine still
  encrypts on one core until M3.

## A3

`SessionTable::commit` measured 22.5, 23.5 and 23.7 cycles a packet at
W = 1. That is above about 15, so §6.4 run commit qualifies. It is **not
built**: A3 needs the owner's decision.

## Tests

- Unit tests: `SessionsTest.StagedReceiveMatchesDecryptAndCommit` (prepare,
  open on 4 threads, commit in order; matches decrypt and commit, with
  duplicates, swaps and a forged tag).
- netns:
  - every existing test passes on the pipeline;
  - new `NetnsSteal.*`: the engine matrix at W = 1, 2 and 4 with
    StealAlways, 0048's three tests, GRO, and the two stall tests.
- netns full run: 92 of 93 passed. `Netns.wggo.cookie.styx_initiates` (the test
  peer, under-load timing) failed once and passed alone.
- Presets:
  - debug, asan and tsan pass on GCC 13 and Clang 19, and i386 passes.
  - Both release builds fail only `TimerWheelJump` (a 10 ms gate). It takes
    8 ms alone, and it was already known to fail under load.
- clang-tidy, with and without fault points, and clang-format are clean on
  the changed files.
