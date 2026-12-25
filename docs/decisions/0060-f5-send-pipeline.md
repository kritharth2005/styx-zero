# 0060: Feature 5 M3, the send pipeline

**Status:** built, 2026-12-26. Two follow-ups are recorded at the end:
1. **Reordering test (owner, 2026-12-25 21:06Z):** "Direct check at the
   tunnel". Built.
2. **Per-peer share in packets:** chosen by the coordinator while the owner
   was away. It refines the provisional A1 drop rule (0058, 0059), so it is
   **provisional, not yet confirmed by the owner**. Built.

## What was built

The send side now uses the same three stages as receive (0058) when W > 1.

| Stage | Where | What |
|---|---|---|
| 1, owner | `Worker::reserve`, `submit_tx` | reserves one counter block per job (§5.2), copies the plaintext into a slot of the peer's order |
| 2, owner or helper | `run_tx_job`, `SessionTable::seal` | header, padding and AEAD for the block |
| 3, owner | `retire_tx_job` | one GSO message (or singles) per job, in slot order; "first send since receive" once per job (§7) |

- `SessionTable::encrypt` is split into `reserve` and `seal`. `reserve`
  checks `REJECT_AFTER_MESSAGES` against the **last** counter of the block.
  A block that would cross it is not used: the packets are staged as for a
  missing keypair and `nonce_block_limit_stage` counts it.
- A send job is one GSO superpacket or one batch of singles: at most 64
  packets (`tx_job_max`), 32 slots, the same J_min = 32 and T = 2 as
  receive (0059).
- Helpers try the receive deque first, then the send deque.
- Only the owner touches a socket. A refused GSO send still falls back to
  singles of the same ciphertext before the next slot retires (0048).
- An orderly stop finishes open send jobs and flushes before exit.
- W = 1 keeps the old path: no table, no copy.
- Keepalives from the control thread use `reserve` and `seal` too, so the
  nonce log covers every counter.
- New counters on the pipeline-summary line: `tx_jobs_inline`,
  `tx_jobs_offloaded`, `nonce_block_limit_stage`.

## Measurements (release, engine to engine, veth with GRO, mains)

| | W = 1 | W = 2 | W = 4 |
|---|---|---|---|
| CF-4 receive (cap 165) | 133 to 139 | 154 to 160 | |
| CF-4 send (cap 95) | 76 | 79 to 84 | |
| single flow, Gbit/s (3 runs each way) | 6.6 to 7.1 | 6.8 to 6.9 | 6.8 to 7.1 |

Both caps hold. Throughput matches M2 (6.1 to 7.0 Gbit/s). The engine uses
about 10% of a core at this rate, so the owner never builds a backlog above
T and helpers got no send jobs (`tx_jobs_offloaded` 0 to 4 per run). The
veth test cannot show a parallel gain; M5 must measure it on a link where
the engine is the bottleneck. The StealAlways tests run every send job
through the deque, so the helper path is tested.

## Tests (§11.2)

| Item | Test | Result |
|---|---|---|
| Every netns test, also with StealAlways | `ctest -L netns`, 112 tests | 110 pass; the 2 StealAlways rekey failures are fixed by follow-up 2 |
| Bulk TCP both ways, no added reordering | `NetnsPipeline.w4.{kernel,wggo}.ofo` | pass with the direct check (follow-up 1) |
| Rekey under saturating TCP, StealAlways | `NetnsPipeline.w4.{kernel,wggo}.rekey-load` | pass, zero keypair drops |
| Nonce uniqueness, 60 s at W = 4 | `NetnsPipeline.w4.kernel.nonce` | pass: 173,935 blocks, 3,356,083 packets, no overlap |
| 0048's three tests with StealAlways | `NetnsSteal.w{1,2}.kernel.*` | pass |
| Add and remove peers under traffic | M4 (run-time peers are A2, built in M4) | not yet |
| Allocation guard | preloaded in every engine test | clean |

- New unit test: `SessionsTest.ReservedBlocksSealOnHelpers` (blocks
  sealed on 4 threads, decrypted in order; the limit check).
- Presets: debug, release, asan and tsan pass on GCC 13 and Clang 19, and
  i386 passes. Release on Clang 19 failed `TimerWheelJump` once (the known
  10 ms gate under load, 0058); it passed 10 of 10 alone.
- clang-tidy (with fault points and without) and clang-format are clean on
  the changed files.

## Reordering: the first rule failed on noise

The test counts `TcpExtTCPOFOQueue` on each receiver during bulk TCP both
ways, at W = 1 and then at W = 4. It fails if W = 4 reads more than W = 1.
Against wireguard-go both counts stay 0. Against the kernel the receiver at
A reads about 170 at either W.

Five runs of today's engine (A receives; B always 0):

| Run | W = 1 | W = 4 |
|---|---|---|
| 1 | 168 | 172 |
| 2 | 166 | 168 |
| 3 | 164 | 169 |
| 4 | 163 | 168 |
| 5 | 167 | 170 |

That looked systematic. A/B against two older engines, alternated, 4
rounds each:

| Engine | W = 4 − W = 1, per round |
|---|---|
| F4 (2acc3d9, no pipeline) | −5, +5, −7, −3 |
| M2 (aaaaaa9, receive pipeline only) | +8, +5, −2, +2 |
| M3 (today's) | +2, +3, +1, −5 |

The F4 engine has no pipeline, and it reads the same ~170 at W = 1 and the
same spread. So the count comes from the kernel and veth path, not from the
engine. Over all 9 runs of today's engine the median difference is +3.
That is inside the F4 spread of −7 to +5.

**Proposed rule (not chosen):** 5 paired runs (W = 1, then W = N). Fail
if the median of the paired differences exceeds 10, which is about 6% of
the ~170 floor and above the largest F4 difference of 7. A one-sided sign
test alone would not do: 5 of 5 positive has p = 0.03, and today's first 5
runs did that while the 9 together did not.

A sharper alternative is to measure the engine's own reordering. The
testhooks engine would record each inner TCP flow's sequence numbers as
stage 3 writes them to the TUN. The engine adds reordering exactly when a
flow goes backwards there. That needs no kernel counter and no tolerance.

## StealAlways rekey runs: the per-peer share drops packets

The full suite (`ctest -L netns -j4`, debug engine) failed two runs:
`NetnsSteal.w2.wggo.rekey.styx_initiates` lost 171 packets and
`NetnsSteal.w4.kernel.rekey.styx_initiates` lost 263. All the losses were
on the engine's receive side, spread over the whole stream rather than at
the rekey. Its `inflight_peer_full` read 171 and 271. The engine dropped
them under the per-peer share rule (A1, provisional).

StealAlways makes every job one packet, so a peer's 8 slots hold 8
packets, not 256. At 10,000 to 20,000 pps on a debug engine the helpers
fall behind. Alone, alternating the M2 build (9d39221) and today's:

| Run | M2 | M3 (today's) |
|---|---|---|
| W = 2, wireguard-go, round 1 | pass (5,000 pps) | 2 lost at the rekey (10,000 pps; counters not kept) |
| W = 4, kernel, round 1 | 121 lost (20,000 pps) | 55 lost (20,000 pps) |
| W = 2, wireguard-go, round 2 | pass (5,000 pps) | pass (5,000 pps) |
| W = 4, kernel, round 2 | pass (5,000 pps) | pass (5,000 pps) |

The stream rate comes from each run's calibration. Runs at 5,000 pps
pass on both builds. Runs at 20,000 pps lose packets on both. So M3 did
not cause this. The M2 gate never ran these tests: they carry label
`slow`.

Options for the owner:
1. In StealAlways builds only, count the per-peer share in packets rather
   than slots (256 packets, as with J_min = 32), so the test exercises the
   deque without tripping a limit sized for 32-packet jobs.
2. Cap the StealAlways rekey stream at 5,000 pps.
3. Keep both, and accept that StealAlways rekey runs fail at high
   calibrated rates until A1 is decided.

I recommend 1: it keeps the drop rule as built and fixes the mismatch
between StealAlways and the slot share.

## Follow-up 1: the direct reordering check (owner's choice)

The testhooks engine checks the order of each inner TCP flow where the
engine writes it to the TUN (`--test-flow-order`, `flow_order.cpp`). The
fault point `tun_fault_point` sits after each successful TUN write. It
exists only in the fault-point build (invariant 11).

- The check tracks each flow's highest written sequence number and the
  gaps below it.
- A segment that fills a gap **went backwards** if its IPv4 ID is older
  than the newest ID the flow has had. A newer ID means the sender resent
  it after a loss (a **refill**). Linux gives every TCP segment, resends
  included, the next ID of its socket.
- A coalesced write of k segments carries IDs id to id + k − 1.
- IPv6 has no ID, so an IPv6 segment counts as untracked, which fails the
  test. The netns tests are IPv4 inside.

`ofo` now passes when, at W = 1 and at W = 4, `backwards` is 0, `untracked`
is 0 and at least one segment was seen. TCPOFOQueue is still logged.

| Run | backwards | refills | TCPOFOQueue at A |
|---|---|---|---|
| kernel, W = 1 (4 runs) | 0 | 8 to 11 | 164 to 172 |
| kernel, W = 4 (4 runs) | 0 | 7 to 8 | 164 to 168 |
| wireguard-go, W = 1 and 4 | 0 | 0 | 0 |
| kernel, W = 1, netem `reorder 90% 50%` on B's veth | **538** (fails, as it should) | 0 | 1,357 |

So the ~170 TCPOFOQueue against the kernel comes from losses and the
resends after them, not from reordering. The first version, without the ID
rule, counted 3 such refills as backwards at W = 1.

The check sees the receive side only. Send-side order shows in B's
TCPOFOQueue, which was 0 in every run. A send-order check (counters leave
each keypair in increasing order at stage 3) would be the exact form, if
the owner wants it.

## Follow-up 2: the per-peer share in packets (provisional)

0059's share was 8 slots per peer. StealAlways makes every job one packet,
so 8 slots held 8 packets, and the StealAlways rekey runs dropped packets
at 10,000 to 20,000 pps (see above). Test builds must run the release
logic, so a StealAlways-only rule was ruled out. Built instead, in every
build:

- A peer at W > 1 may open a job while its open jobs hold fewer than
  **256 packets on receive** (8 × J_min) or **512 on send** (8 × 64, a
  GSO message per job): 0059's capacity of 8 full jobs, counted in packets
  (`InflightTable::open_packets_for`).
- The receive figure was the coordinator's choice. I chose the send
  figure: 256 on send, about 5 GSO jobs, dropped 272 packets in one of 12
  W = 4 flows.
- A peer also may not hold more than 24 of the 32 slots. With one-packet
  jobs, a peer with a stalled helper could otherwise fill the table, and
  the done slots behind its stalled one would hold the other peers up
  (§11.3).
- W = 1 has no share, as before.
- New counter `tx_inflight_peer_full` separates send drops from receive
  drops (`inflight_peer_full`).

| Check | Result |
|---|---|
| New unit test `InflightTableTest.OpenPacketsForSumsOnlyThatPeersOpenJobs` | pass |
| StealAlways rekey, W = 2 wireguard-go and W = 4 kernel, forced to 20,000 pps, 2 rounds | 0 lost in all 4 (stream and window) |
| W = 4 normal load, release, 24 flows of 10 s | 0 drops on either side |
| Stall test, plain and SCHED_IDLE, 4 rounds plus 1 | plain 4 of 5 (one failure, the known flake of 0059), idle 5 of 5 |

The forced rate came from a scratch copy of `run.sh` with
`STYX_REKEY_RATE`. The test itself is unchanged and still calibrates.
