# 0064: Experiment, push dispatch

**Status:** adopted by the owner on 2026-12-26 (card, 16:39Z), on two
conditions:
- repeat runs must clear the slower neighbour pings;
- whole-machine cycles per byte must stay below wireguard-go's.

Both conditions were met on 2026-12-26 (see "The owner's two checks"),
the first after the owner approved a corrected ping count (card, 17:32Z).

The CF-4 caps become 175 receive / 115 send. The design came from the
local branch `experiment/f5-push-dispatch`, measured on 2026-12-26. The owner chose this experiment
(card, 05:14Z) after 0063 found the losses:
- T stops any help on send;
- the owner takes back its queue at the end of every drain.

## Design

- **Queue:** each owner keeps its Chase-Lev deque. Helpers steal from
  the top, oldest job first.
  - Why not one shared queue, as kernel WireGuard uses: the deque is
    already verified (GenMC, StealAlways, nonce tests). It needs no new
    MPMC ring, and jobs stay close to their owner.
  - The shared queue stays the alternative if this loses.
- **Load:** an owner is under load after two passes in a row that each
  queued a full job (32 packets). A pass that queues none ends it.
- **Under load:**
  - the owner leaves queued jobs to helpers and runs only stage 1 and
    stage 3;
  - at the end of a drain it keeps two jobs per pulling helper and runs
    the newest of the rest;
  - if no job was stolen since the last pass (helpers stalled or busy),
    it runs them all.
  - Before sleeping with nobody pulling, it runs what is left.
- **Wakes:** a runtime count of pulling helpers.
  - The owner wakes the nearest sleeping worker while waiting jobs
    exceed twice the pullers. Outside load it wakes only when nobody
    pulls and more than T jobs wait.
  - The woken worker gets a token, which counts it as pulling.
  - A helper pulls until every deque is empty, then parks: announce the
    sleep, drop the count, look once more. No spinning.
  - The owner reads the count with a seq_cst RMW, not a fence, because
    GCC's TSan rejects fences.
- **`tests/genmc/push_wake.c`:** no lost wake-up, and no leaked count,
  in 6.18M executions.
  - Each of these mutations fails the model: a plain load instead of the
    RMW, no final re-check, no undo of a double count.
- **Bugs that testing found:**
  1. A pulling worker could take a token on a busy pass (epoll with no
     timeout also sets `sleeping`). It was then counted twice.
  2. Two rings to one sleeper before it woke also counted it twice.

  Either leak stopped all wakes, and B/C ping grew to 46–90 ms. Both are
  fixed, and both are now in the model.

## Tests

- **Unit:** 430/430. TSan units: 431/431 on gcc and clang.
- **TSan engine under bulk load** (m5-gro, W=2 and W=4): no reports.
- **netns at -j4:** 96/98. The two failures pass when run alone:
  - `NetnsEngine.w4.kernel.rekey.stock_initiates` passed 2/2;
  - `NetnsSteal.w2.kernel.stall` passed 5/5, with the same p99 spread as
    the F5 build (5/5). It was 7/8 over all runs.
- **New `NetnsSteal.w2.kernel.stall-bulk`:**
  - Why it is needed: the stall test uses StealAlways, whose 1-packet
    jobs never start push mode.
  - What it does: runs A's flow out through the TUN, unpaced and without
    StealAlways, so full send jobs form. It requires that push mode and
    the stuck take-back both ran.
  - It needs an -O3 testhooks engine to form full jobs.
  - Result: passes 4/4, with 120 stalls and about 7,000 take-backs per
    run.
  - **Latency:** under this load, B/C ping p50 is 4.5 ms with no stall,
    against 0.5 ms for the F5 build (single run, A's flow at 4.9 Gbit/s
    against the F5 build's rate). The delta check passes because the
    stall phase slows A.

## Results

Laptop idle, on mains, Release GCC 13. Median Gbit/s, tx / rx.

| Build | W=2 | W=4 | W=5 | cyc/B max (W=5) | cyc/B at 3 G | CF-4 rx / tx (W=2) | rings per 10 s rx / tx | syscalls/pkt rx / tx |
|---|---|---|---|---|---|---|---|---|
| A: today (T=2) | 7.06 / 7.13 | 7.14 / 7.09 | 7.12 / 6.96 | 8.71 | 18.4 | 144–154 / 81–88 | 26–36k / 0 | 0.147 / 0.093 |
| B: T=0 | 8.62 / 8.48 | 8.65 / 8.51 | 8.55 / 8.44 | 9.42 | 18.7 | 159–160 / 107 | 55k / 76–78k | 0.112 / 0.130 |
| P: push dispatch | **9.27 / 9.13** | **9.36 / 8.98** | **9.12 / 9.17** | 10.05 | 18.3 | **169–171 / 110–112** | 26–27k / 28–31k | 0.104 / 0.104 |

| Build | idle ping p50 / p99 | loaded ping p50 / p99 | owner's share of jobs rx / tx | idle CPU, 1 ping/s CPU |
|---|---|---|---|---|
| A | 272–349 / 458–527 µs | 3.9–4.0 / 5.0 ms | 85–89% / 100% | < 10 ms per 10 s |
| B | 275–354 / 486–549 µs | 2.4–2.5 / 6.0–6.3 ms | 59% / 80% | < 10 ms per 10 s |
| P | 162–244 / 438–523 µs | 1.6–2.6 / 4.0–6.0 ms | 49–50% / 75–77% | < 10 ms per 10 s |

The share is counted in jobs, small inline jobs included. It is not an
AEAD cycle share.

## Findings

1. **Throughput:** push dispatch reaches the 3× single-flow target
   (9.27 / 9.24 Gbit/s), or comes within 3% of it, at W=2, 4 and 5.
2. **Wakes and syscalls:** it halves B's wakes and has the fewest
   syscalls per packet. No spinning; idle cost is unchanged.
3. **CF-4 caps:** it breaks both, at 169–171 rx (cap 165) and 110–112 tx
   (cap 95). Wakes no longer explain the cost. What remains is the
   price of moving each job's packets between cores, plus the helpers'
   steal and park passes.
4. **Ping under load:** the first single run showed ping to other peers
   on the same owner slower than on the F5 build (p50 4.5 against
   0.5 ms). That count was flawed; with pings counted only while A's
   flow runs, push is faster (see "The owner's two checks").

## Recommendation (provisional)

Push dispatch is the first design to meet the throughput target, and
it does so without spinning. It cannot close Feature 5 under the current
CF-4 caps. The owner has to choose:
- raise the caps to about 175 rx / 115 tx and take 9.1–9.4 Gbit/s;
- keep the caps and close at today's 7.1 Gbit/s;
- spend more work on the per-job handoff cost first.

## The owner's two checks (2026-12-26)

Laptop idle, on mains. Setup for (a): stall-bulk base phase, no stall,
A unpaced, W=2, TUN txqueuelen 10000, 5 runs per build, alternating.

1. **(b) cycles per byte, W=5, 3 runs: pass.** Push 10.03–10.13 at max
   (9.28–9.63 Gbit/s) and 18.3–19.4 at 3 Gbit/s, against wireguard-go's
   19.39–19.50 and 29.6–30.0.
2. **(a) neighbour ping, first run (16:49Z): failed on p50.** Over all
   3000 pings per peer: push p50 about 4.3 ms against about 0.8 ms for
   F5; p99 6.3 against 9.5 ms (push better).
3. **Why that count was flawed:** ping waits for a reply before its next
   send once RTT exceeds the 2 ms interval. F5's slower replies left only
   about 1300–1600 of its 3000 pings inside A's flow. The rest ran after
   A stopped, at about 0.1 ms, and pulled its p50 down. Push fitted
   1800–3000 pings inside the flow. A traced run at matched rate (A held
   to 3.5 Gbit/s) gave in-load p50 0.80 ms for push against 6.97 ms for F5.
4. **Owner decision (card, 17:32Z):** count only pings sent while A's
   flow runs (send time = `ping -D` reply time minus RTT), for both builds.
   The rule was fixed before the rerun: per build, the median over 5 runs
   x B, C of p50 and of p99; pass if push's median is not above F5's, fail
   if above F5's largest run, borderline in between.
5. **(a) rerun (17:34Z): pass.**

| Build | A Gbit/s per run | in-load pings per peer | p50 per run (ms) | median p50 / p99 (ms) |
|---|---|---|---|---|
| F5 | 3.82 / 3.64 / 3.55 / 3.54 / 3.53 | 1453–1577 | 6.20–6.70 | 6.56 / 9.94 |
| push | 5.60 / 5.43 / 5.34 / 5.39 / 5.24 | 2098–3000 | 3.22–4.65 | 4.47 / 6.56 |

**Where the wait is, inferred, not measured:** traced pings wait in one
segment, from the TUN's transmit tap to the encrypted packet leaving the
veth (F5 about 6.8 ms, push 4.4 ms unpaced, 0.57 ms at 3.5 Gbit/s). The
qdisc backlog, the UDP send queue, the veth and the far side are all near
zero. The engine holds at most about 512 of A's packets (about 1 ms), and
the pings share A's TUN queue in both builds. So the standing queue is
most likely the TUN's own ring (txqueuelen 10000) in front of the engine,
which push drains faster. The split between that ring and the engine's
send path was not measured.
