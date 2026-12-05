# 0027: Feature 2 M5b, the per-packet cost against §14, and TCP retransmissions

## Context

Decision 0026 measured what Feature 2 adds per packet on a worker,
system calls excluded:

- **108 cycles on send and 212 on receive.** §14 asks for under 50.
- **The owner's ruling (2026-12-05):** the budget covers everything
  Feature 2 adds per packet, so it is not met.

The owner asked for three things (M5b):

1. Apply the four cheap fixes 0026 listed, one at a time.
2. Re-measure send and receive at W = 1 on mains power after each, and
   record the results.
3. If the total is still over 50, propose a revised budget with reasons
   instead of loosening it quietly.

The owner also asked why one TCP receive run in three retransmitted (132
segments at W = 1, 42 at W = 4), checking for reordering or drops in the
receive path.

## Method

- **The scenario:** `run.sh baseline` with `STYX_BASELINE_PROFILE_ONLY=1`,
  the profile half of 0026's method.
  - A fresh Release engine at W = 1 carries one saturating, unpaced UDP
    flow for 10 s each way (1,392-byte payloads).
  - `perf record -e cycles:u -c 100003` samples the worker.
  - The report divides the samples by the packets the engine counted.
- **What is counted as Feature 2:** `baseline_report.py`'s "feature 2
  total", which sums the engine, rt, os, liburcu and vdso symbols.
  - In 0026, Feature 1's EverParse validators, FStar helpers and the PLT
    stubs fell into "other". They are now named, but none of them was in
    Feature 2's figure before or after.
- **Runs:** five per step. All 30 ran back to back on 2026-12-06, from
  20:23 to 20:39 UTC.
- **Between steps:** each fix was rebuilt into the same Release engine
  (GCC 13.3.0, `-O3 -DNDEBUG`, styx-ci image). The debug build's tests (267,
  and 268 from step 4) passed before each commit.
- **Machine:** the same as 0026 (i7-12700H, P-cores only via
  `--cpuset-cpus=0-11`, governor `powersave`, turbo on). On mains power,
  checked before each container started.
- **Figures:** median [Q1, Q3] of five runs, in cycles per packet.

## Results

| Step | Feature 2, send | Feature 2, receive | Worker total, send | Worker total, receive |
|---|---|---|---|---|
| B0: as committed in M5 | 108.3 [106.2, 108.4] | 207.0 [203.6, 207.5] | 4,331 | 4,718 |
| 1. Roaming check uses the per-wakeup endpoint cache | 111.2 [110.3, 111.5] | **183.0** [182.3, 186.5] | 4,333 | 4,741 |
| 2. `TxEntry` names its destination by index (48 to 12 bytes) | **94.8** [91.5, 94.9] | 177.6 [177.4, 179.0] | 4,309 | 4,722 |
| 3. `mmsghdr` fixed fields set once | **87.1** [86.6, 87.3] | **167.1** [162.5, 169.3] | 4,296 | 4,692 |
| 4. One pool lookup per buffer (`alloc_bytes`) | **78.6** [78.6, 81.9] | **154.2** [152.7, 157.2] | 4,297 | 4,702 |

What each step changed:

- **Step 1** saves 24 cycles on receive, as 0026 estimated. Send is
  unchanged within noise: the roaming check runs only on receive.
- **Step 2** saves 16 on send. The 5 on receive is within noise.
- **Step 3** saves 8 on send and 10 on receive.
- **Step 4** saves 9 on send and 13 on receive.
  - A first version also kept each datagram's address in `TxEntry`, so
    sending needed no pool lookup. That grew the entry back to 24 bytes.
    It measured 89.9 [87.5, 90.7] on send, no better than step 3; receive
    was the same, 155.1.
  - The committed version keeps the 12-byte entry and looks the buffer up
    once at send time.

**In all: send falls from 108 to 79 cycles per packet (-27 %) and receive
from 207 to 154 (-26 %).** Both are still over 50.

The worker totals move less than Feature 2's share does. Feature 1's AEAD
varies by ±40 cycles between runs, which hides the Feature 2 change in
the total. Feature 2's own samples are the comparable figure.

## What remains

The split below comes from one `-g` run of the final code, which measured
83.2 on send and 153.8 on receive. Its disassembly is identical to the
Release build's (0026). Single source lines carry few samples, so each
row is good to a few cycles.

| What | Send | Receive | Owner |
|---|---|---|---|
| The per-packet TUN `write`: its wrapper, and the user instructions just after each `write()` returns (cache and TLB misses the system call leaves behind) | n/a | 58 | Interim plain I/O; Feature 4 replaces it (§9) |
| The allowed-IPs lookup: `RouteTable::lookup`, a linear scan of the configured prefixes (2 here) | 18 | n/a | Feature 2's route table (§6) |
| Buffer pool: alloc, free and the remaining lookups | 10 | 25 | Feature 2 |
| Counters, activity ticks, peer-table reads (`store_tick`, `activity()`, the owner check) | 3 | 23 | Feature 2 |
| TUN `read`, `sendmmsg` and `recvmmsg` wrappers | 6 | 1 | Interim plain I/O |
| Clock and RCU, per wakeup | 1 | 7 | Feature 2 |
| The rest of the worker loop: dispatch, grouping by peer, batch set-up | 45 | 40 | Feature 2 |

## Proposal: a revised budget (for the owner to decide)

**Why §14's 50 cycles does not fit what §6 and §9 specify.**

- **§14's 50 was built from three per-wakeup items.** The epoll wakeup,
  the clock read and the RCU section cost 5 to 8 cycles per packet here,
  well inside it.
- **It leaves out per-packet work the document itself requires:**
  - the allowed-IPs lookup on every packet sent (§6), 18 cycles;
  - a pool alloc and free per packet (§5). §14's own pool target, under
    10 ns, is 6 cycles warm, and in place it costs 10 to 25;
  - the store-on-change activity ticks and counters (§2);
  - the interim one-`read`-or-`write`-per-packet TUN I/O (§9).
- **The interim TUN write is the largest single item.** On receive, 58 of
  154 cycles follow the per-packet `write()`. Feature 4 removes that
  system call per packet.

**The proposal:**

1. **Feature 2's budget, with interim plain I/O: send ≤ 85, receive ≤
   160 cycles per packet.** Measured as here: W = 1, one unpaced flow,
   batches of about 64.
   - Today's medians are 79 and 154, and the upper quartiles 82 and 157.
   - It becomes the gate against regression until Feature 4. A change
     that crosses it needs a reason, as now.
2. **Keep 50 cycles as the target, and move it to Feature 4.** That is,
   Features 2 and 4 together, with batched TUN I/O, under 50 per packet,
   system calls excluded.
   - Without the TUN write's 58 cycles, receive would be about 96 today.
   - Reaching 50 also needs the receive path's per-packet bookkeeping cut
     further. The candidates, none measured:
     - activity ticks and counters once per batch instead of per packet;
     - the owner check once per peer per batch;
     - frees returned to the pool in batches.
   - On send, the route lookup needs a structure that does not scan every
     prefix once peers are many. Its cost here is for 2 prefixes.

Not done here: §14 and `carry-forward.md` are unchanged. They change
only if the owner accepts.

## Why some TCP runs into the engine retransmit

### The probe

`STYX_BASELINE_TCP_RX_RUNS=15`, once at W = 1 and once at W = 4, with the
M5 (B0) Release engine: 30 TCP flows from B (kernel WireGuard) to A (the
engine), 10 s each.

Around each run the probe records:

- `/proc/net/snmp` and `/proc/net/netstat` in both namespaces;
- `/proc/net/softnet_stat`;
- the drop counters of the TUN, WireGuard and veth links;
- the sender's `ss -tin` every 0.5 s;
- the engine's timed `drop` events.

### Results

**3 runs of 30 retransmitted:** 43 and 16 at W = 1, 16 at W = 4. Each was
one loss episode:

- On the sender: `TCPSackRecovery` +1, and every retransmission a fast
  retransmit.
- **On the receiver, `UdpRcvbufErrors` equals the sender's
  `TcpRetransSegs` exactly:** 43 and 43, 16 and 16, 16 and 16.

The other layers counted nothing:

- No timeouts (no RTO).
- No DSACK and no `TCPSACKReorder`, so the sender saw no reordering.
- Softnet backlog drops: 0. TUN, WireGuard and veth link drops: 0 in every
  run.
- **The engine logged no drop at all.**

The `TCPOFOQueue` counts on A (about 2,200 per lossy run) are the
segments that arrived behind each hole, not reordering.

### The cause

These are datagrams the kernel dropped at the engine's UDP socket, whose
receive buffer was full, before the engine could read them.

- **One worker is the bottleneck on this path.** It is the only reader of
  the flow's packets. The receive profiles above carried 2.5 to 2.8 M
  packets in 10 s, about 260,000 a second.
- **The queue in front of it is the socket's receive buffer.**
  `udp_buffer_bytes` asks for 4 MiB, which the kernel doubles to 8 MiB of
  truesize: about 3,600 datagrams.
- **TCP grows its window until that queue overflows.** The sender's
  window was not the limit: its send window was 8 to 12 MB. During a
  lossy run it had 2,400 to 2,640 segments unacknowledged and a congestion
  window of 2,875 to 3,199 segments, close to what the socket holds.
- **That is what TCP does in front of any bottleneck queue with no queue
  management.** It is not an engine bug, and it is not reordering.
- **Why only some runs overflow was not established.** Most runs stayed
  just under the buffer's capacity.

### What this means for reliability

The engine cannot see these drops. Its counters and `drop` events cover
only packets it has read. **A receive path that loses packets without the
engine knowing breaks the rule "the tunnel must not fail silently"**,
even though the cause here is ordinary TCP behaviour.

**Recommendation (not done: it is observability, outside M5b):** have the
control thread read each worker socket's drop count once per stats period,
and log it like the other drops. The kernel exposes it per socket:
`SK_MEMINFO_DROPS` through `sock_diag`, or `SO_RXQ_OVFL`. A per-period
read costs the data path nothing; `SO_RXQ_OVFL` adds a control message to
every `recvmmsg`. The owner can assign it to Feature 4's backpressure work
or Feature 10's observability.

### The rekey test that failed once in this session

`NetnsEngine.w2.kernel.rekey.stock_initiates` failed once in the local M5
CI run. It runs strict, as local runs do (0017).

- **The switch was clean.** B to A lost 0 packets in the 100,444-packet
  window around the switch.
- **The stream lost elsewhere.** It lost 696 packets in 15 bursts,
  between sequence numbers 1.98 M and 2.01 M, about 100 s into the
  stream. The switch was at 1.50 M.
- **The engine counted no drop of any kind.**
- **The rerun passed.**

The symptom matches the one above: loss on the engine's receive side that
the engine never saw. But the run kept no kernel counters, so the cause is
not proven. When that stream loses packets, `run.sh` now logs the kernel's
UDP receive-buffer drops in both namespaces, so the next failure says
where its packets went.

## Reproducing

From a `netns`-preset build of the test tools and a Release engine,
inside a privileged container, as root:

```
STYX_NETNS_ENGINE=<release styx-engine> STYX_ENGINE_WORKERS=1 \
  STYX_BASELINE_PROFILE_ONLY=1 bash tests/netns/run.sh baseline kernel styx
STYX_NETNS_ENGINE=<release styx-engine> STYX_ENGINE_WORKERS=1 \
  STYX_BASELINE_TCP_RX_RUNS=15 bash tests/netns/run.sh baseline kernel styx
```
