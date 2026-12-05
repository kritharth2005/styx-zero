# 0026: Feature 2 M5, baselines

## Context

§12 M5 asks for four things:

1. Rerun M1's and M2's microbenchmarks.
2. Measure the per-packet worker overhead (§14 expects "under 50 cycles
   amortised at a batch of 32, excluding system calls").
3. A netns baseline for W = 1 and W = 4: single-flow throughput (iperf3,
   TCP and UDP) and tunnel-added ping RTT (p50, p99). Feature 4 uses it
   as its "before".
4. Record everything with the CPU, compiler, flags and frequency-scaling
   state.

These are measurements. Nothing in M5 changes the data path.

## Machine and build

- **CPU:** Intel Core i7-12700H, 6 P-cores (12 threads, CPUs 0 to 11) and
  8 E-cores (CPUs 12 to 19), 24 MiB L3, one NUMA node. Owner's laptop, on
  mains power.
- **Frequency:** governor `powersave` under `intel_pstate` (active), EPP
  `balance_performance`, turbo on (`no_turbo` 0), 400 to 4,700 MHz, not
  pinned. C-states are at the default except where a section says they
  were held.
- **Kernel:** Linux 7.2.14-arch1-1. WireGuard module from the same kernel.
- **Microbenchmarks.** Host GCC 16.2.1. Release preset: `-O3 -DNDEBUG
  -ffunction-sections -fdata-sections`, pool checks off.
- **netns runs.** Release `styx-engine` built in the `styx-ci:24.04`
  image: GCC 13.3.0, the same Release flags, plus `-std=c++23
  -fno-exceptions` and the warning set.
  - The release preset refuses `STYX_NETNS_TESTS`, which compiles test
    hooks into the test peer. So the scenario pairs the release engine
    with the test tools from the debug netns build (the stream, the flood
    and the peer); none of them is on the measured path.
  - Per-line profiles come from the same engine built with `-g` added.
    Its disassembly is identical to the Release binary's (same objdump
    hash), so the profile describes the measured code.
- **Tools:** perf 6.8.12 and iperf 3.16 from Ubuntu 24.04, in a
  throwaway image on top of `styx-ci:24.04` (`apt-get install iperf3
  linux-tools-generic`). They are not CI dependencies.
- **Container:** privileged, `--cpuset-cpus=0-11` (P-cores only).
  E-cores count cycles on a separate PMU, and their clocks differ.

## 1. Microbenchmarks rerun

`build/release/bench/styx_bench --cpu 2`, 2026-12-05, 31 repetitions,
median [Q1, Q3]. Cycles are user-mode core cycles; they are the
comparable figure, because the frequency is not fixed.

Feature 1 rows, compared with decision 0015:

| Case | Cycles now | 0015 |
|---|---|---|
| aead/1420 | 3,732 [3,731, 3,733] | 3,736 |
| rx/1420 | 3,946 [3,941, 3,955] | 3,939 |
| tx/batch1 | 3,749 | 3,748 |
| tx/batch8 | 4,981 [4,949, 5,032] in the first run; 3,733 and 3,737 in two reruns | 3,739 |
| tx/batch64 | 3,739 | 3,740 |
| handshake/full | 848,240 [847,512, 849,369] | 847,251 |

`tx/batch8`'s first reading did not reproduce: the same binary measured
3,733 and 3,737 in two reruns minutes later. Every other row is within
0.3 % of Feature 1.

Feature 2 rows, compared with decisions 0020 and 0021:

| Case | Now: ns [IQR], cycles | Earlier | §14 target |
|---|---|---|---|
| `rt/timer-start-cancel` | 4.8 [4.8, 5.0], 22 | 4.7, 22 | < 50 ns: met |
| `rt/timer-restart` | 6.4 [6.4, 6.5], 30 | n/a | n/a |
| `rt/pool` (alloc + free, batches of 32) | 1.4 [1.3, 1.4], 6 | 1.4, 6 | < 10 ns: met |
| `rt/spsc` (push + pop) | 3.9 [3.8, 4.4], 5 | 1.0, 5 | < 20 ns: met |
| `rt/spsc-notify` | 25.6 [22.6, 27.4], 38 | 8.3, 38 | n/a |
| `rt/mpsc-256B` | 31.4 [27.1, 35.3], 87 | 19.1, 86 | n/a |
| `rt/seqlock-load` / `-store` | 4.9 / 8.7, 21 / 40 | 4.8 / 8.7, 21 / 40 | n/a |
| `rt/clock-monotonic` | 10.9, 50 | n/a | n/a |
| `rt/spsc-2core` | 2.8 per item | 2.0 | n/a |
| `rt/mpsc-agg-4p` | **96.9 [93.7, 105.8]** | 85.3 | < 150 ns: met |
| `rt/mpsc-push-4p` | 361 [353, 390] | 321 | n/a |
| `rt/mpsc-gap1000-4p` | 186 [178, 209] | 177 | n/a |
| `rt/cas-floor-4p` | 87.8 [86.9, 89.7] | 123 | n/a |
| `rt/fadd-floor-4p` | 43.9 [43.7, 44.3] | 48.3 | n/a |

**The cycle counts match exactly.** Single-thread nanoseconds moved by up
to 4x (`rt/spsc`, 1.0 to 3.9 ns) because the governor ran the pinned
core slower this time: 1.15 GHz at the start of the run, against near
4.6 GHz before.

**The multi-thread rows are wall-clock time and move with frequency.**
All of them stay inside their targets.

## 2. Per-packet worker overhead

### Method

The `baseline` scenario of `tests/netns/run.sh` profiles a fresh engine
under one saturating, unpaced single UDP flow (iperf3 `-u -b 0`, 1,392 B
payloads, so 1,420 B inner packets):

- A to B exercises the worker's send path: TUN read, route, encrypt,
  UDP send.
- B to A exercises the receive path: UDP receive, decrypt, check, TUN
  write.

It works like this:

1. Sample with `perf record -e cycles:u -c 100003`. Every sample stands
   for 100,003 user-mode cycles, so time inside system calls is not
   counted, as §14 asks.
2. Divide by the packets the engine counted: `tx_data` or `rx_data`, from
   the `worker-summary` that SIGTERM logs. M5 adds `wakeups=`, the
   heartbeat count, to that line.
3. `tests/netns/baseline_report.py` sums the cycles by owner.
4. For the line-level split, `perf report --sort dso,sym,srcline` runs on
   the `-g` engine.

Under saturation, a wakeup carries 63.9 packets on both paths: the
64-packet batch, nearly always full. That is twice the batch of 32 that
§14 assumes, so per-wakeup costs are amortised over twice as many
packets here.

### Totals (W = 1, three runs, median)

| | Worker user cycles per packet | Packets per wakeup |
|---|---|---|
| Send | 4,293 (4,265 to 4,312) | 63.9 |
| Receive | 4,730 (4,712 to 4,812) | 63.9 |

At W = 4 the medians are 4,265 and 4,713: a single flow has one peer,
and a peer has one owner worker, so W makes no difference here.

### By owner (the `-g` run, W = 1; total 4,298 send, 4,653 receive)

| Owner | Send | Receive |
|---|---|---|
| Feature 1: AEAD (HACL\*), session table, validators | 4,036 | 4,255 |
| Kernel entry and exit (samples skid onto the syscall trampoline, ffffffff8d200080) | 67 | 88 |
| libc, unresolved (the container's libc has no symbols; most likely the per-packet `read`/`write` wrappers and `sendmmsg`/`recvmmsg`, since the worker makes no other libc call per packet; not verified) | 87 | 98 |
| **Feature 2: engine, rt, os, liburcu, vdso** | **108** | **212** |

Feature 1's share is 200 to 300 cycles above its microbenchmark
(`tx/batch64` 3,739, `rx/1420` 3,946). The packet arrives from the
kernel instead of sitting in a hot buffer, so the AEAD's first pass over
it misses in L1.

### Feature 2's cycles, by what they do (cycles per packet)

Attributed by source line, including inlined standard-library lines
through their calling function. Each row is good to a few cycles.

| What | Send | Receive | Per |
|---|---|---|---|
| epoll wakeup, clock read (vdso), RCU read section, doorbell | 5 | 8 | wakeup |
| Buffer pool: alloc, `bytes`, `meta`, free (`buffer_pool.hpp`) | 17 | 24 | packet |
| Counters, activity ticks (`shared.hpp`) | 1 | 11 | packet / batch |
| Batch I/O bookkeeping: `mmsghdr`/`iovec` set-up and zeroing, the `TxEntry` write (`worker.cpp:615`, 28 cycles: a 48-byte entry that copies the 28-byte destination each time) | 40 | 30 | packet |
| Roaming check, one endpoint seqlock load and compare per packet (`worker.cpp:421-422`) | n/a | 24 | packet |
| Around each per-packet TUN `write()` (`worker.cpp:457-458`, `os::write_packet`): the first user instructions after the syscall returns | n/a | 56 | packet |
| The remainder: routing, dispatch, the rest of `Worker::loop` | 45 | 59 | packet |

### Against §14

**§14's budget is not met.** The owner ruled (2026-12-05) that "under
50 cycles" means everything Feature 2 adds per packet, system calls
excluded. That is 108 cycles on send and 212 on receive, against 50.

- Taking out the cycles stuck to the per-packet TUN `write()` still
  leaves 103 and 156.
- The mechanisms §14 lists by name (epoll wakeup, clock read, RCU
  section) cost only 5 and 8; with the pool and counters, 23 and 43. The
  rest is the per-packet bookkeeping in the next table.
- M5b works on it; see "Findings" below.

## 3. netns baseline: throughput and RTT

### Topology and runs

- **Topology:** the existing two-namespace pair over one veth. The engine
  is side A at W = 1 or 4, with kernel WireGuard as side B. The MTU is
  1,420 inside and 1,500 on the veth.
- **Runs:** `run.sh baseline kernel styx` with a Release engine: three
  runs at W = 1 and three at W = 4, interleaved, 2026-12-05.
- **The reference:** each run then replaces the engine with kernel
  WireGuard, with the same keys, topology and pins. It is listed as
  "kernel to kernel".
- **iperf3:** single flow, 10 s, A is the client, `-R` for B to A. UDP
  is `-b 0 -l 1392`.

### Throughput, Gbit/s received (median; range; three engine runs, six kernel ones)

| | Engine W = 1 | Engine W = 4 | Kernel to kernel |
|---|---|---|---|
| TCP A to B (engine sends) | 1.66 (1.59 to 1.66) | 1.63 (1.58 to 1.67) | 2.87 (2.64 to 2.89) |
| TCP B to A (engine receives) | 2.55 (2.39 to 2.57) | 2.32 (2.17 to 2.34) | 2.85 (2.68 to 2.87) |
| UDP A to B, unpaced | 1.93, 80 % lost | 1.92, 78 % lost | 4.11, 0.2 % lost |
| UDP B to A, unpaced | 2.54, 43 % lost | 2.43, 45 % lost | 3.93, 0.4 % lost |

Notes:

- TCP had no retransmissions when the engine sent. When it received,
  two runs of three had none, and one had many: 132 at W = 1 and 42 at
  W = 4. Those are the low runs, 2.39 and 2.17 Gbit/s. Decision 0027
  found the cause: datagrams the kernel dropped at the engine's full UDP
  socket buffer, which the engine's own counters do not see.
- Kernel to kernel ran after each engine run, six times in all. Its UDP
  A-to-B median is 4.11 (3.63 to 4.18).
- **Unpaced UDP floods the tunnel.**
  - On send, iperf3 writes into the TUN device faster than one worker
    reads and encrypts (one `read` per packet, no offloads). The TUN
    queue overflows, and the receiver sees what got through.
  - On receive, the engine's single worker cannot keep up with kernel
    WireGuard's multi-core sender.
  - Feature 4's batching and offloads, and Feature 5's parallel crypto,
    are what change these rows.
- **The ceiling.** One worker at about 4,300 user cycles plus a
  per-packet `read`, encrypt and send moves about 170,000 packets per
  second. That is 1.9 Gbit/s of 1,392-byte payloads, which is what the
  UDP A-to-B row shows.

### RTT, microseconds (2,000 pings 2 ms apart, A to B)

| State | Path | p50 | p99 |
|---|---|---|---|
| Default C-states | Underlay (veth) | 1 (1 to 2) | 10 (8 to 18) |
| | Engine W = 1 | 547 (453 to 641) | 1,050 (1,020 to 1,090) |
| | Engine W = 4 | 538 (442 to 577) | 1,190 (900 to 1,700) |
| | Kernel to kernel (six runs) | 667 (511 to 688) | 1,545 (1,130 to 2,140) |
| C-states held at 0 | Underlay | 3 | 9 to 16 |
| | Engine W = 1 | 36 (36 to 37) | 229 (98 to 1,130) |
| | Engine W = 4 | 35 (35 to 38) | 163 (114 to 1,190) |
| | Kernel to kernel | 37 | 567 (one run) |

C-states were held at 0 with `/dev/cpu_dma_latency` for the length of the
run; four runs at W = 1 and three at W = 4.

**At the default C-states, the RTT measures the laptop, not the tunnel.**
The underlay ping stays in softirq on one CPU. A tunnelled ping wakes a
thread on another core: the engine's worker, or kernel WireGuard's crypt
worker. With pings 2 ms apart, that core is in a deep C-state every
time.

Holding the C-states at 0 removes that: **the tunnel adds about 33 µs at
p50**, and the engine is level with kernel WireGuard. p99 varies widely
between runs, from 98 to 1,130 µs. That needs a quieter machine than a
laptop running a desktop, and Feature 10's harness should own it.

Holding the C-states costs throughput: the engine's TCP fell to 1.40 and
1.90 Gbit/s, with all cores awake sharing the package's power budget. The
throughput table above is therefore at the default state.

## Findings (not acted on in M5)

1. **§14's budget is not met: 108 send, 212 receive, against 50.** The
   owner's reading (2026-12-05): the budget is everything Feature 2 adds
   per packet. The per-packet items above it are each cheap to cut. M5
   is measurement only, so they were left; the owner asked for the first
   four as milestone M5b, measured one at a time. The fifth belongs to
   Feature 4. With what each would save:

| Item | Saves (cycles per packet) | Change |
|---|---|---|
| Roaming check | about 24 on receive | Compare the source once per peer per batch, like `endpoint_of` on send, instead of a seqlock load per packet. |
| `TxEntry` | part of 28 on send | Hold the destination once per peer group, instead of copying it into every entry. |
| `mmsghdr` zeroing | part of 30 to 40 | Set the fixed fields once at startup and write only the length per packet. |
| Pool lookups | part of 17 to 24 | Resolve each buffer's class and slot once per packet instead of in each of `bytes`, `meta` and `free`. |
| TUN `write()` aftermath | about 56 on receive | Feature 4 (batched, offloaded TUN I/O). |

2. **Throughput is bounded by one worker per flow.** That is about 170
   kpps, and both 1.6 to 2.6 Gbit/s figures sit there. That is the
   design until Feature 5.

## Reproducing

```
cmake --preset release && cmake --build build/release --target styx_bench
build/release/bench/styx_bench --cpu 2
```

For the netns baseline, run as root with iperf3, perf and the wireguard
module. The engine is a Release `styx-engine`. The STYX_NETNS_* tool
paths come from a netns-preset build.

```
STYX_NETNS_ENGINE=<release styx-engine> STYX_ENGINE_WORKERS=1 \
  bash tests/netns/run.sh baseline kernel styx
```

Add `STYX_BASELINE_RTT_ONLY=1` for the RTT rows alone, with
`/dev/cpu_dma_latency` held at 0 by another process for the second RTT
table. The scenario is not registered with ctest: its numbers mean
something only on a quiet machine with a Release engine.
