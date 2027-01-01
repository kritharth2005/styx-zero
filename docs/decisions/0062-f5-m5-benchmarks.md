# 0062: Feature 5 M5, benchmarks and the engine comparison

**Status:** measured on 2026-12-26 while the owner was away. Nothing in
the engine changed. One choice needs the owner: the T setting (below).

**Setup:**
- i7-12700H (6 P-cores with SMT, 8 E-cores), Arch kernel 7.3.6,
  intel_pstate `powersave`, on mains power.
- Release build with GCC 13, at commit 2f76859.
- Nothing else ran during the timing runs. VMs and test suites were
  stopped first.
- netns runs: a veth pair with GRO on, one engine at each end, MTU 1420,
  10 s iperf3 flows.
- Results are given as median [interquartile range].
- Tools: `tests/netns/compare.sh` and `compare_report.py`. The QEMU
  equal-core runs use `tools/vm/cmp.sh` from the local `vm-lab` copy.
- Engines compared:
  - wireguard-go v0.0.20250522;
  - BoringTun 0.7.1 (the crates.io release, `boringtun-cli`);
  - kernel WireGuard (in-tree).

## §14 targets

| Item | Target | Result | |
|---|---|---|---|
| Single TCP flow, each way | ≥ 3 × F2 = 9.27 / 9.24 Gbit/s | 6.84 [6.82-7.09] / 6.80 [6.72-6.91] at W = 5. W = 1, 2 and 4 are the same (6.7 to 7.0) | **missed** (2.2×). See "The single-flow limit" |
| CF-4 at W = 1, bulk | receive ≤ 157, send ≤ 86 | receive 124 to 126, send 75 to 77 | met |
| CF-4 with handoff (W = 2, 4) | caps 165 / 95 | receive 149 to 155, send 80 to 86 | met |
| Syscalls per packet, send | ≤ 0.05 | 0.092 (W = 1 to 4) | **missed** (same as F4) |
| Syscalls per packet, receive | ≤ 0.1 | 0.083 at W = 1; **0.14** at W = 2 and 4 | met at W = 1 only |
| CPU per byte at W = 1 | no worse than F4 | 8.6 cycles/byte unpaced, machine-wide | (F4 used another method; see below) |
| Ping RTT, idle, p50 / p99 | F4 + 5 µs | 355 / 457 µs | not comparable: the idle CPU's power state dominates (kernel WG: 803 / 1140) |
| Ping RTT under upload, p99 | reported | 5.3 ms (F4: +7 ms) | reported |

## Comparison (netns, W = 5, whole-machine cycles minus idle)

| | Styx | kernel WG | wireguard-go | BoringTun |
|---|---|---|---|---|
| Max, Gbit/s (tx / rx) | 6.84 / 6.80 | 2.92 / 2.97 | 9.34 / 9.31 | 1.71 / 1.73 |
| cycles/byte at 1 Gbit/s | 39.2 | 64.8 | 46.2 | 89.2 |
| cycles/byte at 2 Gbit/s | 23.5 | 48.7 | 34.7 | (max 1.7) |
| cycles/byte at 3 Gbit/s | 18.2 | 45.2 | 29.7 | (max 1.7) |
| cycles/byte at max | 8.8 | 45.9 | 19.5 | 63.9 |
| RTT idle p50 / p99, µs | 355 / 457 | 803 / 1140 | 356 / 507 | 302 / 391 |
| RTT under upload p50 / p99, µs | 4040 / 5320 | 1300 / 1680 | 3120 / 4560 | 473 / 1670 |

- The tx and rx cycles agree within 2% for every engine. Interquartile
  ranges are within 3%, except BoringTun at 3 Gbit/s, where its maximum
  is reached and the result varies.
- The cycle counts cover iperf3 and both TCP stacks, the same for every
  engine. That fixed cost is why cycles per byte fall as the rate rises.
- At every fixed rate, Styx uses the fewest cycles per byte: 18 at
  3 Gbit/s, against 30 for wireguard-go and 45 for kernel WireGuard.
- wireguard-go carries the most in a single flow (9.3 Gbit/s), but it
  spends 2.2× Styx's cycles per byte to do it.
- Under a saturating upload, Styx and wireguard-go queue 3 to 5 ms.
  Kernel WireGuard and BoringTun queue far less, but at a third or less
  of the throughput.

## Equal cores (QEMU, N vCPUs per guest)

Setup:
- Debian 13 guests, kernel 6.12, on taps with virtio offloads
  (`vhost=off`).
- Styx at W = N; the other engines use their own defaults.
- 3 runs each way. Medians in Gbit/s, tx / rx:

| N | Styx | kernel WG | wireguard-go | BoringTun |
|---|---|---|---|---|
| 1 | **2.98 / 2.93** | 2.39 / 2.35 | 1.64 / 1.63 | 1.42 / 1.40 |
| 2 | 2.93 / 4.10 (runs 2.8 to 4.1) | 3.91 / 3.80 | 2.55 / 2.59 | 1.08 / 1.11 |
| 4 | 3.98 / 4.24 | 4.05 / 4.04 | 2.69 / 2.65 | 0.85 / 0.87 |

- With one core, Styx is first: 1.25× kernel WireGuard and 1.8×
  wireguard-go.
- At N = 2 and 4, Styx and the kernel both stop near 4 Gbit/s. That looks
  like the tap path without vhost, not either engine. A run with vhost on
  would show more.
- Styx at N = 2 varies from run to run (2.8 to 4.1). This matches the
  helper-use problem below.
- From §14: no public claim that Styx is faster than kernel WireGuard. At
  N = 1 it is faster on this setup; at N = 2 and 4 both meet the same
  ceiling.

## The single-flow limit (netns)

Why Styx stays at about 7 Gbit/s at any W:
- `top -H` during a flow shows each engine's owner worker (`styx-w0`) at
  96% of a core. The helpers are at about 13%.
- A `perf` profile of the owner shows about 70% of its time in ChaCha20
  and Poly1305. The owner runs nearly every AEAD job inline.
- The reason is T = 2 (0059). A helper is woken only when more than two
  jobs wait. In bulk TCP, one TUN read or GRO drain gives one or two jobs,
  so T is rarely passed. When it is, the owner takes its jobs back at the
  end of the drain, before the woken helper arrives.
- It is not the TCP window. With 64 MiB socket buffers the rate stays the
  same and the loaded RTT grows to 54 ms.

### The T experiment (scratch builds, not committed)

| T | W = 5, Gbit/s (tx / rx) | CF-4 at W = 2: receive / send | send syscalls/packet |
|---|---|---|---|
| 2 (committed) | 6.84 / 6.80 | 150 to 155 / 81 | 0.093 |
| 1 | 8.31 / 8.26 | 159 to 165 / 108 to 112 | 0.128 |
| 0 | 8.42 / 8.36 (W = 4: 8.30 / 8.28; W = 2: 8.25 / 8.23) | 159 to 161 / 107 to 109 (W = 4: 159 to 167 / 112 to 115) | 0.130 |

What T = 0 does:
- Single-flow throughput rises by 23%.
- Cycles per byte rise by 7% (9.4 against 8.8).
- No packets are dropped (`inflight_peer_full` 0), and the loaded RTT
  falls (p50 2.4 ms against 4.0).
- At W = 2 and 4 it breaks the owner's handoff cap on send (95; measured
  107 to 115). On receive it reaches the cap (165; measured up to 167).

Tests with T = 0 (debug build):
- unit tests: 430 of 430;
- `NetnsPipeline|NetnsSteal|stall`: 47 of 48. `stall-idle` failed once
  under `-j4` (B +160 µs), then passed 12 of 12 when run alone, as did
  `stall`.

A J_min of 16 with T = 0 was slower (8.1 / 7.8). A variant where the owner
did not take back its jobs stalled.

Even T = 0 does not reach 9.27. The owner still runs about 50% of the
AEAD. Reaching 3× would need a different handoff, for example helpers
that spin briefly instead of sleeping, or an owner that leaves queued jobs
to a helper it has already woken. Either costs CPU and needs its own stall
and CF-4 checks.

## Other checks on 2f76859

- **netns lifecycle runs** (label slow, 24 tests): 24 of 24 pass. This is
  the result 0061 deferred to here. The styx-bench image needs `nftables`
  installed for them.
- **QEMU functional checks** on taps with virtio offloads, using `lab.sh`
  from the local `vm-lab` branch with a static build. Every scenario
  passes:
  - `tunnel engine` and `tunnel kernel`;
  - `tunnel engine off`;
  - `rekey engine`;
  - `phone engine` and `phone kernel`.

  The offload shape on B's receive is 2.38 datagrams per GRO receive. On
  send it is 42.7 segments per superpacket and 23.3 per GSO message. These
  match 0048's virtio figures.
- **lab.sh change, listed for the owner:** `bulk` now waits up to 30 s for
  the receiver's result instead of 1 s. Under the 5% netem loss step, the
  F5 engine had 7 MiB still in flight when the sender closed, and the
  receiver reported correctly about 2 s later. The byte and SHA-256 checks
  are unchanged.

## For the owner

1. **T, single-flow speed against the CF-4 cap.** Recommendation: keep
   T = 2 for Feature 5. It keeps both of your caps. Record the 3× target
   as missed: 2.2× at T = 2, or 2.7× at T = 0.
   - If 8.3 Gbit/s matters more than the send cap, choose T = 0. The send
     cap would then have to rise to about 115.
   - Either way, the handoff redesign above is the way to reach 3×.
     Recommend it as a Feature 6 item.
2. **Send syscalls (0.092 against 0.05)** have not moved since F4. GSO
   messages already carry about 23 segments each. The next lever is
   merged `sendmmsg` across jobs, which §14 lists. It is not built.
3. **Receive syscalls at W > 1 (0.14 against 0.1).** The helpers' wakeups
   and doorbells add the extra calls. T = 0 brings it to 0.11.
4. **RTT targets:** idle RTT here depends on CPU sleep states. The F4
   figure came from another session. A fair check pins the frequency or
   runs both builds side by side.
5. **Not run:** the `release-audit` and `slow` labels (fuzz 10 min, netns
   slow) from §15, and an equal-core VM run with vhost on.
