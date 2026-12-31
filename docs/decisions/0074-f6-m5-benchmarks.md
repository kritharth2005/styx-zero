# 0074: Feature 6 M5, benchmarks, the engine comparison and the VM check

**Status:** measured 2026-12-31 while the owner was away. Nothing in the
engine changed. Two §11 targets are missed (below); both need the owner.

**Setup:**
- Same machine and method as 0062: i7-12700H, `powersave`, on mains
  power. The kernel is now 7.3.11 (0062: 7.3.6).
- Release builds, GCC 13:
  - F5 is the tip of `feature-05-crypto-pipeline`, built before the F6
    code;
  - F6 is 7a166b8.
- netns runs: a veth pair with GRO on, MTU 1420, 10 s iperf3 flows.
  Results are given as median [range].
- Laptop load: idle until 02:52 UTC. A browser was then opened, during
  the M5 runs at W = 2 and 4 and during CF-4. The F5 and F6 runs
  alternate, so both builds saw the same load. Two of the 30 idle
  baselines read high (6.6 and 4.9 Gcycles/s).

## Engine comparison (W = 5, 5 runs; whole-machine cycles minus idle)

| | Styx F6 | kernel WG | wireguard-go | BoringTun |
|---|---|---|---|---|
| Max, Gbit/s (tx / rx) | 9.07 / 8.99 | 2.81 / 2.87 | 9.42 / 9.41 | 1.73 / 1.70 |
| cycles/byte at 1 Gbit/s | 38.4 | 64.3 | 46.7 | 91.2 |
| cycles/byte at 2 Gbit/s | 23.7 | 48.5 | 34.9 | (max 1.7) |
| cycles/byte at 3 Gbit/s | 18.7 | 46.9 (max 2.8) | 29.9 | (max 1.7) |
| cycles/byte at max | 10.0 | 47.0 | 19.2 | 62.6 |
| RTT idle p50 / p99, µs | 334 / 504 | 782 / 1150 | 196 / 447 | 309 / 533 |
| RTT under upload p50 / p99, µs | 1960 / 4560 | 1350 / 1690 | 3010 / 4520 | 446 / 1490 |

- Styx's single flow is now 9.0 Gbit/s; 0062 measured 6.8. 0064's push
  dispatch is the change. At W = 1 it is still 6.9 (below).
- Styx still uses the fewest cycles per byte at every fixed rate.

## A 1400-byte path with ICMP blocked (3 runs, unpaced)

Two routers between the ends. Their link has MTU 1400, and both drop all
ICMP. The tunnel MTU stays 1420, so full-size packets do not fit.

| | Styx F6 | kernel WG | wireguard-go | BoringTun |
|---|---|---|---|---|
| Gbit/s (tx / rx) | **8.41 / 8.69** | 1.32 / 1.35 | 0.00 / 0.00 | 0.00 / 0.00 |
| cycles/byte | 10.4 | 77 | - | - |

- Styx settles on E = 1336 (as in the M3 netns test) and keeps 94% of
  its clean-link rate.
- Kernel WireGuard leaves DF clear, so R1 fragments every full packet.
  It still works, at 47% of its own clean rate.
- wireguard-go and BoringTun stop. Their full-size packets leave with DF
  set and vanish at R1. No ICMP comes back, and inner TCP never recovers
  in 10 s. Pings still pass, because they are small.

## M5: F5 against F6 (alternating runs)

### Single-flow throughput (5 runs each, Gbit/s, tx / rx)

| W | F5 | F6 |
|---|---|---|
| 1 | 6.90 [6.52-7.18] / 6.82 [6.50-7.04] | 6.92 [6.80-7.01] / 6.81 [6.79-6.92] |
| 2 | 9.28 [7.85-9.36] / 9.05 [7.75-9.35] | 9.28 [8.94-9.47] / 9.17 [6.93-9.19] |
| 4 | 9.52 [8.38-9.57] / 9.27 [8.51-9.35] | 9.59 [9.41-9.70] / 9.23 [9.11-9.34] |

The §11 target, "no lower than Feature 5 beyond run-to-run spread", is
**met**.

### CF-4, the m5-gro profile (3 runs each, cycles per packet)

| W | F5 receive | F6 receive | F5 send | F6 send |
|---|---|---|---|---|
| 1 | 127.0 [125.4-128.8] | 118.6 [117.9-120.5] | 76.5 [76.1-76.7] | 79.9 [79.2-82.1] |
| 2 | 166.5 [164.4-169.2] | 168.0 [167.6-168.1] | 109.1 [108.5-110.0] | 112.1 [109.0-116.1] |
| 4 | 179.8 [178.5-181.3] | 182.1 [179.7-182.5] | 126.9 [126.5-128.3] | 126.8 [118.2-132.8] |

§11: "within 175 receive / 115 send, and no more than 2 cycles above
Feature 5".
- **Missed: the 2-cycle rule on send at W = 1.** F6 is 3.4 cycles above
  F5, and the ranges do not overlap. At W = 2 it is +3.0, and at W = 4
  receive +2.3, but within the spread.
- **Missed: the absolute caps at W = 4**, by F5 as much as by F6:
  receive 180 to 182, send 118 to 133. F5 already exceeds them there.
  Push dispatch (0064) moves AEAD to helpers and adds handoff cycles to
  each packet.

Where the 3.4 send cycles at W = 1 go (per-symbol diff, mean of 3
profiles each):
- `serve_tun_vnet` +1.6. This is the per-super-packet path check
  (`fit_superpacket`, the `path` load).
- The `aead_encrypt` wrapper +1.6, with no code change. This is layout.
- `route_and_send` +0.5 and `add_dest` +0.7: no longer inlined.
- `Control::drain_rings` +0.6: the control thread, which now runs the
  path driver.

No single item is large. Making the path check part of the existing
endpoint lookup might win back about 1.5 cycles. It is not built.

### Syscalls per packet (3 runs, median)

| W | F5 receive | F6 receive | F5 send | F6 send |
|---|---|---|---|---|
| 1 | 0.0840 | 0.0842 | 0.0907 | 0.0909 |
| 2 | 0.0931 | 0.0969 | 0.0904 | 0.0919 |
| 4 | 0.1057 | 0.1024 | 0.1026 | 0.1033 |

There is no change beyond the spread. Feature 6 adds no syscall to the
data path; PTBs and probes are rare.

## Settle time

§11 asks for 2 round trips after the first data on a clean 1500 path.
The netns logs from M3 show about 1 s plus 2 round trips. The driver
re-checks a peer that waits on data once a second (0072). This is
**missed**, for the owner.

## QEMU check (vhost on, static Release 7a166b8)

- Functional, on taps with virtio offloads: all six pass on the first
  run (`tunnel engine`, `tunnel kernel`, `tunnel engine off`,
  `rekey engine`, `phone engine`, `phone kernel`).
- Equal cores against kernel WireGuard (3 runs each way, median Gbit/s,
  tx / rx):

| vCPUs | Styx F6 | kernel |
|---|---|---|
| 1 | 4.36 / 4.37 | 2.59 / 2.59 |
| 2 | 5.54 / 5.48 | 3.81 / 3.79 |
| 4 | 5.74 / 5.80 | 4.38 / 4.26 |

At 4 vCPUs this matches 0065's vhost-on figure for F5 (5.85 / 5.71).

## For the owner

1. **The 2-cycle send rule** (+3.4 at W = 1). Three choices:
   - accept it;
   - fold the path check into the endpoint lookup and measure again;
   - widen the rule to 4 cycles.
2. **The CF-4 caps at W = 4.** F5 already exceeds them since 0064.
   Raise them to about 185 / 135, or treat W = 4 as outside the cap.
3. **Settle time.** About 1 s plus 2 round trips, against 2 round trips.
   A timer at the first data packet, in place of the 1 s check, would
   meet it.
