# 0044: Feature 4 M5, baselines and CF-4

**Status:** proposed, 2026-12-21. CF-4 is not met; the owner decides
between a revised target and more work (end of this file).

## Setup

- i7-12700H, P-cores 0 to 11 (container `--cpuset-cpus=0-11`), on mains,
  laptop otherwise idle. Kernel 7.3.6-arch1-2, governor powersave with
  turbo, so cycles are compared, not nanoseconds.
- Release engine (GCC 13), W = 1, tip 77b77e4 plus this harness.
- `run.sh baseline kernel styx` with `STYX_BASELINE_M5=1`, five runs;
  `run.sh m5-gro engine styx`, three runs. Median, then the range. Run 1
  of five lost its final PASS line to an edit of run.sh mid-run; its
  measurements were all logged and are kept.
- Worker cycles: `perf record -e cycles:u` on the engine, sorted by
  `baseline_report.py`. "Feature 2 total" is Feature 2's §14 figure as
  before (0026). "CF-4 total" adds Feature 4's per-packet io
  (`styx::io::` without copy and checksum), as A7 counts it.
- veth GRO is off for the standard part of the baseline (as in 0026, for
  comparison) and on from the M5 part onwards.

## Results against §15

| Item | Target | Measured | |
|---|---|---|---|
| CF-4, bulk shape, send | ≤ 50 | 94 (93.9 to 94.7) engine to engine; 133 (131 to 136) to kernel WG | missed |
| CF-4, bulk shape, receive | ≤ 50 | 164 (163 to 165) on GRO batches of about 20 | missed |
| Small-packet shape, Feature 2 total | ≤ 85 send, ≤ 160 receive | 75 (74 to 77), 148 (144 to 156) | met |
| Small-packet shape, CF-4 total | reported | 101 send, 244 receive | |
| `copy_and_csum`, 1,400 B, AVX2 | ≤ 0.15 cycles/byte | 0.07 GCC 13, 0.06 Clang 19 (99, 89 cycles) | met |
| Segmenter per segment, no copy | ≤ 20 cycles | 45 GCC 13, 39 Clang 19 | missed (as 0037) |
| Coalescer per segment | ≤ 25 cycles | 40 GCC 13, 37 Clang 19 | missed (as 0037) |
| Syscalls per packet, bulk TCP send | ≤ 0.05 | 0.092 engine to engine; 0.14 to kernel WG | missed |
| Syscalls per packet, bulk TCP receive | ≤ 0.1 | 0.083 on GRO batches; 0.26 from kernel WG | met on batches |
| CPU per byte, single TCP flow | ≤ wireguard-go | engine 1.48 / 1.67 ns/B; wireguard-go 3.30 / 11.26 (send / receive) | met |
| TCP throughput, W = 1 | ≥ 3 × 0026 (1.66, 2.55) | 3.45 send (2.1×), 4.47 receive (1.75×) Gbit/s | missed |
| RTT under a saturating flow, p99 | reported | 8.06 ms upload, 6.75 ms download; idle 0.93 ms | |
| 30 s flow: retransmits, socket drops | reported | send 0 and 0; receive 81 and 81 (0 to 187) | |

Kernel WireGuard on the same topology: TCP 3.61 and 3.69 Gbit/s, machine
CPU 11.4 and 11.1 ns/B. The engine's machine-wide CPU per byte is 6.9 and
3.4 ns/B, wireguard-go's 9.5 and 18.8.

**Receive needs a GSO sender for GRO.** Kernel WireGuard sends single
datagrams and veth never merges them (`rx_gro_messages=0` with GRO on), so
the kernel-WG runs show the receive path at batch size 1. `m5-gro` uses a
second engine, whose GSO sends arrive as batches of about 20.

**Latency under load.** The p99 rises by about 7 ms on upload and 6 ms on
download. On download that is the engine's 4 MiB socket buffer (8 MiB in
effect) draining at about 4.5 Gbit/s, 7.5 ms; every receive retransmit is
one of its drops (0043). Where the upload queue sits was not located.

## Where the bulk cycles are (engine to engine, median run)

| | Send | Receive |
|---|---|---|
| Feature 2: engine, rt, os | 33 | 78 |
| Feature 4: io | 60 (`segment` 43, vnet parse) | 79 (`parse_inner` 35; the rest below the top-15 symbols) |
| liburcu, vdso | 2 | 7 |
| **CF-4 total** | **94** | **164** |
| Not counted: copy and checksum | 156 | 3 |
| Not counted: AEAD | 4,216 | 4,206 |

On receive, Feature 2's part is mostly per packet still: `on_data` 47,
`commit` 21 and the loop. The segmenter and coalescer are the M1 numbers
0042 deferred here; together they are about 60 of the 94 and 40 of the 164.

## For the owner

1. **CF-4.** Accept the measured 94 send, 164 receive as the revised
   target for Feature 4, and carry the rest to Feature 5 (which spreads
   the AEAD and can batch `commit`)? Or keep M5 open for the segmenter
   templates and per-batch receive hooks first?
2. **Throughput 3×.** The worker spends about 90% in the AEAD, so W = 1
   cannot reach 3× without Feature 5's parallel crypto. Accept 2.1× and
   1.75×, with the CPU-per-byte win as Feature 4's result?
3. **Syscalls on send** (0.092 against 0.05): GSO messages carry about 20
   segments. Accept, or look at larger `sendmmsg` batches?
