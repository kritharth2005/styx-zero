# 0054: Feature 5 E3, the remaining CF-4 cycles itemised

**Status:** check done, 2026-12-25. **The stop rule fires:** the items no
mechanism in the specification removes come to about 135 cycles on
receive and about 80 on send, both above 50. Reported to the owner before
M2 (questions at the end).

## Method

- `run.sh m5-gro engine styx` (engine to engine, GRO on, one TCP flow, W =
  1, Feature 4 §15 accounting as in 0044), five runs, release preset,
  GCC 13, at `27887be`; mains power (checked), P-cores 0 to 11.
- `perf record -e cycles:u`, then per-symbol cycles per packet over the
  CF-4 categories of `baseline_report.py`, and `perf annotate` (release
  asm) of `on_data`, `parse_inner`, `serve`, the coalescer, `segment` and
  `serve_tun_vnet`. Hot instructions were mapped to source through the
  same code built with `-O3 -g` (`ctr-rwd`).
- Itemised run: the median one in both directions (`ACMRKE`).

## Totals (cycles per packet)

| | Runs | Median | 0044 / 0046 |
|---|---|---|---|
| Receive | 157.8, 157.9, 161.8, 161.8, 162.2 | **161.8** | 164 / 160 to 162 |
| Send | 94.3, 95.7, 98.9, 100.5, 100.7 | **98.9** | 94 / 95 to 98 |

Both within Feature 4's regression limits (send ≤ 100 holds at the median;
two runs were 100.5 and 100.7).

## Receive, 161.8

| Part of the loop | Cycles | Removed by (specification) |
|---|---|---|
| `on_data` per-packet glue: call frames and stack protector around `decrypt`, `commit`, `parse_inner`, `offer` (~13); the `rx_data` counter and a flag test (~6); endpoint compare for roaming (~4); activity tick compare (~2); result checks and dispatch (~16) | 41.1 | **Partly.** §14's memoised endpoint compare and activity tick over a drain: ~6. §3 jobs, counters once per job: ~6. The rest stays: stage 3 still calls `commit`, `parse_inner` and the coalescer per packet |
| `io::parse_inner`: inner IPv4/TCP header parse for the coalescer key | 35.2 | **None** |
| Coalescer: `offer` 13.4, `can_merge` 12.9, `append` 9.2, `write_entry` 4.2, `flush` 2.3, `start` 1.4, rest 0.8 | 44.2 | **None** |
| `serve`: `recvmmsg` drain, GRO split, `classify` per segment, dispatch. Includes a fixed 1,792-byte `memcpy` per GRO receive (the Small buffer's bytes into the Large one, `on_gro_message`, 0041): ~5 | 18.6 | **Partly.** §14's memoised source parse: ~2. The copy: none |
| `urcu_memb_read_ongoing`: the `STYX_ASSERT(in_rcu_read_section())` at the top of `decrypt` and `commit`, a liburcu call each, per packet | 7.5 | **None** |
| TUN write: `TunSink::write`, `write_packetv`, vnet header (one write per 30.6 segments here) | 6.8 | **None** |
| Loop and the ACK send path: `run_worker` 3.9, `serve_tun_vnet` 1.9, vDSO, `gro_segment_size`, epoll | 8.9 | **None** |

**Removed by the specification's mechanisms: about 14 to 25** (the low end
counts only the named levers; the high end adds a guess for call overhead a
per-job loop could fold). **Untouched: about 135 to 145.**

## Send, 98.9

| Part of the loop | Cycles | Removed by (specification) |
|---|---|---|
| Segmenter: `segment` 44.3, `header_sum` 5.4, `plan_segments` 0.8 | 50.5 | **None** (see below) |
| `serve_tun_vnet`: TUN read loop, route lookup (once per super-packet), encrypt dispatch, staging, per-segment `tx_` entries (~1.6) | 15.6 | **Partly.** Stage 1/3 split and merged `sendmmsg` change the queueing; the allowed-IPs trie changes nothing here (one lookup per ~34 segments). Guess: ≤ 5 |
| `parse_vnet_hdr` | 3.4 | **None** |
| Loop and syscall wrappers: `serve` 7.1, `run_worker` 5.2, vDSO, liburcu, `send_batch`, control-message set-up | 14.6 | **None** (merged `sendmmsg` cuts system calls, not these user cycles) |
| The ACK receive path, counted per packet sent: `on_data` 3.8, `parse_inner` 2.2, coalescer 5.4, TUN write 3.1 | 14.5 | **Partly**, as on receive: ~2 |

**Removed: about 5 to 7. Untouched: about 80.**

## What this means

- The receive figure is dominated by Feature 4's inner-packet work:
  `parse_inner` plus the coalescer are 79 of 162, and the segmenter is 50
  of 99 on send. The specification has no mechanism for either. Decision
  0047 moved CF-4 here "with the per-batch decrypt and commit and a
  **segmenter restructure** that it needs"; the restructure is not in the
  Feature 5 specification.
- CF-4 counts cycles over Feature 1's baseline, so `decrypt`, `commit` and
  the validators are outside it (156 and 108 cycles a packet on receive
  here). A3's run commit therefore cannot lower CF-4; it only shortens the
  serial stage (§1 rule 5).
- §14 adds handoff and retirement to CF-4 from now on, which only adds
  cycles.
- Small items outside the specification that are cheap to remove: the two
  per-packet RCU-section asserts (7.5: check once per batch instead), and
  the GRO contiguity copy (~5: receive GRO batches straight into the Large
  buffer).

## For the owner

1. **CF-4 = 50 in Feature 5.** Not reachable with the mechanisms in the
   specification: receive ends near 135 to 145 at best, send near 80.
   Choose one:
   - (a) add an inner-packet restructure to Feature 5: segmenter templates
     (headers written once per super-packet, per-segment patch of length,
     id, sequence and checksum), an inner parse done once per flow run
     instead of per packet, and a coalescer that merges on that run; plus
     the two small items above;
   - (b) revise CF-4 for Feature 5 to Feature 4's limits plus the
     pipeline's own cost (for example, send ≤ 100 and receive ≤ 165
     including handoff and retirement), and move 50 to a later feature;
   - (c) (a) with a revised target set from its measured result.
2. **M2 waits** for this answer, per E3's stop rule. M1 (the structures)
   does not depend on it.
