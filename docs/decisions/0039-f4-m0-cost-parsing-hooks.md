# 0039: Feature 4 M0, D1 (per-packet cost), D5 (inner parsing), D7 (Feature 3 hooks)

**Status:** recorded, 2026-12-10, for the owner's review. Nothing here
changes §2 to §8 of the Feature 4 document; where the code differs from
§9 the difference is listed.

## D1. Where today's per-packet cycles go

No new `perf annotate` run was made for D1. Decision 0027 (Feature 2 M5b)
already attributed the per-packet cycles of the same loop after its
fixes (send 78.6, receive 154.2 cycles of `feature 2 total` over the
Feature 1 baseline), and the Feature 3 tip measured here on 2026-12-10
gives the same range (send 71.9 to 80.4, receive 146.3 to 155.3; the
F3-tip baseline in the morning summary). The worker loop has not changed
shape between the two, so 0027's table is used.

| Item (0027) | Send | Receive | Feature 4 mechanism (§9) |
|---|---|---|---|
| Per-packet TUN `write` and the cache/TLB cost after it | n/a | 58 | §4.2: one `write` per coalesced packet (M3) |
| Allowed-IPs lookup (`RouteTable::lookup`) | 18 | n/a | §3.1: once per super-packet (M2, done) |
| Buffer pool alloc, free and lookups | 10 | 25 | §3.1 and §4.1: one Large buffer per super-packet or output chunk instead of one Small per packet; single packets unchanged |
| Counters, activity ticks, peer-table reads | 3 | 23 | §9: per super-packet (send, done) and per GRO batch (receive, M3) |
| TUN `read`, `sendmmsg`, `recvmmsg` wrappers | 6 | 1 | per super-packet / per GRO batch |
| Clock and RCU, per wakeup | 1 | 7 | none (already per wakeup) |
| The rest of the loop: dispatch, grouping, batch set-up | 45 | 40 | partly: one group per super-packet; not for single packets |

**Items nothing touches:** clock and RCU (1 and 7) and, for single
packets that are not part of a super-packet, the rest of the loop (45 and
40). For bulk traffic the untouched part is 8 cycles per packet, well
under the 50-cycle stop line. For traffic made only of single packets
(small UDP, interactive), Feature 4 changes nothing per packet, and the
M2 measurement confirms it: the small-packet profile (`baseline`) is
74.3 to 76.8 send and 151.5 to 153.8 receive, the same as before. That is
expected by §15 and is not a reason to stop.

## D5. Inner header parsing

All inner parsing on the data path already goes through generated
validators (`proto/messages.cpp`):

- `InnerPacketView::parse` (length recovery after `pad16`, the
  allowed-IPs source check on receive, the destination lookup on send)
  calls `WireCheckCompleteInnerIpv4` and `WireCheckCompleteInnerIpv6`.
- The M1 additions (`check_vnet_hdr`, `check_inner_ipv4_header`,
  `check_inner_ipv6`, `check_inner_tcp`, `check_inner_udp`) are generated
  too, each with a fuzz target.

Nothing is parsed by hand, so §7 needs no replacement work.

**Finding F1.** Feature 1's `InnerIPv4` type accepts an IPv4 header
length (IHL) of 0 to 4 words. That is enough for what Feature 1 reads
(the total length and the two addresses, at fixed offsets), but such a
header is not a valid IPv4 header. The segmenter and coalescer use the
new `InnerIPv4header` validator, which requires IHL ≥ 5, so Feature 4's
own code never relies on the looser type. Proposed: tighten `InnerIPv4`
to IHL ≥ 5 in a later feature (it changes Feature 1's accepted set, so it
is the owner's call), or leave it, since Styx only reads fixed fields.

## D7. Feature 3's hooks in the worker loop, as implemented

Line numbers are `src/styx/engine/worker.cpp` at commit 6ba971c.

| Hook | Where | Runs | After M2 |
|---|---|---|---|
| Owner check (`misrouted` counter) = §3.4's `rx_missteered` | `on_data`, line 428 | per received packet | M3: per run of equal receiver indices |
| Activity tick, last receive (`touch(last_rx)`, wake bit `wake_rx`) | line 436 | per packet, compare first | M3: per GRO batch |
| Roaming (`roam`, owner writes the endpoint) | line 439, body 481 | per packet with a new maximum counter | M3: once per GRO batch, highest counter |
| Rekey on receive (`want_handshake(rekey_on_receive)`) | line 442 | per packet, flag test | unchanged (flag test) |
| Promotion doorbell (`on_promoted`, `NextPromoted`) | line 445, body 499 | on `commit()` promoting | unchanged (`commit()` stays per packet) |
| Activity tick, last data receive (`touch(last_data_rx)`) | line 449 | per data packet | M3: per GRO batch |
| Send ticks (`note_sent`: `last_tx`, `last_data_tx`, `wake_tx`) | body 704 | per batch of single packets | per output chunk of a super-packet (done) |
| Rekey on send (`want_handshake(rekey_on_send)`) | 696, 1147 | per batch | per output chunk (done) |
| Disabled-peer drop (`disabled_drop`) | `stage_group`, 639 | only when no keypair can send | unchanged: a super-packet with no keypair goes the single-packet way and is dropped there per segment |
| Staged generations (`staged_gen`) | 769, 786 | per wakeup per peer | unchanged |
| Staging (`stage`, `want_handshake(staged)`) | `stage_group` | when no keypair | unchanged; a super-packet whose peer has staged packets sends them first, then goes the single-packet way |

**Mapping to §9.** The table matches §9 with one difference: §3.1's
"disabled peer: drop the whole super-packet" is implemented by splitting
into single packets, which then reach the existing drop in
`stage_group`. The result (every segment dropped and counted in
`disabled_drop`) is the same; the split costs one copy per segment on a
path that only runs for a disabled peer. Feature 3's decisions are
still under review (0036), so this mapping stays provisional, as §0 says.
