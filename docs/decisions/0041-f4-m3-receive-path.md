# 0041: Feature 4 M3, the receive path as built

**Status:** proposed, 2026-12-10. Made during the overnight run without
the owner; each choice below can be changed later and is listed for
review.

## What M3 delivers

- `UDP_GRO` turned on for every worker socket when `Offload = auto`. GRO
  is on for all sockets or none: if any socket refuses, it is turned off
  again on the others, because a worker arms 64 KiB receive buffers only
  with it on, and a GRO batch received into a 1,792-byte buffer would be
  cut short. The startup line gains `udp_gro=`.
- With GRO on, a worker receives up to R = 8 messages per `recvmmsg`.
  Each message is armed with a Small buffer (the first 1,792 bytes) and a
  Large buffer (the rest of 65,535). A message that fits the Small buffer
  is handled there with no copy and the Large buffer goes back to the
  pool; a longer one (a real GRO batch) has its first 1,792 bytes copied
  to the Large buffer's front so the batch is contiguous, and every
  segment is decrypted in place there.
- Every decrypted data packet goes to the coalescer (§6), which writes
  merged TCP packets (and UDP when the TUN accepted `USO4 | USO6`) with
  one `writev` behind a virtio-net header, and everything else alone
  with flags 0, in order within its flow. Buffers are held until the
  coalescer's flush at the end of the wakeup, then freed.
- New counters: `rx_gro_messages`, `rx_gro_segments`, `tun_writes`,
  `tun_coalesced`.
- `os::set_udp_gro`, `os::gro_segment_size`, `os::write_packetv`; a
  loopback test that a GSO send arrives as one GRO receive with its
  segment size.

## Choices that differ from, or fill gaps in, the document

1. **Per-packet checks stay per packet.** §4.1 hoists the endpoint
   compare, the activity ticks and the receiver-index lookup to once per
   GRO batch, and decrypts a batch's segments in one call. M3 runs each
   segment through the existing `on_data` (decrypt, owner check,
   `commit()`, ticks, roaming). The ticks are a compare against a cached
   value, the roaming check reads the per-wakeup endpoint cache, and the
   index lookup is a table read, so the saving is a few cycles per
   packet; it is left for M5, where CF-4 is measured, so the first cut
   keeps Feature 3's hooks exactly as they are (0039 D7). The result is
   the same as per-batch evaluation, because the source does not change
   within a batch.
2. **R = 8 is also the cap without GRO merging.** Each `recvmmsg` with
   GRO on takes at most 8 messages (it took up to 32 before), because
   each needs a Large buffer. With a peer that does not send GSO (kernel
   WireGuard, wireguard-go), every message is one datagram, so this is
   more system calls per packet than before. Measured below.
3. **Owner check = `rx_missteered`.** The existing `misrouted` counter is
   the §3.4 check (0039 D7); it runs per segment, so a data segment
   behind a handshake message in one batch is dropped and counted there.
   It is not renamed, to keep Feature 2's counter name.
4. **A packet whose inner headers do not parse** (it passed
   `InnerPacketView`, which is looser, 0039 F1) is written alone with a
   zero header, not dropped.

## Measured (W = 1, owner's laptop, mains power, release preset, 2026-12-10)

`tests/netns/run.sh baseline kernel styx`: kernel WireGuard on side A,
the engine on side B. Kernel WireGuard does not send UDP GSO, so on this
veth setup every engine receive is a single datagram (`rx_gro_messages`
0); the receive gain comes from the coalescer.

| | Feature 3 tip | M2 | M3 |
|---|---|---|---|
| TCP A→B (engine sends), Gbit/s | 2.09 | 3.60 | 3.76 |
| TCP B→A (engine receives), Gbit/s | 3.06 | 2.90 | **4.74** (207 retransmits) |
| UDP A→B / B→A, Gbit/s | 2.19 / 3.00 | 2.06 / 3.04 | 2.12 / 3.32 |
| Small-packet profile, send, cycles | 71.9 to 80.4 | 74.3 to 76.8 | 74.7 to 79.9 |
| Small-packet profile, receive, cycles | 146.3 to 155.3 | 151.5 to 153.8 | 141.2 to 145.8 |
| RTT p50, µs | 648 | | 654 |

Kernel to kernel in the same run: TCP 3.56 and 3.62 Gbit/s. The engine's
receive now beats kernel WireGuard's on this setup by 31%, and its send
matches it.

In the receive profile (small UDP, USO on), 2,781,603 packets went out in
86,947 TUN writes, 86,929 of them merged: 32 packets per write. The
retransmits on TCP B→A are new (0 before); they were not investigated
overnight. Candidates: the receive socket now overflows at the higher
rate, or a coalesced write is refused under load (`tun_write_drop`).

## Engine to engine (added 2026-12-10)

`NetnsEngine.w2.engine.gro` runs a second engine in place of the stock
peer, with `ethtool -K gro on` on both veth ends, and sends 64 MiB over
one TCP flow each way, checked by SHA-256. Batches do arrive coalesced
(debug build, 7.3.6, one run):

| | A sends, B receives | B sends, A receives |
|---|---|---|
| GSO messages sent | 2,326 | 2,267 |
| GRO batches received (more than one datagram) | 2,326 | 2,267 |
| Segments in those batches | 49,056 | 49,054 |
| Coalesced TUN writes | 1,395 | 1,322 |

Every GSO message arrived as one GRO batch of about 21 datagrams. The
owner check ran per segment at W = 2 with `misrouted` 0 on both sides;
the alloc guard was clean on both engines. The CI image gains `ethtool`
(allowed for Feature 4).
