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

## Measured

To be filled in from the M3 baseline run.
