# 0040: Feature 4 M2, the send path as built

**Status:** proposed, 2026-12-10. Made during the overnight run without
the owner; each choice below can be changed later and is listed for
review.

## What M2 delivers

- TUN queues opened with `IFF_VNET_HDR` when `Offload = auto` (the
  default); `TUNSETVNETHDRSZ` 10 and `TUNSETVNETLE` 1 on each queue;
  `TUNSETOFFLOAD` tried with all five flags, then `CSUM | TSO4 | TSO6`,
  then 0 (§2.1, 0038 D2a).
- `UDP_SEGMENT` probed on every socket; GSO is on only if every socket
  accepts it. A GSO send that fails with `EIO` or `EINVAL` turns GSO off
  for the worker, counts `tx_gso_fallbacks`, and resends the same
  message as single datagrams from the same buffer (`send_split`).
- `IoCapabilities` in `Runtime`, one startup line
  (`io: vnet_hdr= tun_offloads= udp_gso= workers=`).
- New counters: `tx_superpackets`, `tx_segments`, `tx_gso_messages`,
  `tx_gso_fallbacks`, `vnet_bad`, `inner_bad`.
- `Offload = auto | off` in `[Styx]`; the netns harness writes it from
  `STYX_ENGINE_OFFLOAD`, so the matrix runs both ways.

## Choices that differ from, or fill gaps in, the document

1. **Counter reservation per output chunk, not per super-packet.** A
   super-packet of more than S segments, or more than 65,507 wire bytes,
   becomes several `sendmsg` calls. Each chunk is one `encrypt` batch (one
   `fetch_add`). With S = 64 and a 1,420-byte MTU, a 64 KiB TSO
   super-packet is two chunks. Reserving for the whole super-packet up
   front would need a second API; the extra `fetch_add` is under one
   cycle per segment.
2. **S = 64** (0038 D4: 7.3.6 allows 128, but 65,507 bytes caps a chunk
   at 45 full segments anyway). The constant is `gso_max_segments`.
3. **Staged or keyless super-packets go the single-packet way.** If the
   peer has staged packets, or `encrypt` finds no keypair, the remaining
   segments are each written into a Small buffer and passed to the
   existing `route_and_send`, which stages them, asks for a handshake, or
   drops them for a disabled peer (0039 D7). This keeps Feature 3's
   staging code as the one place for those rules. It costs a copy per
   segment, only on a path that runs while there is no keypair.
4. **`Offload = off` keeps Feature 2's plain I/O path.** §16 says the
   interim plain I/O is removed and `Offload = off` is the only way back.
   Here `Offload = off` *is* that path, unchanged, so the matrix "with
   offloads off" tests the same code as before Feature 4. Removing the
   duplicate (running single datagrams through the vnet path with
   offloads set to 0) is left for M5, once both paths are measured.
5. **A5 (`PoolLarge` 128) not applied.** The worker takes one Large
   buffer per TUN wakeup and one per output chunk. 128 Large buffers per
   worker would pass the 8 MiB `RLIMIT_MEMLOCK` default at W = 4. The
   current Large count is kept, and `pool_exhausted` counts any
   shortfall; none was seen in the benchmarks.
6. **Single packets are written to TUN with flags 0** (0038 A2 option
   (i)): `DATA_VALID` is not honoured by 7.3.6, and the receive side
   already verified the AEAD, so the kernel's own checksum check is
   kept.
7. **Reads scatter with `readv`.** Each TUN read goes into a Small buffer
   at `headroom − 10` (so the vnet header lands just before the packet)
   plus the wakeup's Large buffer for the remainder. A packet that fits
   the Small buffer is sent from it with no copy (its `NEEDS_CSUM`
   checksum finished in place, a UDP checksum of 0 written as 0xFFFF). A
   super-packet is moved to the Large buffer's front with one copy of
   the Small part. The first version copied every single packet and
   looked the vnet header up again on write; it cost 14 cycles per sent
   packet and 30 per received packet in the small-packet profile, so it
   was replaced before commit.
8. **Order.** Single packets read earlier in the same wakeup are sent
   before a super-packet that follows them (`route_and_send(tun_n_)` is
   flushed first), so the TUN order is kept per peer.

## Measured (W = 1, owner's laptop, mains power, release preset)

| | Feature 3 tip | M2 |
|---|---|---|
| TCP A→B (engine sends), Gbit/s | 2.09 | **3.60** |
| TCP B→A (engine receives) | 3.06 | 2.90 (receive is M3) |
| UDP A→B / B→A | 2.19 / 3.00 | 2.06 / 3.04 |
| Small-packet profile, send / receive cycles | 71.9 to 80.4 / 146.3 to 155.3 | 74.3 to 76.8 / 151.5 to 153.8 |

Kernel WireGuard on the same setup: TCP 3.68 and 3.79 Gbit/s.
