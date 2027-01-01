# 0068: Feature 6 checks C4 and C5, GRO with DF clear and segment counts

**Status:** checked 2026-12-31. Engines: the F6 tree with and without
§3.1 (`IP_PMTUDISC_OMIT` on IPv4, `IPV6_PMTUDISC_DONT` on IPv6); otherwise
the same build. Mains power, laptop idle.

## C4. GRO with DF clear

Datagrams per GRO receive (`rx_gro_segments / rx_gro_messages`, the
receiving side's worker summaries):

| Link | DF set (today) | DF clear (§3.1) |
|---|---|---|
| veth, `run.sh m5-gro`, W = 1, 3 runs alternating | 19.91, 19.92, 19.91 | 19.92, 19.92, 19.92 |
| virtio, VHOST=on, 2 vCPUs, W = 2, 3 runs alternating | 27.59 to 27.86 | 27.62 to 28.20 |
| virtio, VHOST=off, 2 vCPUs, W = 2, 3 runs alternating | 2.28 to 2.62 | 2.28 to 2.62 |

- Clearing DF does not reduce GRO on any of them. With vhost off the ratio
  follows each run's throughput, which spreads widely (2.9 to 4.9 Gbit/s),
  for both builds alike.
- With vhost on, GSO batches cross the tap whole, so the ratio is about 28,
  not the 2.5 that 0062 measured with vhost off.
- Throughput was recorded but is not a speed result: 3 runs of each build
  overlap fully (VHOST=on tx 5.88 to 6.53 Gbit/s for both).
- The 1st VHOST=on run of the DF-clear build was rerun after a capture step
  in the script hung; its numbers are from the rerun.

## C5. Segment counts

- `send_superpacket` already splits a super-packet into GSO messages of at
  most `min(64, 65535 / segment size)` segments (`gso_max_segments`,
  `gso_max_bytes`), each one job of at most `tx_job_max` = 64. A smaller
  `gso_size` gives more messages, never a larger one.
- At E = 1280 a 64 KiB TCP super-packet gives 53 or 54 segments, one
  message. Smaller segments (down to the TCP minimum) already reach this
  code today from the TUN, and pass the same loop.
- A super-packet's jobs share the owner's 32 transmit slots as before; when
  they are full, the existing inline path runs (Feature 5 §5).
- So the job, slot and buffer limits hold. Re-cutting needs only a new
  `gso_size` for the existing segmenter (§4), which M2 adds.
