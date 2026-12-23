# 0043: Feature 4 M4, buffers, backpressure and accounting as built

**Status:** proposed, 2026-12-10.

## The 207 retransmits of 0041 (0042 item 8)

Rerun of `run.sh baseline kernel styx` with `STYX_BASELINE_TCP_RX_RUNS=3`
(kernel WireGuard sends, the engine receives, W = 1, release). The laptop
was **on battery**, so the rates are not a benchmark; the counts are.

| | Run 1 | Run 2 | Run 3 |
|---|---|---|---|
| Sender retransmits (B) | 103 | 158 | 0 |
| `UdpRcvbufErrors` in A | 103 | 158 | 0 |
| Engine `socket_drops` | 261 in all | | |
| TUN, veth `rx_dropped`/`tx_dropped`, softnet drops | 0 | 0 | 0 |

Every retransmit is one datagram dropped at the engine's full UDP
receive socket; nothing is lost at the TUN, the veth or the backlog.
The engine's one receive worker is the bottleneck (about 4 Gbit/s), so
TCP grows its window until the standing queue in front of it, the
socket buffer, overflows: under load the sender's RTT was 6.3 to 6.8 ms
against 0.2 ms idle, with cwnd about 3,200 segments.

Before this milestone the 4 MiB request was made with `SO_RCVBUF`, which
the kernel caps at `rmem_max` (about 416 KiB in effect). Forcing it
(8 MiB in effect) did not remove the drops (152, 69, 83 in three runs):
as §8.1 says, a larger buffer only moves the loss later and adds
latency. They are reported in M5 (§15), not fixed here.

## What M4 delivers

- `SocketRecvBuffer`, `SocketSendBuffer` (default 4M, `K`/`M` suffixes,
  4K to 1024M), set with `SO_RCVBUFFORCE`/`SO_SNDBUFFORCE`, `EPERM` falls
  back to the capped calls; the `io:` line logs effective/requested.
- TUN link statistics over one rtnetlink socket, once a second on the
  control thread; a rise of `rx_dropped` or `tx_dropped` is a warning,
  and the totals are in the summary. The reply is checked by a new
  generated validator (`LinkReply`) with a fuzz target. If the socket
  or a read fails, the stats are turned off and logged once.
- A6: `tun: txqueuelen= qdisc=` at startup, from the same reply.
- §8.4: UDP receive with GRO pauses below R = 8 free Large buffers; TUN
  reads already pause below 2 (M2). `pool_large_exhausted` counts these.
- `PoolLarge` defaults to 128 (A5).

## Choices that differ from, or fill gaps in, the document

1. **Counter names.** The §8.4 counters exist under the names 0040/0041
   gave them: `rx_gro_messages` (rx_batches), `rx_gro_segments`,
   `tun_coalesced` (rx_coalesced_writes), `tun_writes` minus
   `tun_coalesced` (rx_single_writes), `misrouted` (rx_missteered).
   Unreviewed with 0040/0041 (0042 item 5).
2. **0040 item 5 was wrong:** the pool is not `mlock`ed, so 128 Large
   buffers (8.7 MiB per worker) do not meet `RLIMIT_MEMLOCK`.
3. **`PoolLarge` is at least 16**, so a GRO receive (8) and a TUN read
   (2) can proceed together; below R the UDP source would never resume.
4. **The 50 ms stall test** is the existing `socket-drops` test (0028),
   a 3 s stall under a 28 MB flood; it now also runs with the forced
   8 MiB buffer and still sees the drops and the warning.
5. **The 30 s single-flow test** (`tcp-drops`) uses a Python sender and
   receiver with a SHA-256 check, not iperf3 (not in the CI image). It
   asserts the forced buffer sizes and logs, per direction, the sender's
   retransmits and the receiver's `UdpRcvbufErrors`. First run (debug
   engine, battery): engine sends 0 retransmits; engine receives 28,
   all at A's UDP socket.
   On mains at 828ded4, three runs: engine sends 0 each time; engine
   receives 126, 100 and 84, each equal to A's `UdpRcvbufErrors`.

## Owner answers (2026-12-20)

Accepted as built: items 1 (counter names), 3 (`PoolLarge` at least 16),
4 (the 50 ms stall test) and 5 (Python `tcp-drops`, `ethtool` in the CI
image).
