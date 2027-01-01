# 0066: Feature 6 checks C1 and C2, DF today and who sends probes

**Status:** checked 2026-12-31 on feature-06-path-mtu (d6d521c). C1 run in
namespaces, script `build/f6/c1.sh` (local, untracked).

## C1. DF today

- No socket in `src/` sets `IP_MTU_DISCOVER` or `IPV6_MTU_DISCOVER`, so the
  worker sockets use the Linux default for UDP, `IP_PMTUDISC_WANT`: DF set.
- Run: A (Styx, W = 1) to R to B (kernel WireGuard). R's link to B has MTU
  1400 and R drops all ICMP. Inner pings of 1028 and 1420 bytes (outer 1480):

  | A side | 1028 B | 1420 B | outer 1480 B on A's link |
  |---|---|---|---|
  | Styx, d6d521c | 5 of 5 | **0 of 5** | sent with DF, then lost at R |
  | Styx with §3.1 (`IP_PMTUDISC_OMIT`) | 5 of 5 | 5 of 5 | DF clear, R fragments |
  | kernel WireGuard | 5 of 5 | 5 of 5 | DF clear, R fragments |

- So today a path below 1452 + 28 bytes with ICMP blocked black-holes every
  full-size packet. §3.1 alone fixes it on IPv4, at the cost of fragments.

## C2. Who sends keepalives

- `SendKeepalive` runs on the control thread (`Control::send_keepalive`):
  it reserves a counter, seals, and calls `send_one` on **the owner
  worker's UDP socket**. The handshake thread also sends on worker sockets.
  So no socket today is used by one thread only.
- Decision for probes (§6):
  - IPv6: `IPV6_DONTFRAG` as a control message on the probe's `sendmsg`,
    which affects that datagram only. Any thread may send it.
  - IPv4: the owner worker sends its peer's probes itself and sets
    `IP_PMTUDISC_PROBE` around the send on its own socket (`DO` would apply
    ICMP-learned values; `PROBE` sets DF and ignores them). Control asks the
    owner through the existing control-to-worker path.
  - In that window another thread may send a keepalive or handshake on the
    same socket with DF set. Those are at most 148 bytes, so DF on them
    cannot cause a loss. Data packets come only from the owner, which is
    busy sending the probe.
- Rejected: a separate socket for probes. With reuseport it joins the group
  and could receive packets the steering program does not route (handshakes
  fall back to the kernel hash), and a socket bound elsewhere would change
  the source port, which stock peers would take as roaming.
