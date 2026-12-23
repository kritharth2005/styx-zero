# 0038: Feature 4 M0, kernel checks D2, D3, D4 and D6

**Status:** recorded, 2026-12-10. The findings are measurements. Where one
changes the document (A2, §2.2, D3), the proposed change is marked for
the owner's review and not applied to §2 to §8 yet.

## Method

- `tools/io-probe/probe.py` (standard library Python) and `burst.c` (a
  `sendmmsg` sender), run as root in a privileged styx-ci container by
  `tools/io-probe/run.sh`. It installs `ethtool` in the throwaway
  container. Each probe makes its own network namespaces, veth pairs and
  TUN devices, and removes them.
- **Kernel:** the owner's laptop, Linux 7.3.6-arch1-2, x86-64
  (i7-12700H). The CI kernel (ubuntu-24.04 runners, 6.8 or later) is
  **not checked yet**: the probes have to run once on a runner, which
  needs a push. Until then every finding below is for 7.3.6 only.
- Run 2026-12-10, 03:57 to 04:05 IST, on mains power. Output is quoted
  from the run's log lines (`D2a ...`).

## D2. TUN offloads

**(a) `TUNSETOFFLOAD` flags.**

| Flags | 7.3.6 |
|---|---|
| `CSUM` | accepted |
| `CSUM | TSO4`, `CSUM | TSO6` | accepted |
| `CSUM | USO4` alone, `CSUM | USO6` alone | **refused, EINVAL** |
| `CSUM | USO4 | USO6` | accepted |
| `CSUM | TSO4 | TSO6 | USO4 | USO6` | accepted |
| `TSO4` without `CSUM` | refused, EINVAL |
| `0` | accepted |

The USO flags must be set as a pair, as the 2022 patch series says.
§2.1's fallback order (all five, then without the two USO flags, then 0)
already sets them together, so it needs no change.

**(b)** `TUNSETVNETHDRSZ` 10 is accepted on each of four queues of a
multi-queue device, and `TUNGETVNETHDRSZ` reads back 10 on each.

**(c) Byte order.** The host is little-endian. `TUNSETVNETLE 1` is
accepted and `TUNGETVNETLE` reads back 1. The engine sets it explicitly,
as §2.1 asks; on this host it changes nothing.

**(d) Super-packet sizes, one TCP flow (MSS 1,380).**

| Path | Reads | Over one MSS | Largest payload | Median payload |
|---|---|---|---|---|
| Local TCP, offloads on | 1,060 | 1,058 | 64,860 (47 × 1,380) | 64,860 |
| Local TCP, offloads off | 25,196 | 0 | 1,380 | 1,380 |
| Forwarded TCP (veth GRO on), offloads on | 1,089 | 1,085 | 64,860 | 64,860 |

- With offloads on, data reads carry `gso_type` 1 (TCPV4), `gso_size`
  1,380 and flags `NEEDS_CSUM`. The few single reads have `gso_type` 0.
- The bulk shape A7 assumes (one 64 KiB read, 47 segments) is what the
  kernel produces, locally and when forwarding. In 2 s the probe moved
  64 MiB with offloads on and 34 MiB with them off. The reader was the
  same Python loop both times, so that ratio is about read counts (1,060
  against 25,196), not about the engine.

**(e) `VIRTIO_NET_HDR_F_DATA_VALID` is not honoured.** A UDP packet
written to the TUN with a bad checksum is dropped with flags 0 **and
with `DATA_VALID`**. A good one is delivered.

**Proposed change to A2 (owner):** a single packet cannot skip the
kernel's checksum check with `DATA_VALID`. Either:

- **(i) write single packets with flags 0** and let the kernel verify
  them. It costs about 0.1 cycles per byte in the kernel, not in the
  engine. This is what A2 already says to do when D2 finds no support,
  and the code will do it by default.
- **(ii) write single TCP and UDP packets as `NEEDS_CSUM` with the
  pseudo-header sum in the checksum field,** so the kernel treats them
  as `CHECKSUM_PARTIAL` and does not verify. That is about two
  checksum-field writes per packet in the engine. It has the same "a
  peer's bad checksum is masked" property as coalesced packets (F2 in
  the M1 plan).

I recommend (i) for now (no code, no new semantics). (ii) is a small
optimisation to measure in M5.

**(f) Coalesced writes are delivered and forwarded correctly.**

- **Forwarded TCPv4:** a 2,950-byte super-packet written with
  `NEEDS_CSUM`, `GSO_TCPV4`, `gso_size` 1,000 and the pseudo-header sum
  in the checksum field. It left through a veth whose TSO, GSO and tx
  checksum offloads were off, so the kernel segmented and checksummed in
  software as a NIC without offloads would need. On the far side: **3
  segments (1,000, 1,000, 950 bytes), every IP and TCP checksum valid,**
  IP IDs 0x100, 0x101, 0x102, `PSH` only on the last.
- **Forwarded UDP_L4 (USO):** 1,480 bytes, `gso_size` 500: 3 datagrams of
  500, 500 and 480 bytes, all checksums valid.
- **Local delivery:** the same TCPv4 super-packet, sent into an
  established connection (a fake handshake from the probe), reached the
  listening socket as 2,950 bytes, intact.
- With the veth offloads left on, the capture saw one 2,950-byte packet
  with a partial checksum. veth carries a GSO packet across whole, so a
  capture on a veth peer is not the wire. The probe turns them off.
- **F7 (IP ID on coalesced packets)** from the M1 plan: the kernel
  numbers the segments' IDs from the first header up, as expected. Only
  DF packets were written here. Whether to refuse coalescing for non-DF
  TCP stays open; the coalescer merges only when DF matches, which is
  safe either way.

**Not checked:** IPv6 forwarding and local delivery (TCPV6 and USO6), and
the owner's Wi-Fi interface. Both are for the M2 netns tests and the
manual phone trial.

## D3. UDP GRO with reuseport steering

Two namespaces joined by a veth. The receiver has four `SO_REUSEPORT`
sockets with Feature 2's steering program (`steering_cbpf` in the probe
is the same six instructions as `src/styx/os/reuseport_bpf.cpp`).

**(a)(b) A GSO batch is steered as one, by its first datagram.** Eight
1,200-byte data messages for receiver index 6, sent with `UDP_SEGMENT`,
arrived as **one read of 9,600 bytes on socket 2** (6 mod 4) with a
`UDP_GRO` segment size of 1,200. The program saw offset 0 as the first
byte of the first datagram.

**(c) Every socket in the group needs `UDP_GRO`.** The same batch with
`UDP_GRO` set on no socket, or only on socket 0 while the batch went to
socket 2, arrived as eight separate 1,200-byte reads: the kernel splits a
GSO packet for a socket that has not asked for GRO. §2.2 already says to
set it on every worker socket.

**(d) Largest batch:** 64 × 1,000 bytes arrived as one read of 64
segments. 128 × 1,000 could not be sent (`EMSGSIZE`, over 65,507 bytes;
see D4).

**(e) A short trailing datagram ends a batch.** One `UDP_SEGMENT` send of
4 × 1,200 + 300 arrived as one 5,100-byte read with segment size 1,200.

**(f) and veth GRO: not reproduced.** Datagrams sent one by one, even
400 at a time in one `sendmmsg`, were **never merged** on the veth, with
GRO enabled on the receiving veth before it came up and threaded NAPI
on. So the probe could not create the case §3.4 worries about (a
handshake message followed by a short data packet in one batch): 200
pairs of a 148-byte initiation and an 80-byte data packet arrived as 400
separate reads.

- **What it means:** on veth, only a sender's own GSO batches reach the
  engine as batches. Between two Styx engines, or from wireguard-go
  (which sends with `UDP_SEGMENT`), that is most bulk traffic. Kernel
  WireGuard sends single datagrams, so a kernel-WireGuard peer gives the
  engine no batches on veth.
- **Why veth does not merge was not established.** Plain UDP GRO in the
  kernel merges only for a socket that asked for it, which these did.
  The reuseport lookup at GRO time is the first suspect. A one-socket
  run without `SO_REUSEPORT` would tell; it was not done.
- **On a real NIC** (the laptop's Wi-Fi, a server's Ethernet) NAPI GRO
  may behave differently, and §3.4's case may happen there. D3(f) stays
  **open** until it is measured on real hardware. The §3.4 owner check
  stays either way: it is a correctness guard. The worker already has it
  as `misrouted` (Feature 2), counted per packet, and it becomes
  `rx_missteered`.

## D4. UDP GSO limits

On veth, 7.3.6:

- **Segments per send: at most 128.** 64, 65, 127 and 128 segments of
  100 bytes were accepted, 129 refused with `EINVAL`. So `S` = 128 here.
  Older kernels have 64; the engine reads neither. It starts at 64 and
  can raise `S` to 128 once a send of 65 has succeeded at startup (the
  probe's method), or simply keep 64. **Choice made (revertible):** keep
  `S` = 64 for M2. With 1,452-byte datagrams, 64 segments are 92,928
  bytes, over the byte limit anyway, so on a 1,420 MTU the byte limit
  binds first and 128 would never be reached.
- **Bytes per send: at most 65,507** (65,535 minus the IPv4 and UDP
  headers). 65,507 was accepted, 65,508 refused with `EMSGSIZE`. With
  1,452-byte datagrams (MTU 1,420 + 32) that is **45 segments per send**.
  A 47-segment super-packet needs two sends; §3.1's output chunking
  handles it.
- **A device without tx checksum offload: accepted, not `EIO`.** With
  `tx off` on the veth, a `UDP_SEGMENT` send still succeeded. The kernel
  checksums in software. The `EIO` fallback in §2.2 stays for kernels
  that do refuse (older kernels and some tunnel devices), but it is not
  what happens here.
- **Wi-Fi: not checked.** It needs the owner's laptop outside a
  container.

## D6. The TUN transmit queue

- **Defaults on 7.3.6:** `txqueuelen` 500, qdisc `fq_codel` (limit
  10,240 packets, target 5 ms).
- **When nobody reads the TUN, it tail-drops at its own ring and the
  qdisc never sees a queue.** 5,000 1,000-byte datagrams sent into an
  unread TUN: all 5,000 `sendto` calls succeeded, the link counted
  **4,501 TX drops**, the qdisc counted 5,001 packets sent, 0 dropped and
  a backlog of 0, and 500 packets were then read back from the device.
- **So `fq_codel` on a TUN does nothing for the engine.** The TUN's
  500-packet ring is the standing queue in front of the engine on the
  send side, and its drops show only in the link's `tx_dropped`. That is
  what §8.3's once-a-second `tx_dropped` read is for. The 2026 patch
  series that would make the TUN stop its queue (and so let `fq_codel`
  see a backlog) is not in 7.3.6.
- **For A6:** the engine still does not change `txqueuelen` or the qdisc
  (Feature 7). It logs both at startup and counts `tx_dropped`.

## Open after this file

1. The CI kernel: rerun `tools/io-probe/run.sh` on an ubuntu-24.04
   runner (needs a push; the owner's call).
2. D3(f) on real hardware, and why veth does not merge single datagrams.
3. A2's single-packet flag, (i) or (ii) above (owner).
4. D2(d)(f) for IPv6, in the M2 netns tests.
