# Feature 4: Data-Plane I/O

**Status:** designed, not started. Start only when Feature 3 is complete (all of its milestones green locally). Work on branch `feature-04-data-plane-io`, created from the tip of the Feature 3 branch if Feature 3 is not merged into `main` yet, otherwise from `main`. Commit locally only. Do not push.
**Exception (confirmed by the owner 2026-12-10):** milestone M1 (§14) is pure functions with no dependency on Feature 3. It may be started earlier on its own branch (`feature-04-m1-io-kernels`, from the newest commit that has Feature 2 complete), and is rebased onto `feature-04-data-plane-io` later. Nothing else in this feature starts before Feature 3 is done.
**Read first:** [`docs/ENGINEERING.md`](../ENGINEERING.md), then `docs/features/01-wire-protocol-and-sessions.md` §1.5 (data message, `pad16`), §5 (counter blocks, the batch encrypt API) and §6 (receive order of operations), `docs/features/02-engine-runtime-skeleton.md` §3, §5, §6 and §14 (steering, buffer pool, worker loop, the per-packet budget), and `docs/features/03-peer-lifecycle-and-timers.md` §6.6 (the complete list of worker changes Feature 3 made). Then read every file in `docs/decisions/` from Features 2 and 3: this feature rebuilds the worker loop, and it must keep everything those decisions put there.
**Delivers:** the batched data path. TUN with virtio-net headers and offloads (one `read` returns a TCP or UDP super-packet of up to 64 KiB, one `write` accepts a coalesced one); UDP GSO on send and UDP GRO on receive; a segmenter and a coalescer with a fused copy-and-checksum kernel; per-batch hoisting of every per-packet lookup; configurable socket buffers with forced sizing; drop accounting at every queue the engine feeds; and the carried-forward per-packet cost target CF-4 (50 cycles). It replaces Feature 2's interim plain I/O (`read`/`write` per packet on TUN, `recvmmsg`/`sendmmsg` of single datagrams on UDP).
**Does not deliver:** parallel crypto across workers and the shared peer index (Feature 5; until then one peer's receive path runs on one worker), tunnel MTU policy, ICMP "packet too big" into the TUN and path MTU probing (Feature 6), qdisc, routes, addresses and firewall (Feature 7), an io_uring backend (a later, benchmark-gated trial; §12), exported metrics (Feature 10; this feature keeps counters in memory and logs them).

Nothing on the wire changes. Every datagram Styx sends is a valid WireGuard message that a stock WireGuard peer accepts, and Styx accepts every datagram a stock peer sends.

---

## 0. Assumptions and checks

**Assumptions A1 to A7 were all confirmed by the owner on 2026-12-10.** They are decisions now, not defaults; keep each one local anyway, so it stays cheap to change. The alternatives named below are recorded for reference only.

- **A1. Offloads on by default, detected at startup, each with a fallback.** TUN offloads, UDP GSO and UDP GRO are probed when the device and sockets open. Anything the kernel refuses is turned off and logged once; the engine still runs, slower. `[Styx] Offload = auto | off` turns all of them off (for tests and for diagnosing a kernel bug).
- **A2. Inner checksums are not verified on receive.** After AEAD authentication the inner packet is exactly what the peer sent. Kernel WireGuard marks decrypted packets as checksum-verified for the same reason. Coalesced packets are written with a partial checksum (the kernel or the NIC finishes it); single packets are written with `DATA_VALID` if D2 confirms the TUN driver honours it, otherwise with no flag. *Alternative:* verify every inner checksum before coalescing (about 0.1 cycles per byte).
- **A3. A data packet that arrives on a worker that does not own its peer is dropped and counted** (`rx_missteered`). This can happen only when UDP GRO puts a short data packet behind a handshake message from the same address (§3.4). *Alternative:* copy it to the owner worker through a new ring.
- **A4. Socket buffers:** 4 MiB receive and 4 MiB send per worker socket, set with `SO_RCVBUFFORCE` / `SO_SNDBUFFORCE`; configurable.
- **A5. Large buffers per worker: 128** (was 64), because UDP GRO receive needs Large buffers too.
- **A6. The engine does not change the TUN device's qdisc or `txqueuelen`.** It reads and logs both at startup. Feature 7 owns link configuration.
- **A7. How CF-4 is counted:** cycles a worker spends per packet beyond Feature 1's baseline, excluding system calls, the AEAD, and per-byte copy and checksum work, which get their own targets (§15). Measured on the bulk shape (a 64 KiB TCP super-packet) and on the small-packet shape (32 single packets, nothing coalescable).

**Checks** must be done in M0, before code depends on them. Record each outcome in `docs/decisions/`, numbering from the next free number.

- **D1. Itemise the current per-packet cost.** From Feature 2's measurement decisions (send 78.6, receive 154.2 cycles over the Feature 1 baseline after its fixes) and Feature 3's M5 rerun, attribute the cycles to parts of the loop: address parsing, peer lookup, endpoint read and compare, activity tick, batch bookkeeping, counter reservation, staging checks and so on. Use `perf annotate` on the release preset, on mains power. For each item, name the mechanism in this document that removes or amortises it (§9), or say that none does. If the items that nothing here touches already add up to more than 50 cycles, stop and report before M2.
- **D2. TUN offloads on the CI kernel and the owner's laptop kernel.** Record: (a) which `TUNSETOFFLOAD` flags are accepted (`TUN_F_CSUM`, `TUN_F_TSO4`, `TUN_F_TSO6`, `TUN_F_USO4`, `TUN_F_USO6`); (b) that `TUNSETVNETHDRSZ` of 10 works on every queue of a multi-queue device opened with `IFF_VNET_HDR`; (c) the byte order of the header (native, unless `TUNSETVNETLE` is used; record which and use it explicitly); (d) the sizes of super-packets a single TCP flow produces through the device, locally generated and forwarded; (e) whether a written packet with `VIRTIO_NET_HDR_F_DATA_VALID` is delivered as checksum-verified (A2); (f) that a coalesced TCP packet written with `NEEDS_CSUM` and a GSO type is both delivered locally and forwarded out of another interface with correct checksums on the wire.
- **D3. UDP GRO with reuseport steering.** In a netns test with GRO enabled on the veth pair (`ethtool -K <veth> gro on`; record what the CI kernel needs): (a) the steering program from Feature 2 §3.2 still sees offset 0 as the first byte of the Styx header for a coalesced packet; (b) a coalesced batch goes to one socket, chosen by its first datagram; (c) whether every socket in the group needs `UDP_GRO` set; (d) the largest batch the kernel delivers and its segment count; (e) that a short trailing datagram ends a batch and a datagram of a different size starts a new one; (f) whether a handshake message followed by a short data packet from the same address can arrive as one batch (§3.4), and how often under a rekey with TCP acknowledgements flowing.
- **D4. UDP GSO limits.** On the target kernels: the maximum segment count per `sendmsg` (64 on older kernels, 128 on newer ones); the maximum total size; what happens when the egress device lacks checksum offload (expect `EIO`); behaviour over veth and over the owner's Wi-Fi interface.
- **D5. Inner header parsing.** Find how Features 1 to 3 parse inner IPv4 and IPv6 headers today (`pad16` length recovery, allowed-IPs source check, TUN-side destination lookup). Invariant 7 requires generated validators for bytes from the network. Decrypted inner packets come from the network. If inner headers are parsed by hand today, this feature fixes it (§7) and the decision file says where.
- **D6. TUN transmit queue behaviour.** On the target kernels, find whether a TUN device with a qdisc pauses its queue when its internal ring fills (a 2026 patch series proposed this) or tail-drops. Record which, the default `txqueuelen` and qdisc, and where the drops are counted (`tx_dropped` in the link statistics). This decides whether the kernel's `fq_codel` can see a standing queue in front of the engine.
- **D7. Feature 3's worker hooks, as implemented.** List the per-packet and per-tick-change hooks Feature 3 actually left in the worker loop (activity ticks, wake bits, staged generations, `NextPromoted`, endpoint proposals, the `Roam` bit, disabled-peer drops) and where each sits. Feature 3's driver decisions were still under review when this document was written, so every reference to them here is **provisional**: where the code differs from Feature 3's document, the code and its decisions win, and the decision file for D7 says how §9 maps onto it.

---

## 1. Principles

1. **Amortise per batch, not per packet.** Every lookup or check whose answer cannot change within a batch is done once per batch: peer lookup, endpoint read, activity tick, counter reservation, CPU dispatch.
2. **Touch each byte as few times as possible.** On send, one fused pass copies a segment and computes its checksum, then the AEAD encrypts it in place. On receive, the AEAD decrypts in place and the TUN write gathers the segments with `writev`, with no copy.
3. **The data path never does a system call per packet for bulk traffic.** Small, uncoalescable packets still cost one TUN `read` or `write` each; that residue is measured and reported, not hidden.
4. **Queues are bounded and visible.** Every queue the engine feeds or drains has a size the engine chose and a drop counter the engine reads.
5. **Nothing on the wire changes.** Offloads are local to each host.

---

## 2. Kernel interfaces

### 2.1 TUN

- Open every queue with `IFF_TUN | IFF_NO_PI | IFF_MULTI_QUEUE | IFF_VNET_HDR`. Set `TUNSETVNETHDRSZ` to 10 and the header byte order per D2(c).
- Set offloads with `TUNSETOFFLOAD`: try `TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6 | TUN_F_USO4 | TUN_F_USO6`; on `EINVAL` retry without the two USO flags; on failure again use 0 and log. Never set `TUN_F_TSO_ECN` (the kernel then segments CWR-marked TCP itself) or `TUN_F_UFO`.
- Every read and write starts with the 10-byte header:

| Field | Size | Meaning on read (kernel → engine) | Meaning on write (engine → kernel) |
|---|---|---|---|
| `flags` | 1 | `NEEDS_CSUM` (1): checksum is partial, finish it | `NEEDS_CSUM` for a coalesced packet; `DATA_VALID` (2) per A2 |
| `gso_type` | 1 | `NONE` 0, `TCPV4` 1, `UDP_L4` 5, `TCPV6` 4; any `ECN` bit (0x80) is a bug and the packet is dropped and counted | same values for a coalesced packet |
| `hdr_len` | 2 | hint only, never trusted | IP + transport header length |
| `gso_size` | 2 | payload bytes per segment | payload bytes per segment |
| `csum_start` | 2 | offset of the transport header | same |
| `csum_offset` | 2 | 16 for TCP, 6 for UDP | same |

The header is parsed by a generated validator (§7) even though the kernel wrote it. It is cheap and it keeps one rule for all parsing.

### 2.2 UDP

- `UDP_SEGMENT` (send): one `sendmsg` carries up to `S` datagrams of `gso_size` bytes each; only the last may be shorter. `S` and the total byte limit come from D4. A `sendmmsg` batch may hold several such messages (one per peer endpoint and super-packet).
- `UDP_GRO` (receive): set on every worker socket (D3c). `recvmmsg` returns batches of same-sized datagrams from one source with a control message giving the segment size. Receive buffers are Large (64 KiB payload), because a batch never fits a Small buffer.
- Fallback: if `UDP_SEGMENT` returns `EIO` or `EINVAL`, turn GSO off for that socket, count it, resend the batch as single datagrams with `sendmmsg`, and keep GSO off until restart. If `UDP_GRO` cannot be set, receive into Small buffers as Feature 2 does.

### 2.3 What is probed and recorded

At startup, after step 7 of the startup sequence, log one line per worker: TUN offload flags in effect, UDP GSO on or off, UDP GRO on or off, socket buffer sizes as read back with `getsockopt`, `S`. The same values are kept in an `IoCapabilities` struct the counters and tests can read.

---

## 3. Send path (TUN → UDP)

### 3.1 Per super-packet

```
read(tun_queue, Large buffer)                       // one syscall, up to 64 KiB
validate vnet header + inner IP/TCP or UDP header     // generated validators
peer = allowed_ips_lookup(inner destination)          // once
keypair, first = reserve_counters(peer, n_segments)   // one relaxed fetch_add (Feature 1)
endpoint = read_endpoint(peer)                        // one seqlock read
for each segment i (in order):
    out = next slot in the output Large buffer
    write data header (type 4, receiver index, counter first + i)
    write inner headers for segment i (§3.2)
    copy_and_checksum(payload slice i → out)          // one fused pass (§5)
    finish transport checksum, write it
    pad16 (zero bytes, up to the tunnel MTU)
encrypt the output batch in place (Feature 1's span API)
append to the sendmmsg batch: one message, UDP_SEGMENT = padded segment size + 32
```

- A packet with `gso_type = NONE` is one segment; if it has `NEEDS_CSUM`, the checksum is finished in the same fused pass.
- All segments except the last have the same inner length, so they have the same padded length, so the outer datagrams are equal-sized as `UDP_SEGMENT` requires. The last segment may be shorter.
- **Output chunking.** An output message holds at most `S` segments and at most the Large buffer's payload. The segment count of a super-packet can exceed both (small MSS, or 64 KiB with a 536-byte MSS gives 123 segments plus 32 to 47 bytes overhead each): the segmenter then starts a new output buffer and a new message. Counters are still reserved once for the whole super-packet.
- **No usable keypair:** stage the super-packet unsplit (one Large buffer) and count its segments toward Feature 2's per-peer staging limit (64 packets). When a keypair arrives, the staged super-packet goes through the same path.
- **Disabled peer** (Feature 3, provisional per D7): drop the whole super-packet and count its segments.

### 3.2 Segment headers

Per segment `i` of a TCP super-packet (all fields from the validated headers of the original):
- IPv4: total length; identification = original + i (mod 2^16); header checksum recomputed.
- IPv6: payload length.
- TCP: sequence number = original + i × `gso_size`; `FIN` and `PSH` cleared on every segment but the last; `CWR` only on the first (it is never set here, because `TUN_F_TSO_ECN` is off, but the rule is enforced and tested); checksum = pseudo-header + header + payload, from the fused pass.
- UDP (`UDP_L4`): length = 8 + segment payload; checksum as for TCP; a computed checksum of 0 is written as 0xffff for IPv4 and IPv6.

### 3.3 Order and fairness

Segments of one super-packet leave in order in one `sendmsg`. Super-packets from one TUN queue keep their order within a wakeup. One flow stays on one TUN queue (Feature 2, K3), so one flow is still encrypted on one worker in order. The wakeup budget is counted in segments: at most 256 segments per wakeup across all sources, so one bulk flow cannot hold the worker's RCU section open for long (256 × ~1.8k cycles of AEAD ≈ 0.15 ms at 3 GHz).

### 3.4 Missteered data on receive

UDP GRO merges datagrams from one source address in arrival order, as long as later ones are no longer than the first. The reuseport program steers the whole batch by its first datagram. Data packets are steered to their peer's owner worker; handshake messages go to any worker. So a batch whose first datagram is a handshake message (148, 92 or 64 bytes) can carry a short data packet behind it, for example a padded TCP acknowledgement of 80 bytes, to a worker that does not own that peer. Running `commit()` there would break the one-thread-per-peer rule.

Rule (A3): the receive loop checks `owner(peer) == this worker` for every data packet. The peer is already known from the receiver index, so the check is one compare. A mismatch is dropped and counted in `rx_missteered`. D3(f) measures how often it happens; if it is more than rare, the alternative in A3 replaces the drop. The check is a correctness guard either way and stays, with a debug-build log of the first occurrence.

---

## 4. Receive path (UDP → TUN)

### 4.1 Per GRO batch

```
recvmmsg into Large buffers (up to R messages, R = 8)
for each message (one source address, segment size g from the control message):
    for each segment (in order):
        type 1–3 → copy into a HandshakeJob and push (as today)
        type 4   → peer = index lookup (memoised: same index as the previous segment
                    skips the lookup)
                   owner check (§3.4)
                   decrypt in place
                   commit(): replay, slot promotion, roaming rule (Feature 1, 3)
                   recover inner length (pad16), validate inner headers
                   allowed-IPs source check (memoised on the last source address)
                   offer to the coalescer (§6)
    per message, not per segment: endpoint compare, activity tick (§9)
flush the coalescer: one writev per coalesced packet or single packet
```

- **Decrypt as a batch.** Segments of one GRO batch with the same receiver index go to Feature 1's span decrypt in one call, so vector setup is per batch. `commit()` still runs per packet, in order, after decryption, because the replay window and the roaming rule are per packet by definition.
- **Roaming per batch.** Every segment of a GRO batch has the same source address. The endpoint compare against the peer's published endpoint is done once per batch, with the batch's highest authenticated counter as the "new maximum" test of the roaming rule (Feature 1, Feature 3 §7; provisional per D7). This is exactly the result per-packet evaluation would give, because the source does not change within a batch.
- **Order.** Within one peer, packets reach the TUN in the order they were received. The coalescer may merge them but never reorders them across a flow.

### 4.2 Writing to the TUN

A coalesced packet is written with one `writev`:

```
iov[0] = vnet header (NEEDS_CSUM, gso_type, gso_size, csum_start, csum_offset)
iov[1] = first segment: inner IP + transport header + payload (header fields rewritten)
iov[2..] = payload of each following segment (headers skipped)
```

Every iovec points into the Large receive buffer where the segment was decrypted. Nothing is copied in user space. Single packets are written with one `write` (header + packet, contiguous, since the 16-byte data header in front of the plaintext is free space for the 10-byte vnet header).

Buffers stay owned by the worker until the write returns; `writev` on a TUN fd copies synchronously, so they are freed right after.

---

## 5. Checksum kernel

`styx::io::csum` is written in the repository (no dependency):

- `u32 csum_partial(span<const byte>, u32 seed)` and `u32 copy_and_csum(dst, src, len, u32 seed)`: one's-complement sum (RFC 1071) with 64-bit accumulators, folded at the end.
- Variants: scalar (64-bit adds with carry), and AVX2 (32-bit lanes widened into 64-bit accumulators, so no carries are lost). Selected once at startup with `__builtin_cpu_supports`, through a function pointer stored in the worker, never per call. An AArch64 NEON variant is out of scope for this feature (owner decision 2026-12-10); keep the dispatch so one can be added later, and note it in the decision file as a known follow-up.
- `copy_and_csum` does the copy and the sum in one pass over the source, so the checksum costs only the add instructions, not a second read.
- Handles any length and any alignment of source and destination, odd lengths included.
- Tested against a byte-at-a-time reference with random lengths 0 to 65,535 and random alignments, and against RFC 1071 examples; fuzz target compares variants.

---

## 6. Coalescer

`styx::io::Coalescer` merges decrypted inner packets into super-packets for one TUN write. One per worker, reset after each flush; no allocation.

- **Table:** 32 open-addressed entries, keyed by (IP version, source, destination, protocol, ports, and for TCP the acknowledgement number). A full table flushes its oldest entry.
- **TCP candidates:** IPv4 without options or IPv6 without extension headers; not a fragment; flags exactly `ACK` or `ACK|PSH`; payload > 0; lengths consistent. **Merge** when, against the entry: same header length and byte-equal TCP options; same IPv4 TOS byte (ECN included), DF bit and TTL, or same IPv6 traffic class and hop limit; sequence number = entry's next expected; the entry does not already end with `PSH`; segment size equal to the entry's `gso_size`, or smaller and then it closes the entry. Only append, never prepend.
- **UDP candidates** (only when `TUN_F_USO4/6` is in effect): same header rules, no sequence logic; merge when the size equals `gso_size`, or is smaller and closes the entry.
- **Limits:** a coalesced packet never exceeds 65,535 bytes of IP total length and never exceeds 64 segments.
- **Checksums** (A2): not verified. A merged packet gets `NEEDS_CSUM`, the pseudo-header sum in its checksum field, `csum_start` = IP header length, `csum_offset` = 16 (TCP) or 6 (UDP), and the GSO type.
- **Anything else** (ICMP, fragments, options, non-candidate flags) is written as a single packet, in order relative to the entries of its flow: when a non-candidate packet of a flow arrives, that flow's entry is flushed first.
- The coalescer is a pure function of its inputs with no system calls, so it is tested without sockets (§11).

---

## 7. Parsing (invariant 7)

Decrypted inner packets came from the network. The segmenter and the coalescer read inner IPv4, IPv6, TCP and UDP headers, and both read the vnet header. All of these go through generated EverParse validators, added to the existing EverParse description:

- `VnetHdr` (10 bytes, the fields in §2.1, with `csum_start` and `csum_offset` bounded by the packet length).
- `InnerIPv4` (IHL ≥ 5; total length consistent with the buffer), `InnerIPv6` (fixed header; payload length consistent).
- `InnerTcp` (data offset 5 to 15, options within the packet), `InnerUdp` (length consistent).

The validators return offsets and fields; code never casts a buffer to a struct. If D5 finds hand-written inner parsing in earlier features, replace it with these validators in M1 and say so in the decision file. Each validator gets a fuzz target.

---

## 8. Socket buffers, backpressure and drop accounting

### 8.1 Socket buffers

- `[Styx] SocketRecvBuffer` and `SocketSendBuffer` (bytes, with `K`/`M` suffixes), default 4 MiB each (A4), per worker socket.
- Set with `SO_RCVBUFFORCE` / `SO_SNDBUFFORCE` (the engine has `CAP_NET_ADMIN`); on `EPERM` fall back to `SO_RCVBUF` / `SO_SNDBUF`, which the kernel caps at `net.core.rmem_max` / `wmem_max`, and log the size actually obtained. Read back the effective size with `getsockopt` (the kernel doubles the requested value for overhead) and log both.
- **Why 4 MiB and not more:** the socket receive buffer is a standing queue in front of the worker. At a drain rate of 2 Gbit/s, 4 MiB holds about 16 ms. A larger buffer only hides loss behind latency when the worker is the bottleneck. With GRO, one buffer charge covers a whole batch, so the same byte budget holds more packets than before.

### 8.2 Per-socket drop counter (required)

Keep Feature 2's per-socket kernel drop counter exactly as it is (`SO_MEMINFO`, `SK_MEMINFO_DROPS`, polled once per second by the control thread, logged as a warning when it rises). This feature does not change its rate, its thread or its message. Tests in §11 read it.

### 8.3 TUN statistics

Once per second, on the control thread, read the TUN device's link statistics (`RTM_GETLINK`, `IFLA_STATS64`: `tx_dropped`, `rx_dropped`) over one rtnetlink socket opened at startup. Log a warning when either rises, like the socket counter. No new dependency: the netlink request is built by hand in `styx::os`, and its reply is parsed by a generated validator (the reply comes from the kernel, not the network, but the rule is the same). If Feature 2 or 3 already has a netlink helper, reuse it.

### 8.4 Backpressure

Feature 2 §5.3 still holds. In addition:
- **TUN read** pauses when the worker has fewer than 2 free Large buffers (one in, one out) or when a send is blocked on `EPOLLOUT`.
- **UDP receive** pauses when the worker has fewer than R free Large buffers.
- **TUN write** does not block. When the kernel drops, it shows in `rx_dropped` (§8.3).
- **Engine counters** (all relaxed, per worker, own cache line): `tx_superpackets`, `tx_segments`, `tx_gso_fallbacks`, `rx_batches`, `rx_segments`, `rx_coalesced_writes`, `rx_single_writes`, `rx_missteered`, `pool_large_exhausted`, `vnet_bad`, `inner_bad`.

---

## 9. Per-batch hoisting

The table maps the work D1 finds per packet today to where it runs after this feature. Feature 3's hooks are provisional (D7).

| Work | Before | After |
|---|---|---|
| Clock read | per wakeup | per wakeup (unchanged) |
| RCU read lock | per wakeup | per wakeup (unchanged) |
| Send: allowed-IPs destination lookup | per packet | per super-packet |
| Send: counter reservation (`fetch_add`) | per batch of single packets | per super-packet |
| Send: endpoint seqlock read | per batch | per super-packet |
| Send: activity tick (last send), Feature 3 send edge | per packet compare | per super-packet |
| Send: `sendmmsg` entry | per datagram | per super-packet (or per output chunk) |
| Receive: source address parse and endpoint compare | per datagram | per GRO batch |
| Receive: receiver-index lookup | per packet | per run of equal indices within a batch |
| Receive: activity tick (last receive), Feature 3 wake bit | per packet compare | per GRO batch |
| Receive: allowed-IPs source check | per packet | per packet, memoised on the last source address |
| Receive: `commit()` (replay, promotion) | per packet | per packet (required) |
| Receive: TUN write | per packet | per coalesced packet |
| AEAD dispatch and vector setup | per batch | per batch (unchanged) |

Feature 3's activity semantics stay the same: a tick is a 4.19 ms bucket, so updating it once per batch (a few microseconds) gives the same value per-packet updates would. Its wake-bit check runs on the tick-change path as before.

---

## 10. Configuration

New keys in `[Styx]` of the interim config (the section is already kept out of what `wg setconf` sees):

```
Offload = auto            ; auto | off
SocketRecvBuffer = 4M
SocketSendBuffer = 4M
PoolLarge = 128           ; default raised from 64
```

`MTU` keeps its current meaning. Unknown keys stay an error.

---

## 11. Tests

### 11.1 Pure functions (`tests/io/`, no sockets)

- **Checksum:** §5.
- **Segmenter:** for random TCP and UDP super-packets (IPv4 and IPv6, MSS 88 to 9,000, lengths up to 65,535, `PSH`/`FIN` on the original), splitting then re-checking every segment gives valid IP and transport checksums, contiguous sequence numbers, the right flags, and payloads that concatenate to the original. Output chunking at `S` and at the buffer limit.
- **Coalescer:** random interleavings of segments from up to 40 flows, with gaps, duplicates, reordering, `PSH`, differing ECN bits, options and non-candidate packets: (a) the written byte stream per flow, after re-segmenting each coalesced packet the way the kernel would, equals the input stream in order; (b) no packet crosses flows; (c) every coalesced packet obeys §6's limits.
- **Round trip:** segmenter → encrypt → decrypt → coalescer reproduces the original super-packet's payload and headers for every flow.
- **Reference model:** a Python 3 standard-library model of the segmenter and coalescer (about 300 lines) generates vectors in `tests/vectors/io/`; the C++ must match it byte for byte.

### 11.2 netns (root), W = 1 and W = 4, against kernel WireGuard and wireguard-go, both roles

- Feature 2's full interop matrix and Feature 3's netns tests, green with offloads on, and again with `Offload = off`.
- Bulk TCP both ways, IPv4 and IPv6 inner, with GRO enabled on the veth pair: data intact (checksum the transferred stream), `tx_superpackets` and `rx_coalesced_writes` non-zero, zero `vnet_bad`/`inner_bad`.
- UDP with USO (a sender using `UDP_SEGMENT` inside the tunnel) where D2 shows USO is accepted.
- **Forwarding:** a third namespace behind the engine host, reached through it with IP forwarding on, gets correct checksums on the wire for TCP and UDP both ways (D2f). This is the laptop-as-server path the phone uses.
- Rekey during a saturating transfer: zero keypair drops (Feature 2's windowed rule); `rx_missteered` recorded.
- **Fallbacks:** a testhooks-only fault point makes `TUNSETOFFLOAD` refuse USO, then everything; makes `UDP_SEGMENT` return `EIO`; makes `UDP_GRO` fail. Each run still passes the bulk TCP test, and the counters show the fallback.
- **Buffers:** with the engine's worker stalled for 50 ms by a testhooks fault point under a UDP flood, `SK_MEMINFO_DROPS` rises and the warning is logged; with the default buffer and no stall, a 30 s single TCP flow at W = 1 records retransmissions and socket drops (both reported in M5, see §15).
- **Allocation guard:** zero allocations on workers and the handshake thread after `READY` during all of the above.

### 11.3 Fuzzing

New targets: each validator in §7; the segmenter (vnet header + packet bytes → segments, checked by re-verifying checksums); the coalescer (sequence of packets → writes, checked by property (a) above); `copy_and_csum` variants against each other. Each runs clean for 10 CPU-minutes in CI.

---

## 12. Set aside in this feature

- **io_uring** (registered buffers, multishot receive). The pool's completion model keeps the option open. Worth a benchmark-gated trial only after this feature, if profiles still show system calls; at about 1.4 KB per packet, zero-copy send sits near its break-even.
- **AF_XDP or other kernel bypass.** It would bypass the firewall path Feature 7 depends on.
- **An AQM inside the engine.** Queues stay small; the kernel's qdisc on the TUN does flow queueing (A6, D6).
- **Path MTU probing** with padded keepalives: Feature 6, and only between two Styx peers, negotiated, so stock WireGuard peers are unaffected.

---

## 13. Repository layout added by this feature

```
src/styx/io/            vnet_hdr, csum (scalar, avx2), segmenter, coalescer,
                        io_capabilities
src/styx/os/            tun (vnet header, offloads), udp (UDP_SEGMENT, UDP_GRO
                        control messages, buffer forcing), rtnl_stats
src/styx/proto/generated/  + inner header and vnet header validators
src/styx/engine/        worker loop rebuilt on the above
tests/io/  tests/vectors/io/  tests/netns/io/
tools/io-model/         Python reference model (tests only)
bench/io/               csum, segmenter, coalescer, worker per-packet benchmarks
fuzz/                   + validators, segmenter, coalescer, csum
```

`styx::io` makes no system calls. `styx::os` remains the only module that does.

---

## 14. Milestones

Each milestone ends with all presets building, all tests green and the local CI jobs green for its gate. Do them in order. Commit locally; do not push.

**M0. Checks.**
D1 to D7, each recorded in `docs/decisions/`. No production code. Stop and report if D1 shows CF-4 cannot be met by this design, if D3(a) fails (GRO breaks steering), or if D2(f) shows a coalesced write is not forwarded correctly.
*Gate:* decision files exist; the owner has seen the D1 table.

**M1. Pure kernels.** (May start before Feature 3 is done; see the status line.)
§5 checksum, §7 validators (and any inner-parsing replacement D5 calls for), §3.2 segmenter, §6 coalescer, the Python reference model and vectors, the fuzz targets, the M1 benchmarks.
*Gate:* §11.1 green in every preset including the 32-bit build; fuzz targets clean for 10 CPU-minutes each; §15 microbenchmark targets met or explained in a decision file.

**M2. Send path.**
§2.1 TUN with vnet header and offload probing, §2.2 `UDP_SEGMENT` with fallback, §3 complete, staging of super-packets, `IoCapabilities` and its startup log, `Offload = off`.
*Gate:* interop matrix and Feature 3 netns tests green with offloads on and off; bulk TCP from the engine side intact; send-side fallback tests green.

**M3. Receive path.**
§2.2 `UDP_GRO`, §4 complete, the §3.4 owner check and counter, per-batch roaming and activity (provisional per D7), the coalescer wired to `writev`.
*Gate:* all of §11.2 except the buffer tests green; Feature 2's rekey test with zero keypair drops; `rx_missteered` frequency recorded.

**M4. Buffers, backpressure and accounting.**
§8 complete, §10 keys, counters.
*Gate:* §11.2 buffer tests green; allocation guard clean.

**M5. Baselines and CF-4.**
Rerun Feature 2's per-packet measurement with the same method, on mains power, for both shapes in A7; netns throughput and latency per §15.
*Gate:* CF-4 met (§15), or a decision file itemises the remaining cycles and the owner accepts a revised target. Optional, manual, not a gate: repeat the phone trial (laptop as server, phone on the stock WireGuard app, forwarding to the internet) and add throughput both ways and anything that broke to `docs/manual/phone-trial.md`.

---

## 15. Performance expectations

Feature 1's baseline: receive about 200 cycles over the AEAD, send 3 to 12. Feature 2 and 3 added 78.6 (send) and 154.2 (receive) cycles per packet; their gate was ≤ 85 and ≤ 160.

| Item | Target |
|---|---|
| **CF-4:** added cycles per packet over Feature 1's baseline, bulk shape (A7) | ≤ 50 send, ≤ 50 receive |
| Added cycles per packet, small-packet shape (A7) | still within Feature 2's gate (≤ 85 send, ≤ 160 receive); report the number |
| `copy_and_csum`, 1,400 bytes, L1-resident, AVX2 | ≤ 0.15 cycles per byte median (≈ 210 cycles); scalar reported |
| Segmenter, per segment, excluding copy and checksum | ≤ 20 cycles |
| Coalescer, per segment offered | ≤ 25 cycles |
| System calls per packet, bulk TCP | send ≤ 0.05, receive ≤ 0.1 |
| Engine CPU per byte moved, single TCP flow, W = 1, netns | ≤ wireguard-go's on the same machine and topology (CPU time of the process ÷ bytes); kernel WireGuard reported as a reference |
| Single TCP flow throughput, W = 1 | ≥ 3 × Feature 2's M5 baseline, each direction |
| Ping RTT added by the tunnel under a saturating upload, p99 | reported, with the socket buffer drain time it implies |
| Retransmissions and `SK_MEMINFO_DROPS` during the 30 s single-flow test | reported per direction; the decision file says where the standing queue is |

**Why the bulk numbers are reachable.** One 64 KiB super-packet with an MSS of 1,380 carries about 47 segments. Work that was per packet and is now per super-packet (lookup, reservation, endpoint read, tick, syscall entry) costs about one 47th as much per packet. What stays per packet is the header rewrite, the fused copy and checksum, the AEAD and, on receive, `commit()`. With the AEAD at about 1.2 to 1.5 cycles per byte (about 1,700 to 2,100 cycles for 1,400 bytes), the AEAD is now most of the cost, which is what Feature 5 addresses by spreading it across cores.

**Why CPU per byte, not throughput, against wireguard-go.** wireguard-go encrypts on several cores at once, and until Feature 5 one Styx peer's receive path runs on one worker. Comparing throughput would compare core counts. CPU time per byte compares efficiency, which is what this feature changes.

Report median and interquartile range over repeated runs, with CPU model, compiler, flags, kernel version and frequency-scaling state, on mains power. A profile that shows an allocation, a lock, or a per-packet atomic read-modify-write on a worker is a bug.

---

## 16. Definition of done

- M0 to M5 complete; every preset, both compilers, the 32-bit build, the privileged netns jobs, `release-audit` and the `slow` label green locally.
- D1 to D7 and every deviation from this document recorded in `docs/decisions/`.
- Feature 2's interim plain I/O removed; `Offload = off` is the only way back to single-datagram I/O.
- Feature 1's golden vectors, Feature 2's and Feature 3's interop, crash, lifecycle and release-audit tests unchanged and green. Never weaken an earlier test to make this feature pass.
- Invariant 5 still holds: handshake messages found inside a GRO batch go to the handshake ring, never to the data path's queues.
- Invariant 7 holds for every inner header the engine reads.
- Nothing pushed. The owner pushes.
