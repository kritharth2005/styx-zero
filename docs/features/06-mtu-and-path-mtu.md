# Feature 6: MTU and Path MTU

**Status:** designed 2026-12-30. M0 to M4 built 2026-12-31 (decisions 0066 to 0073); M5 measured 2026-12-31 (0074); follow-ups in 0075 and 0076. Defaults and the W = 4 CF-4 caps set by the owner (0077). Branch `feature-06-path-mtu`, created from the tip of `feature-05-crypto-pipeline`.
**Read first:** [`docs/ENGINEERING.md`](../ENGINEERING.md), then Feature 1 (message format, padding), Feature 3 §4 to §7 (automaton style, epochs, roaming), Feature 4 §2 to §4 (vnet header, segmenter, GSO fallback), Feature 5 §2 and §5, and decisions 0048 and 0058 to 0064.
**Delivers:** a per-peer effective MTU; ICMP "packet too big" into the TUN for inner packets that cannot fit; path MTU probing between two Styx peers (the RFC 8899 method, over authenticated messages inside the tunnel); recovery when the path shrinks.
**Does not deliver:** changes to the four WireGuard messages; probing toward stock WireGuard peers; changing the interface MTU at run time; routes or addresses (Feature 7); padding as a traffic-analysis defence.

**Assumption** marks a default the owner has not confirmed. Keep each one local.

---

## 1. Terms

- `P`: size of the outer IP packet. `H`: outer IP + UDP header, 28 (IPv4) or 48 (IPv6).
- `E`: effective inner MTU of a peer, the largest inner packet that fits one outer packet: `E = P - H - 32`. Never above the TUN MTU.
- `HIGH = min(TUN MTU, link MTU - H - 32)`. `LOW = min(1280, HIGH)`.
- Link MTU: the MTU of the outgoing interface for the peer's endpoint, not a value learned from ICMP. C3 decides how it is read.

## 2. Checks (M0, before code depends on them)

Record each in `docs/decisions/` from the next free number.

- **C1. DF today.** Which `IP_MTU_DISCOVER` / `IPV6_MTU_DISCOVER` mode do the sockets use now, and what happens to a data packet above the path MTU with ICMP blocked? (The Linux default for UDP sets DF, which black-holes. Kernel WireGuard sends with DF clear.)
- **C2. Who sends keepalives.** Which thread and socket carry `SendKeepalive`, and whether that socket is shared with a worker. Pick how a probe gets DF without changing data packets sent at the same moment: on IPv6 the `IPV6_DONTFRAG` control message; on IPv4 `IP_PMTUDISC_PROBE` set around the probe on a socket no other thread sends on.
- **C3. Link MTU.** Compare rtnetlink's route lookup with `getsockopt(IP_MTU)` on a short-lived connected UDP socket. The second includes values learned from ICMP, which anyone can forge; prefer the first unless it is much more code.
- **C4. GRO with DF clear.** On veth and virtio, confirm that clearing DF does not reduce datagrams per GRO receive (about 21 and 2.5 today).
- **C5. Segment counts.** Clamping a 64 KiB super-packet to `E = 1280` gives more segments. Confirm the job, slot and buffer limits hold for it.
- **C6. Unknown inner messages.** Confirm that the current Styx receiver, kernel WireGuard and wireguard-go all authenticate, then drop, a plaintext whose first byte is `0xF1`, without a handshake, a session reset or an endpoint problem.

If C6 fails for any of them, stop and report before M3. M1 and M2 do not depend on it.

## 3. Data packets

1. **IPv4 socket: `IP_PMTUDISC_OMIT`.** DF stays clear and the kernel ignores ICMP-learned MTUs, so a forged "fragmentation needed" cannot shrink the tunnel, and an oversized packet is fragmented instead of lost.
2. **IPv6 socket: `IPV6_PMTUDISC_DONT`.** Routers never fragment IPv6, so ICMP-learned values must still apply for stock peers.
3. Stage 1 reads the peer's `E` once per job (relaxed atomic load, written only by the control thread) and passes it as the padding cap, so padding never pushes a packet over the path MTU.

## 4. Inner packets larger than `E`

Decided per job in stage 1, on the segment size for a super-packet and on the packet size otherwise.

| Inner packet | Path settled | Path still being probed |
|---|---|---|
| fits `E` | send | send |
| TCP super-packet (vnet TCP GSO) | re-cut to segments that fit `E`, and return PTB so the sender adapts | re-cut only, no PTB |
| IPv4 with DF set, or IPv6 above 1280 | drop, return PTB | send whole; the outer packet may be fragmented |
| IPv4 with DF clear | send whole; the outer packet may be fragmented | same |
| IPv6 of 1280 or less | send whole | same |

- Re-cutting is a smaller `gso_size` given to the existing segmenter. It loses nothing, and TCP does not depend on segment boundaries.
- No PTB while probing: Linux keeps a learned MTU for 10 minutes, so a short dip after roaming must not shrink every connection for that long.

### 4.1 PTB messages

- ICMPv4 type 3 code 4 with next-hop MTU `E`; ICMPv6 type 2 with MTU `max(E, 1280)`.
- Source address: the destination of the offending packet. The engine does not know its own inner address until Feature 7, and that address passes reverse-path filtering because it routes to the TUN.
- Quote as much of the offending packet as fits in 576 bytes (IPv4) or 1280 bytes (IPv6). For a UDP super-packet, quote its first segment with corrected lengths.
- Never answer an ICMP error, a non-first fragment, or a packet to or from a multicast, broadcast or unspecified address.
- Written by the worker that read the packet, to its own TUN queue, from a stack buffer. Limited to 100 per second per worker, burst 20; over the limit, drop without a PTB and count it.

## 5. Messages between Styx peers

Carried as the plaintext of an ordinary WireGuard data message, so they are encrypted, authenticated and replay-protected. The first byte's top nibble is neither 4 nor 6, so no IP packet can look like one and stock peers drop it.

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | marker `0xF1` |
| 1 | 1 | type: 1 hello, 2 probe, 3 ack |
| 2 | 2 | `size`, little-endian: total plaintext length of the hello or probe; an ack repeats the value it received |
| 4 | 4 | zero |
| 8 | 8 | random token; an ack repeats it |

- A hello and an ack are exactly 16 bytes. A probe is padded with zeros to `size`.
- Parsed by a generated validator (invariant 7), which rejects a `size` that differs from the real length, a non-zero reserved field, an unknown type or non-zero padding. Rejects are dropped and counted.
- A receiver answers each valid hello or probe with one ack, at most 10 per second per peer, burst 10. The ack is never larger than the request.
- For lifecycle timers these count as keepalives, in both directions: no passive keepalive, no "sent but nothing received" timer. They do not keep an idle tunnel alive.
- They never reach the TUN and skip the allowed-IPs source check, because they have no source address.

## 6. Probing automaton

A pure `step()` function like Feature 3's, run by the control thread, one deadline per peer. Path generation `g` increases on every restart; an ack counts only if its token matches the outstanding request of the current `g`.

| Phase | `E` used | Leaves when |
|---|---|---|
| `Off` | `HIGH` | `PathMtu = auto` and the peer connects |
| `Hello` | re-cut TCP to `LOW`, others per §4 | ack: `Search`. 3 unanswered: `Stock` |
| `Search` | largest size confirmed, else as `Hello` | range closed: `Settled`. `LOW` fails: `Small` |
| `Settled` | confirmed size | verification fails: restart at `Hello` |
| `Small` | `LOW`, outer fragmentation carries it | retry after 600 s, or restart |
| `Stock` | `HIGH` | peer connects again, endpoint or link changes |

- **Start:** a hello is sent only once a session is confirmed and data has been sent to the peer. An idle phone is never woken for it.
- **Search order:** `HIGH` first, which ends the search in one round trip on a normal path; then `LOW`; then bisect between the largest success and the smallest failure until they are less than 8 bytes apart.
- **Loss:** a size fails after 3 unanswered probes. Probe timeout is `max(1 s, 2 × the hello's round trip)`; RFC 8899 forbids less than 1 s.
- **Verify:** in `Settled`, if data was sent since the last check, probe the current size every 30 s. 3 losses mean the path shrank: `g++`, back to `Hello`. Worst case is about 33 s; before that, fragments may still get through because DF is clear.
- **Raise:** in `Settled` below `HIGH`, if data was sent, search upward again every 600 s.
- **Restart** (`g++`, `Hello`): endpoint change, address-family change, resume or network change (Feature 3), or a change of `HIGH`. A rekey does not restart.
- `Disabled` cancels everything, by epoch, as in Feature 3.

Timer values are **Assumptions**.

## 7. Configuration

```
[Interface] / [Styx]
MTU = 1420                 ; unchanged default, now a ceiling

[StyxPeer]
PathMtu = auto             ; auto | off. Assumption: auto
```

`MTU` may be set above 1420 (for example 1440 on IPv4-only paths, or a jumbo LAN) between two Styx peers, because probing finds what fits.

## 8. Counters

Per worker: `tx_recut_tcp`, `ptb_sent`, `ptb_limited`, `tx_over_mtu_dropped`, `tx_over_mtu_fragmented`. Per peer: `E`, phase, `pmtu_probes`, `pmtu_probe_losses`, `pmtu_blackholes`, `ctl_rx_bad`, `ctl_ack_limited`. Events log sizes and phases only, never inner addresses.

## 9. Tests

**Pure:** the automaton against a Python model (standard library), exhaustively over a small size range with losses, reordering, duplicate and stale acks. Properties: `E` never exceeds `HIGH` or a size confirmed in this `g` once `Settled`; the search always ends; no probe without data; nothing is sent after `Disabled`. Golden vectors for §5 messages and for ICMPv4 and ICMPv6 PTB. Fuzz targets for the message validator and the PTB builder.

**netns**, with a router namespace between the engines, W = 1, 2 and 4, IPv4 and IPv6 outside:

1. Path MTU 1500, 1492, 1400 and 1340 with all ICMP dropped: bulk TCP both ways completes, `E` is right to within 8 bytes, and after settling no outer packet is fragmented.
2. DF-set inner UDP above `E`: the sender's socket learns `E`; packets of size `E` arrive.
3. Path shrinks 1500 to 1400 in a transfer: recovered within 40 s. Path grows: found at the next raise (short timer in testhooks).
4. Path too small for inner 1280: IPv6 and TCP still work (`Small`).
5. Roaming between a 1500 and a 1400 path: no stalled TCP flow, no PTB before settling.
6. 5% random loss: `E` stays at the true value.
7. Forged ICMP "fragmentation needed" to the engine's socket: `E` and outer packet sizes unchanged on IPv4.
8. Stock kernel WireGuard and wireguard-go: at most 3 hellos per connect, no extra handshakes, all earlier interop tests unchanged.
9. Local link MTU below 1500: GSO stays on, because segments now fit (compare with 0048's one-at-a-time fallback).
10. Oversized UDP flood from one inner host: PTB limit holds and other peers' in-load ping p99 is unaffected beyond run-to-run spread.

Every earlier test stays unchanged and green.

## 10. Milestones

- **M0. Checks** C1 to C6. *Gate:* decision files written.
- **M1. Pure parts.** Automaton and model, message format and validator, PTB builder, vectors, fuzz targets. *Gate:* all presets green.
- **M2. Effective MTU.** §3, §4, link MTU, counters. Useful with every peer. *Gate:* netns 2, 7 (IPv4), 9 and 10 with a fixed `E`; earlier netns tests green.
- **M3. Probing.** §5, §6 driver, configuration. *Gate:* netns 1, 4, 6 and 8.
- **M4. Changes.** Verify, raise, roaming, network change. *Gate:* netns 3 and 5; full suite including `slow` and `release-audit`.
- **M5. Baselines** on mains power, laptop idle. *Gate:* §11.

## 11. Performance targets

| Item | Target |
|---|---|
| CF-4 bulk at W = 1 to 4 | within 175 receive / 115 send at W = 1 and 2, 190 / 130 at W = 4 (0077), and no more than 2 cycles above Feature 5 |
| Single-flow throughput | no lower than Feature 5 beyond run-to-run spread |
| Throughput with a 1400-byte local link | reported against Feature 5, which falls back to single sends there |
| Time to settle, clean 1500 path | 2 round trips after the first data |

## 12. Set aside

- Probing toward stock peers with inner pings: needs an inner address known to answer.
- Changing the interface MTU at run time: one interface serves many peers with different paths.
- Acting on ICMP errors as a hint: saves a few seconds and adds a forgeable input.
