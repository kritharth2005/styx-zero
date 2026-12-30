# 0071: Feature 6 M2, effective MTU, and one deviation from §4

**Status:** decided 2026-12-31 while the owner was away. **Deviation from
the spec, listed for review.**

## What M2 builds

- §3: worker sockets use `IP_PMTUDISC_OMIT` and `IPV6_PMTUDISC_DONT`
  (decision 0066 showed the black hole this removes).
- `HIGH` per peer from the route to its endpoint (decision 0067): the FIB
  route's MTU metric, else its device's MTU, minus 28 or 48 and 32, capped
  at the TUN MTU. Control reads it for 16 peers a second in turn, and at
  once when a peer's endpoint changes. Logged as `path peer=N e=E` when it
  changes.
- E is published per peer in one relaxed word (`PeerControl::path`:
  E | probing << 16). Stage 1 loads it once per group or super-packet and
  passes E as the padding cap (§3.3). When E equals the TUN MTU, nothing
  else runs (one load and one compare).
- §4 per group: packets over E are dropped with a PTB, or sent whole, by
  the table; per super-packet: TCP is re-cut to `E - headers` (a new
  `gso_size` for the existing segmenter), UDP follows the table on its
  first segment.
- §4.1: PTBs from a stack buffer to the worker's own TUN queue, one per
  10 ms with a burst of 20.
- §8 worker counters, on a new `mtu-summary` line: `tx_recut_tcp`,
  `ptb_sent`, `ptb_limited`, `tx_over_mtu_dropped`,
  `tx_over_mtu_fragmented`.

## Deviation: an E nobody confirmed is "still being probed"

§6 gives `Off` and `Stock` the E `HIGH`, and §4's table drops a DF-set
packet over E with a PTB once a path is not being probed. Taken together,
a 1280-byte local link under the default 1420 TUN would make every
full-size DF packet fail with a PTB. The Feature 4 test
`NetnsEngine.*.small-underlay` (0048) sends exactly such pings and must
stay unchanged and green; kernel WireGuard also sends them, fragmented.

So `Off` and `Stock` use §4's second column: TCP super-packets are still
re-cut to fit (no PTB), everything else goes whole and the outer packet is
fragmented by the local kernel (DF is clear since §3.1). PTBs come only
from a size probing confirmed (`Settled`, `Small`, a raise search).
Decision 0070's rule 5 is changed to match. (0073 corrects one part of
this: a first search stays "probing" until it settles.)

- Toward stock peers this is what kernel WireGuard does, plus the re-cut.
- Between Styx peers nothing changes once a size is confirmed.

## Tests for the M2 gate

The spec asks for tests 2, 7, 9 and 10 "with a fixed E". Tests 2 and 10
need PTBs, so they run the testhooks engine with `--test-fixed-path 1340`,
which publishes a settled E of 1340 for every peer:

- `NetnsMtu.w{1,2,4}.{auto,off}.local-link` (test 9): A's link MTU 1400,
  so E = 1340 unconfirmed. Bulk TCP both ways; GSO stays on with no 0048
  split and TCP re-cut; a DF-set 1400-byte UDP datagram arrives whole; no
  PTB.
- `NetnsMtu.w2.fixed-path` (test 2): the sender's socket learns 1340 from
  the PTB, and a datagram of 1340 arrives. This runs before the TCP bulk
  run, whose PTBs would teach A's kernel E first.
- `NetnsMtu.w2.forged-icmp` (test 7, IPv4): five forged "fragmentation
  needed, MTU 1300" messages for the outer flow; full-size inner pings
  still leave as unfragmented 1480-byte datagrams and E stays 1420.
- `NetnsMtu.w2.ptb-flood` (test 10): 10 s of 1372-byte DF datagrams sent
  with `IP_PMTUDISC_PROBE` (so the sender's kernel keeps sending them),
  paced at 50 000 a second. Unpaced (about 350 000 a second) the flood
  fills the TUN queue all peers share (4 M kernel drops), so ping p99
  went from 1 ms to 30 ms whatever the engine did; the engine's own
  limit held (1 022 PTBs).
  Pass: PTBs at most W × (20 + 100 × 12), some limited, and in-load ping
  p99 at most max(2 × baseline, baseline + 1 ms). The spec says "other
  peers' ping"; the harness has one stock peer, so the pings go to the
  same peer, a stricter case.
- IPv6 outside is left to M3's router harness.
