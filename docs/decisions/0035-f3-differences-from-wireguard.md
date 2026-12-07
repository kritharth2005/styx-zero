# 0035: Feature 3, differences from WireGuard (§9 table)

**Status:** M1, 2026-12-06. Keep this table current: any later change to
the lifecycle that a WireGuard peer could observe adds a row here.

## Context

Feature 3 §9 asks for the table of every behaviour where Styx's peer
lifecycle differs from WireGuard's, with the reason a stock peer is not
affected. Nothing differs on the wire: every message, length and field is
Feature 1's. The reference is Linux `drivers/net/wireguard` at v7.2 and
the wireguard-go version pinned in `tools/xcheck/go.mod` (decision 0031).
The WireGuard conformance traces (`tests/lifecycle/conformance_test.cpp`)
check the rows marked "identical" for `OnDemand`.

## The table

| Behaviour | WireGuard | Styx | Why it is safe for a stock peer |
|---|---|---|---|
| Endpoint update from data | every authenticated packet | only on a new highest counter (M4) | fewer updates; the peer cannot observe it |
| Persistent keepalive | restarted by traffic either way | restarted by outbound traffic only (A4) | more keepalives, never fewer; keepalives are always accepted |
| Retry past the budget | gives up until new traffic | `AlwaysOn`: backoff 10, 20, then 30 s plus up to 25 %, never gives up | initiations stay ≥ 5 s apart, within any responder's limits |
| Dead-peer probe | none | `AlwaysOn` with an endpoint: an initiation after 30 s with nothing authenticated received | an ordinary handshake |
| Confirmation keepalive | only if nothing is staged | always (A6) | one extra 32-byte packet per handshake |
| Resume and path change | nothing special | immediate keepalive; re-handshake when stale (§8.1) | ordinary packets |
| Zeroing | one timer: 540 s after the last derivation, also armed at give-up; destroys keypairs and the pending handshake together | two clocks (decision 0034): slots 540 s after the last derivation, pending initiation state 540 s after the last initiation | local memory only. After an on-demand give-up the pending state goes up to one retry interval (5.33 s) earlier than WireGuard's give-up timer would take it; nothing is sent either way |
| Passive keepalive, same instant | send and receive are ordered exactly | a receive in the same 4 ms worker tick as a send counts as unanswered (decision 0034) | at most one extra keepalive |
| Timer resolution | jiffies (1 or 4 ms) | edges seen at worker tick resolution (4.19 ms), deadlines exact | the same order of slack; P6 to P8 allow one tick |
| Jitter | `get_random_u32_below(HZ/3)` jiffies (Linux), `fastrandn(334)` ms (Go) | 16-bit draws scaled to [0, 333 ms), about 5 µs steps | within WireGuard's own spread (decision 0031, finding 4) |
| Send-side rekey check after a keepalive | after every send | after keepalives control sends in `Established`; in `Rekeying` a handshake is already under way | an initiation in `Rekeying` would be rate-limited or redundant; nothing observable |
| `OnDemand`, everything else | — | identical; enforced by the conformance traces | — |

## Rows that are not differences

Recorded so they are not re-examined:

- **The retry budget:** 20 initiations (the first and 19 retransmissions),
  then give up (decision 0031, finding 1; trace `TwentyInitiationsThenGiveUp`).
- **The 5 s limit counts a response we sent** (finding 2; trace
  `TheRateLimitHoldsBackARetransmission`).
- **New demand resets the counter even when the limit holds the initiation
  back** (trace `NewDemandResetsTheCounter`).
- **A rekey request within 5 s of the last initiation is dropped**, not held
  back, as `wg_packet_send_queued_handshake_initiation` drops it (decision
  0034 E2, found by the M2 lost-handshake run).
- **The passive keepalive counts from the first unanswered receive**, as
  WireGuard's timer is armed only if not pending (decision 0034, B2).
- **Rekey ages:** send side `> 120 s` for the initiator only, receive side
  `> 165 s` once per session (finding 5; traces
  `SendSideRekeyOnlyPast120Seconds`, `ReceiveSideRekeyOncePerSession`).
