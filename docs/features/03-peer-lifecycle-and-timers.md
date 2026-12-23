# Feature 3: Peer Lifecycle and Timers

**Status:** ready to implement. Work on branch `feature-03-peer-lifecycle`, created from the tip of the Feature 2 branch (`feature-02-runtime-skeleton`) if Feature 2 is not merged into `main` yet, otherwise from `main`. Commit locally only. Do not push.
**Read first:** [`docs/ENGINEERING.md`](../ENGINEERING.md), then `docs/features/01-wire-protocol-and-sessions.md` §4 to §7 (slots, send, receive, constants) and `docs/features/02-engine-runtime-skeleton.md` §2, §4, §7 and §9.3 (rings, timer wheel, peer object, the interim lifecycle this feature replaces). Then read every file in `docs/decisions/` from Feature 2: this feature builds on what Feature 2 actually implemented, which differs in places from its document.
**Delivers:** an explicit per-peer lifecycle automaton (connect, rekey, retry, keepalive, dead-peer detection, key zeroing) as a pure, exhaustively tested function; a driver that runs it on the control thread with one timer per peer and no per-packet cost; cancellation of in-flight work by epoch; a declarative per-peer intent API (`Disabled`, `OnDemand`, `AlwaysOn`); a roaming policy with pinning; handling of suspend/resume and network path changes. It replaces Feature 2's interim lifecycle and its 1 s check timer.
**Does not deliver:** the control socket that calls the intent API (Feature 9), persisting intent or learned endpoints (Feature 8), netlink detection of path changes (Feature 7; this feature provides the input and a test hook), the kill switch that consumes `Up`/`Down` (Feature 7), I/O offloads (Feature 4).

---

## 0. Assumptions and checks

**Assumptions** A1 to A10 were confirmed by the owner on 2026-12-06 (decision 0033). Keep each one local all the same, so it stays cheap to change (most are a constant or one branch in `styx::lifecycle`).

- **A1. Two demand modes per peer.** `OnDemand` behaves like WireGuard: a handshake when traffic needs one, give up after the retry budget and drop staged packets. `AlwaysOn` keeps a session up: retries past the budget with capped backoff, probes a silent peer, re-handshakes at once after resume. Default for a configured peer: `OnDemand`.
- **A2. Always-on backoff** after the 18-retry budget: 10 s, 20 s, then 30 s cap, each plus 0 to 25 % jitter. Reset by new demand, path change, time jump and `set_intent(AlwaysOn)`.
- **A3. Roaming is on for every peer by default.** `Roam = off` pins a peer's configured endpoint.
- **A4. Persistent keepalive counts outbound packets only.** (WireGuard restarts it on traffic in either direction.)
- **A5. Always-on probe:** a handshake initiation after 30 s without any authenticated packet from the peer. Off for on-demand peers.
- **A6. Confirmation keepalive is always sent** after completing a handshake as initiator, even if data is staged.
- **A7. Unresponsive** is flagged after 2 unanswered attempts during a rekey.
- **A8. Fan-out spreading:** peers processed in batches of 256 per control loop iteration; initiations caused by a fan-out event spread uniformly over max(0.5 s, n / 1,000 s) for n peers.
- **A9. Per-peer Styx options** go in a new `[StyxPeer]` section of the interim config, keyed by `PublicKey`, so `[Peer]` stays readable by `wg setconf`.
- **A10. Verification without new tools:** a Python reference model and a C++ bounded explorer; no TLA+.

**Checks** must be done in M0, before code depends on them. Record each outcome in `docs/decisions/`.

- **C1. Inventory the interim lifecycle.** Read Feature 2's `interim_lifecycle` and the 1 s check timer. Record, as a table with "kept / replaced / moved": every timer rule it implements; where "rekey wanted" is raised on send and on receive and how it reaches control; how confirmation keepalives and staged-packet flushes are triggered; how and on which thread keys are zeroed at 540 s; how handshake-thread results reach control. Nothing in this feature may silently change a behaviour the Feature 2 interop tests depend on; if the automaton below differs, the decision file says how and why.
- **C2. WireGuard reference behaviour.** Confirm in the current Linux source (`drivers/net/wireguard/timers.c`, `send.c`, `receive.c`) and in wireguard-go (`timers.go`, `send.go`, `receive.go`):
  (a) sending a keepalive does not start the 15 s "sent but nothing received" rule, and receiving a keepalive does not trigger a passive keepalive;
  (b) handshake messages, sent and received, count as authenticated traffic for the timers;
  (c) the 5 s initiation rate limit applies to retransmissions too;
  (d) a new (non-retry) initiation resets the attempt counter, and retransmission gives up when the counter exceeds 18;
  (e) jitter is uniform in [0, 333 ms);
  (f) the send-side rekey test is `counter > REKEY_AFTER_MESSAGES || (initiator && age > REKEY_AFTER_TIME)`; if Feature 1's code groups it differently, align it with WireGuard and record it;
  (g) the endpoint is updated from handshake initiations and responses as well as data;
  (h) a key-confirmation keepalive is sent after consuming a response.
  If a point differs from what this document says, the source wins: stop and report it.
- **C3. Endpoint writers.** Find what Feature 2 does when a handshake message arrives from a new address. The endpoint seqlock has exactly one writer (the owner worker). If the handshake thread writes it today, that is a second writer and §7.3 fixes it.
- **C4. Local source address.** Find whether Feature 2 remembers a per-peer local source address (`IP_PKTINFO` / `IPV6_PKTINFO`). If it does, clear it on every retransmission and on the stale rule, as WireGuard does. If it does not, record that and do nothing.
- **C5. Config in netns tests.** Find how Feature 2's tests give the same config to `wg setconf` while it contains a `[Styx]` section. The new `[StyxPeer]` section must take the same path.

---

## 1. Principles

1. **The automaton is a pure function.** `step(state, input, now, activity) → {state', actions, next_deadline}`. It reads no clock, does no I/O, does not allocate, and calls nothing outside `styx::lifecycle`. The driver (§6) feeds it and executes its actions.
2. **Safety never depends on a timer.** Key expiry (180 s), the message limits and nonce limits stay enforced per packet on the data path, exactly as Feature 1 does. Timers drive liveness and efficiency only. A late, lost or duplicated timer may cost a keepalive or an extra handshake; it must never extend the use of a key.
3. **A failed rekey is retried, never treated as a drop.** The peer is `Down` only when it has no usable keypair and something wants one.
4. **One timer per peer.** The driver arms a single wheel node at the earliest pending deadline. Workers never touch timers.
5. **No per-packet cost.** Every data-path change in this feature runs only when a peer's activity tick changes (at most once per 4.19 ms per peer per worker).
6. **Wire-compatible.** Every message, length and field is unchanged. All differences from WireGuard are local timing and policy, listed in §9, and a stock peer accepts all of them.

---

## 2. Constants

From `styx/proto/constants.hpp` (Feature 1), plus new ones in `styx/lifecycle/constants.hpp`:

| Constant | Value | Source |
|---|---|---|
| REKEY_AFTER_TIME | 120 s | Feature 1 |
| REJECT_AFTER_TIME | 180 s | Feature 1 |
| Receive-side rekey age | 165 s (= 180 − 10 − 5) | Feature 1 |
| REKEY_TIMEOUT | 5 s | Feature 1 |
| Retransmit jitter | uniform [0, 333 ms) | Feature 1 |
| KEEPALIVE_TIMEOUT | 10 s | Feature 1 |
| Stale rule | KEEPALIVE_TIMEOUT + REKEY_TIMEOUT = 15 s, plus jitter | new |
| MAX_RETRIES | 18 (= REKEY_ATTEMPT_TIME / REKEY_TIMEOUT); give up when `attempts > MAX_RETRIES`, after 19 retransmissions, as WireGuard (decision 0031) | new |
| Key zeroing | 3 × REJECT_AFTER_TIME = 540 s: keypair slots after the last session derivation, pending initiation state after the last initiation (decision 0034) | Feature 1 |
| UNRESPONSIVE_AFTER | 2 unanswered attempts | new (A7) |
| BACKOFF | 10 s, 20 s, cap 30 s; + U(0, 25 %) | new (A2) |
| PROBE_AFTER | 30 s, per-peer configurable | new (A5) |
| FANOUT_BATCH | 256 peers | new (A8) |
| FANOUT_INIT_RATE | 1,000 initiations per second | new (A8) |

---

## 3. State

### 3.1 Lifecycle state (control thread only)

In the peer's lifecycle group (Feature 2 §7). Fit it in two cache lines. `MonoTime` values are nanoseconds; "never" is a value below every real time (§4.7).

| Field | Type | Meaning |
|---|---|---|
| `config` | `persistent_keepalive_s` (u16, K; 0 = off), `probe_after_s` (u16, default 30; 0 = off) | per-peer settings that are not intent |
| `intent` | enum `Disabled`, `OnDemand`, `AlwaysOn` | |
| `phase` | enum, §4.1 | |
| `unresponsive` | bool | only in `Established` and `Rekeying` |
| `unresponsive_since` | `MonoTime` | when `unresponsive` was last set |
| `epoch` | u32 | bumped by every intent change; also published as `std::atomic<u32>` for the handshake thread |
| `attempts` | u8 | retransmissions since the last non-retry initiation |
| `backoff_k` | u8 | always-on backoff step past the budget; 0 = not backing off |
| `retrying` | bool | `next_retry` is armed |
| `last_init` | `MonoTime` | last initiation sent, or last response sent (Responded) |
| `next_retry` | `MonoTime` | next retransmission, jitter included |
| `last_derived` | `MonoTime` | last session derived (either role) |
| `last_ka_sent` | `MonoTime` | last keepalive sent by control |
| `last_hs_seen` | `MonoTime` | last authenticated handshake message from the peer |
| `stale_for`, `stale_jitter` | `MonoTime`, u16 (ms) | the `tx_first_since_rx` the stale jitter was drawn for, and the jitter |
| `ka_from` | `MonoTime` | the first `rx_data` seen after the last send (passive keepalive, decision 0034) |
| `lastminute_sent` | bool | the 165 s receive-side rekey fires once per session |
| `staged_demand` | bool | a staged packet wanted a key since the last session or purge |
| `slots_residue` | bool | a slot may hold a keypair: set by every derivation, cleared by `ZeroKeys{slots}` and `Disabled` |
| `pending_residue` | bool | pending initiation state may exist: set by every initiation sent, cleared by `ZeroKeys{pending}` and `Disabled` |
| `wake_wanted` | u8 | wake bits asked for and not yet reported |
| `timer` | wheel node | the peer's only timer |

### 3.2 Activity fields (written by workers)

Extend Feature 2's activity group. All are `std::atomic<u32>` timer ticks unless stated.

| Field | Written by | When | New |
|---|---|---|---|
| `rx_any` | owner worker | any authenticated data-path packet, keepalives included | no |
| `rx_data` | owner worker | authenticated packet with non-empty plaintext | yes |
| `tx_data` | any worker | data packet sent | no |
| `tx_first_since_rx` | any worker | on sending data, if `tx_first_since_rx` ≤ `rx_any`: set to now | yes |
| `wake` | control sets, workers clear | `std::atomic<u8>`, bits `WAKE_RX`, `WAKE_TX` | yes |
| `hs_wanted` | worker sets, control clears | (Feature 2) | no |
| `staged_gen` | control | bumped to purge staged packets (§6.5) | yes |

Ticks wrap after about 208 days. Compare them only as signed 32-bit differences from the current tick, and treat any value more than 2^30 ticks old as "never".

Handshake messages are not seen by workers' activity fields. The handshake thread reports each authenticated handshake message for a peer to control (`HandshakeSeen`), and the automaton counts it as a receive.

---

## 4. The automaton

### 4.1 Phases

| Phase | Usable `current` keypair | Handshake in flight | Notes |
|---|---|---|---|
| `Disabled` | no, all slots retired | no | workers drop packets for this peer; the handshake thread refuses its initiations |
| `Idle` | no | no | no staged packets (entering `Idle` purges them) |
| `Connecting` | no | yes, or waiting for backoff | staged packets held |
| `Established` | yes | no | |
| `Rekeying` | yes | yes | the old keypair keeps carrying traffic |

"Usable" means: `current` exists, is younger than REJECT_AFTER_TIME and its counter is below the limit. The driver reads the slots under RCU at each evaluation; debug, ASan and TSan builds `STYX_ASSERT` that the cached phase agrees with the slots.

A responder whose new keypair is still in `next` stays in `Connecting` (or `Rekeying`, if an older `current` is usable) until the owner worker promotes it.

### 4.2 Inputs

| Input | From | Payload |
|---|---|---|
| `SetIntent` | config now, control socket later | intent |
| `HandshakeWanted` | worker | cause: `staged`, `rekey_send`, `rekey_recv` |
| `InitiatorComplete` | handshake thread | epoch, source address of the response |
| `ResponderComplete` | handshake thread | epoch, source address of the initiation |
| `HandshakeFailed` | handshake thread | epoch, reason (`no_endpoint`, `slab_full`, `disabled`) |
| `HandshakeSeen` | handshake thread | time |
| `NextPromoted` | owner worker | — |
| `Activity` | worker, when it clears a wake bit | `WAKE_RX` or `WAKE_TX` |
| `Deadline` | the peer's timer | — |
| `TimeJump` | timer wheel (Feature 2), fanned out per peer | elapsed |
| `PathChanged` | test hook now; netlink later | — |

### 4.3 Actions

`RequestInitiation{retry}`, `SendKeepalive{to}` (to the stored endpoint, or to the source address of the result being handled), `ZeroKeys{what}` (`slots`, `pending`), `DisablePeer`, `EnablePeer`, `PurgeStaged`, `RingDoorbells`, `ClearSourceAddress`, `SetWake{bits}`, `Emit{event, reason}`, `Count{counter}`. The step returns them in a fixed-capacity array (no allocation). The driver executes them in order. `ZeroKeys{slots}` retires every keypair slot; `ZeroKeys{pending}` destroys the pending initiation state (both on the handshake thread, §6.4).

### 4.4 Conditions evaluated after every input

Each input is handled, then all conditions below are evaluated and `next_deadline` is the earliest armed one. This is what makes a forgotten timer impossible: no handler arms timers itself. "Sent" is `max(tx_data, last_ka_sent, last_init)`; "heard" is `max(rx_any, last_hs_seen)`. Rows are in priority order (§4.7).

| Condition | True when | Armed as |
|---|---|---|
| expiry | phase `Established` or `Rekeying` and `now ≥ current.created + 180 s` (at once if the key is no longer usable) | deadline |
| zero slots | `slots_residue`, phase neither `Established` nor `Rekeying`, `now ≥ last_derived + 540 s` | deadline |
| zero pending | `pending_residue` and `now ≥ last_init + 540 s` | deadline |
| retry due | `retrying`, phase `Connecting` or `Rekeying`, `now ≥ next_retry` | deadline `next_retry` |
| stale | phase `Established`, key usable, `tx_first_since_rx` later than heard, endpoint known, `now ≥ tx_first_since_rx + 15 s + stale_jitter` | deadline; if no data sent since heard, `WAKE_TX` instead |
| probe due | `AlwaysOn`, phase `Established`, key usable, `probe_after_s` > 0, endpoint known, `now ≥ max(heard, last_derived) + PROBE_AFTER` | deadline |
| passive keepalive due | phase `Established` or `Rekeying`, key usable, `rx_data ≥ sent` (a receive in the same tick as a send counts as unanswered), `now ≥ ka_from + 10 s` | deadline, and `WAKE_TX` so that a send disarms it; if `rx_data < sent`, `WAKE_RX` instead |
| persistent keepalive due | phase `Established` or `Rekeying`, key usable, K > 0, `now ≥ sent + K` (at once if sent is never) | deadline |
| keepalive demand | `OnDemand`, endpoint known, K > 0, no usable key, phase `Idle`, `now ≥ sent + K` (at once if sent is never, as at startup) | deadline |

While `unresponsive`, `WAKE_RX` is also asked for.

The passive keepalive counts from `ka_from`, the first `rx_data` observed after the last send, not from the latest `rx_data`: counted from the latest, steady inbound data would keep moving it and it would never fire (decision 0034).

### 4.5 Transitions

Rows are matched top to bottom. §4.7 gives the exact order of actions and jitter draws. Definitions:

- **Init**: if the peer has no endpoint, emit `Count{no_endpoint}` and `PurgeStaged`, and the phase does not change, except that the `Established` expiry row goes to `Idle` (P3: nothing is in flight). Otherwise set `attempts = 0`, `backoff_k = 0`, and: if `now ≥ last_init + REKEY_TIMEOUT`, Send{retry = false}; else hold back: arm the retry at `last_init + 5 s + jitter`.
- **Send{retry}**: emit `RequestInitiation{retry}`, set `last_init = now`, `pending_residue = true`, `next_retry = now + 5 s + jitter`, `retrying = true`.
- **Retry**: if `now < last_init + REKEY_TIMEOUT`, hold back as in Init, without counting an attempt. Otherwise `attempts++`, `ClearSourceAddress`, Send{retry = true}. Does not reset `attempts` or `backoff_k`.
- **Responded** (`ResponderComplete`): `last_hs_seen = now`, `last_derived = now`, `last_init = now` (a response we sent counts toward the 5 s initiation limit, as in WireGuard; decision 0031), `slots_residue = true`, `SetWake(RX)` if not already wanted.
- **Complete**: `attempts = 0`, `backoff_k = 0`, `lastminute_sent = false`, `last_derived = now`, `slots_residue = true`, `retrying = false`, `staged_demand = false`, `RingDoorbells` (workers flush staged packets), clear `unresponsive` (emit `Recovered` if it was set), and emit `Up` if coming from `Idle` or `Connecting`.
- **Settle** (after either zeroing): in `Connecting` without `retrying`, the only thing waited for was a responder keypair, now gone: `PurgeStaged`, `attempts = backoff_k = 0`, go to `Idle`; then if `AlwaysOn` with an endpoint, Init and go to `Connecting`.

| Phase | Input or condition | Guard | Actions | Next phase |
|---|---|---|---|---|
| any | `SetIntent(x)`, x equal to the current intent | — | none | same |
| any | `SetIntent(Disabled)` | — | `epoch++`, publish disabled; `DisablePeer`; `PurgeStaged`; cancel timer; `Emit(Disabled)`; clear `retrying`, both residues, `unresponsive`, `wake_wanted`, `attempts`, `backoff_k` | `Disabled` |
| `Disabled` | `SetIntent(OnDemand)` | — | `epoch++`; `EnablePeer`; `SetWake(RX|TX)` | `Idle` |
| `Disabled` | `SetIntent(AlwaysOn)` | endpoint known | `epoch++`; `EnablePeer`; Init | `Connecting` |
| `Disabled` | `SetIntent(AlwaysOn)` | no endpoint | `epoch++`; `EnablePeer`; `SetWake(RX|TX)` | `Idle` |
| enabled | `SetIntent(OnDemand ↔ AlwaysOn)` | — | `epoch++`; change mode; if now `AlwaysOn`, no usable key, an endpoint and phase `Idle` or `Connecting`: Init | `Connecting` after Init, else same |
| any | `InitiatorComplete`, `ResponderComplete` or `HandshakeFailed` whose epoch ≠ current epoch, or while `Disabled` | — | discard; `Count(stale_result)` | same |
| enabled | `HandshakeWanted(staged)` | — | `staged_demand = true`, then the rows below | |
| `Idle` | `HandshakeWanted(staged)` | — | Init | `Connecting` |
| `Idle` | keepalive demand | — | Init | `Connecting` |
| `Idle`, `Connecting` | `ResponderComplete` | — | Responded | `Connecting` |
| `Connecting` | `HandshakeWanted(staged)` | — | Init | `Connecting` |
| `Connecting` | retry due | `backoff_k = 0`, `attempts ≤ 18` | Retry | `Connecting` |
| `Connecting` | retry due | `backoff_k = 0`, `attempts > 18`, `OnDemand` | `retrying = false`; `PurgeStaged`; `Count(attempts_exhausted)` | `Idle` |
| `Connecting`, `Rekeying` | retry due | `backoff_k = 0`, `attempts > 18`, `AlwaysOn` | `backoff_k = 1`; `next_retry = now + backoff(1)`; nothing sent | same |
| `Connecting`, `Rekeying` | retry due | `backoff_k > 0` | Retry; if it was sent: `backoff_k = min(backoff_k + 1, 3)`, `next_retry = now + backoff(backoff_k)` | same |
| `Idle`, `Connecting`, `Rekeying` | `InitiatorComplete(src)` | — | `last_hs_seen = now`; Complete; `SendKeepalive{to = src}` | `Established` |
| `Idle`, `Connecting`, `Rekeying` | `NextPromoted` | — | Complete | `Established` |
| `Established` | `InitiatorComplete(src)` | — | as above | `Established` |
| `Established` | `ResponderComplete` | — | Responded (the peer rekeyed) | `Established` |
| `Established` | `HandshakeWanted(rekey_send)` or `HandshakeWanted(rekey_recv)` | `now < last_init + 5 s` | drop: the request is stale, raised against the keypair the last handshake replaced, as WireGuard drops it (decision 0034 E2) | `Established` |
| `Established` | `HandshakeWanted(rekey_send)` | `now ≥ last_init + 5 s` | Init | `Rekeying` |
| `Established` | `HandshakeWanted(rekey_recv)` | `now ≥ last_init + 5 s`, `!lastminute_sent` | `lastminute_sent = true`; Init | `Rekeying` |
| `Established` | stale | endpoint known | `ClearSourceAddress`; Init | `Rekeying` |
| `Established`, `Rekeying` | passive or persistent keepalive due | — | `SendKeepalive`; `last_ka_sent = now`; then, in `Established`, if `current.we_initiated` and its age > 120 s, Init | same, or `Rekeying` after Init |
| `Established` | probe due | — | Init | `Rekeying` |
| `Established` | expiry | `AlwaysOn`, or `staged_demand`, or `OnDemand` with an endpoint and K > 0 | clear `unresponsive`; `Emit(Down, key_expired)`; Init | `Connecting` (`Idle` without an endpoint) |
| `Established` | expiry | `OnDemand` and no demand | clear `unresponsive` | `Idle` |
| `Rekeying` | retry due | `backoff_k = 0`, `attempts ≤ 18` | Retry; if it was sent and `attempts` is now 2 and `unresponsive` is clear: `unresponsive = true`, `unresponsive_since = now`, `Emit(Unresponsive)` | `Rekeying` |
| `Rekeying` | retry due | `backoff_k = 0`, `attempts > 18`, `OnDemand` | `retrying = false` (keys stay usable) | `Established` (still unresponsive) |
| `Rekeying` | `ResponderComplete` | — | Responded | `Rekeying` |
| `Rekeying` | expiry | — | clear `unresponsive`; `Emit(Down, key_expired)`; the retry schedule continues | `Connecting` |
| `Established`, `Rekeying` | anything, after which heard > `unresponsive_since` | `unresponsive` | clear it; `Emit(Recovered)` | same |
| any enabled | zero slots | — | `ZeroKeys{slots}`; `slots_residue = false`; Settle | same, or per Settle |
| any enabled | zero pending | — | `ZeroKeys{pending}`; `pending_residue = false`; Settle | same, or per Settle |
| any enabled | `HandshakeSeen` | — | `last_hs_seen = now` | same |
| any enabled | `TimeJump`, `PathChanged` | — | §8.1 | — |
| any enabled | `HandshakeFailed(no_endpoint)` | — | `PurgeStaged`; `Count(no_endpoint)`; `retrying = false` | `Established` if a key is usable, else `Idle` |
| any enabled | `HandshakeFailed(slab_full)` | — | `Count(slab_full)`; the retry schedule continues | same |
| any enabled | `HandshakeFailed(disabled)` | — | `Count(stale_result)` | same |
| any | `Activity(bit)` | — | clear `bit` in `wake_wanted` | same |

Simultaneous initiation needs no special case: each side completes one handshake as initiator and one as responder, and Feature 1's slots hold both keypairs. Only the side that initiated `current` rekeys on age, so time-based rekeys do not cross in the steady state, and the 5 s rate limit stops repeated crossing.

### 4.6 Properties (the test oracle)

Checked after every step of every trace in §11.

| # | Property |
|---|---|
| P1 | A usable keypair is never retired because a handshake failed or timed out. Only age, message limit, 540 s zeroing or `Disabled` retire keys |
| P2 | A `RequestInitiation` for a peer is never closer than 5 s to its previous `RequestInitiation` or `ResponderComplete`, retries included |
| P3 | In `Connecting` and `Rekeying` a deadline is always armed. In every enabled phase, each condition of §4.4 that can become true is armed as a deadline or covered by a wake bit |
| P4 | `Down` is emitted exactly when a usable key is lost while there is demand for one; `Up` exactly on entering `Established` from `Idle` or `Connecting`. No event on a failed attempt while a key is usable |
| P5 | After `SetIntent(Disabled)` returns, no action for the peer refers to an earlier epoch, and no `RequestInitiation` or `SendKeepalive` is emitted until intent changes |
| P6 | Keypair slots are zeroed no later than 540 s plus one tick after the last session derivation, and pending initiation state no later than 540 s plus one tick after the last initiation, in every phase, including for a peer that never completes a handshake |
| P7 | After a data receive, an authenticated packet is sent within 10 s plus one tick, if a key is usable |
| P8 | With persistent keepalive K and a usable key, no outbound gap exceeds K plus one tick |
| P9 | `AlwaysOn` with an endpoint: an initiation is requested, or a response sent, within max(5 s, 30 s) plus jitter from any state |
| P10 | No deadline is armed in the past. A `Deadline` delivered early produces no actions and never moves the deadline earlier (that would be a missed wake); it may move it later, because control reads the workers' activity only when it evaluates. Delivered again at the same instant, it changes nothing |

### 4.7 Exact evaluation (normative for the reference model)

The tables above say what happens; this section fixes the order, so that the reference model and the C++ produce identical actions and deadlines from identical inputs.

**Arguments.** `step(state, input, now, observed, entropy)`. `observed` is the driver's snapshot: `endpoint` (bool), the current keypair (`usable` as the slots report it, `created`, `we_initiated`), and `rx_any`, `rx_data`, `tx_data`, `tx_first_since_rx` as times. `entropy` is a sequence of 16-bit values, taken in order, one per draw, at most 16 per step.

**Time.** Integers in nanoseconds. "Never" is below every time; `max` with never returns the other; never plus a duration is never. The key is *usable* when the snapshot says so, `created` is known and `now − created < 180 s`.

**Jitter.** `jitter(r) = ⌊r × 333,000,000 / 65,536⌋` ns. `backoff(k, r) = B + ⌊(B / 4) × r / 65,536⌋` with `B` = 10 s, 20 s, 30 s for `k` = 1, 2, ≥ 3. Draws happen exactly at:
1. Send: `next_retry = now + 5 s + jitter(draw)`.
2. Hold back (Init or Retry before `last_init + 5 s`): draw `r`; if not `retrying`, or `next_retry < last_init + 5 s`, set `next_retry = last_init + 5 s + jitter(r)`; set `retrying = true`. The value is drawn even when it is not used.
3. Backoff: `next_retry = now + backoff(k, draw)`, after the draw of the Send it follows, if any.
4. Stale rule: when conditions are evaluated in `Established` with a usable key, and `tx_first_since_rx` is later than heard and different from `stale_for`: `stale_for = tx_first_since_rx`, `stale_jitter = ⌊jitter(draw) / 1 ms⌋`. This happens whether or not the endpoint is known.

**Order inside handlers.** Actions are emitted in the order the §4.5 rows and definitions list them, with these specifics:
- `SetIntent(Disabled)`: `epoch++`, `DisablePeer`, `PurgeStaged`, `Emit(Disabled)`.
- Enabling: `epoch++`, `EnablePeer`, then Init or `SetWake(RX|TX)`.
- Init with no endpoint: `Count(no_endpoint)`, then `PurgeStaged`. `HandshakeFailed(no_endpoint)`: `PurgeStaged`, then `Count(no_endpoint)`.
- Retry: `ClearSourceAddress`, then `RequestInitiation{retry = true}`.
- Complete: `RingDoorbells`, then `Emit(Recovered)` if it applies, then `Emit(Up)` if it applies. `InitiatorComplete` then emits `SendKeepalive{to = src}` and sets `last_ka_sent = now`.
- Every `PurgeStaged` also clears `staged_demand`.

**`TimeJump` and `PathChanged`** (§8.1, for one peer): for `PathChanged`, first `ClearSourceAddress`. Then, with no usable key: if `AlwaysOn` with an endpoint, Init, and `Idle` goes to `Connecting`. With a usable key: `SendKeepalive` (`last_ka_sent = now`); then if `AlwaysOn` and heard is never or at least 15 s ago, Init, and `Established` goes to `Rekeying`.

**Evaluation**, after the input is handled, unless the phase is `Disabled` (then no deadline):
1. If `unresponsive` and heard > `unresponsive_since`: clear it and `Emit(Recovered)`.
2. Compute every condition of §4.4, in the table's order (this may draw the stale jitter and update `ka_from`). If any is due (`now ≥` its time), act on the first due one, and go back to 1. A correct step needs at most 8 rounds; more is an internal invariant failure.
3. Otherwise `next_deadline` is the earliest armed time (none if nothing is armed). Collect the wake bits the conditions ask for; emit one `SetWake` with the bits not already in `wake_wanted`, and add them to it.

`ka_from` is updated during the passive-keepalive computation: when `rx_data ≥ sent` and `ka_from` is never, earlier than sent, or later than `rx_data`, set `ka_from = rx_data`.

---

## 5. Retry, liveness and keepalives in words

- **Failure.** Only losing the last usable key while demand exists is `Down`. A rekey starts at 120 s (send) or 165 s (receive) and the key is usable until 180 s, so there is room for 12 retries before any failure is visible.
- **Retry budget.** 19 retransmissions after the last demand-triggered initiation (`attempts > 18` gives up, as in WireGuard; 20 initiations, about 103 s in all), each 5 s plus jitter apart, like WireGuard. A new staged packet or rekey request restarts the budget (WireGuard does the same, because a non-retry initiation resets its counter), still rate-limited to one initiation per 5 s. A response we send counts toward that limit, as in WireGuard: no initiation goes out within 5 s of a completed responder handshake.
- **Give up (on-demand).** In `Connecting`: drop staged packets, go to `Idle`; the next packet starts over. In `Rekeying`: stop retrying, keep using the key until it expires.
- **Backoff (always-on).** Past the budget: 10 s, 20 s, then every 30 s, each plus 0 to 25 % jitter.
- **Unresponsive.** Two unanswered attempts during a rekey set the flag and emit `Unresponsive`. Any authenticated receive clears it and emits `Recovered`. It never stops traffic.
- **Probe (always-on).** After `PROBE_AFTER` (30 s) with nothing authenticated received, send a handshake initiation (only with an endpoint to send it to): it is the only message a stock WireGuard peer is guaranteed to answer. A peer that sends its own keepalives or data is never probed. Bound for a silent dead peer: about 41 s to `Unresponsive`.
- **Passive keepalive.** After receiving data, if nothing is sent within 10 s of the first unanswered receive, send a keepalive. Received keepalives never trigger one.
- **Persistent keepalive.** Send a keepalive when nothing has been sent to the peer for K seconds (outbound only, A4).
- **Confirmation keepalive.** Right after `InitiatorComplete`, always, addressed to the source of the response.
- Every keepalive control sends in `Established` also runs the send-side rekey check: if this side initiated `current` and it is more than 120 s old, Init.
- **Zeroing.** Keypair slots 540 s after the last derivation, pending initiation state 540 s after the last initiation. An always-on peer that keeps retrying therefore loses its expired keys at 540 s; each retry replaces its pending state.

Jitter comes from `SystemRandom` only (invariant 11). Draw 256 bytes at a time into a control-thread buffer and take 16 bits per jitter value; refill with `getrandom` when empty.

---

## 6. The driver

Lives in `src/styx/engine/lifecycle_driver.{hpp,cpp}` and replaces `interim_lifecycle` and Feature 2's 1 s check timer, behind the same `LifecyclePolicy` interface where that fits (C1 decides).

### 6.1 Evaluation

For each input: snapshot the peer's activity fields (relaxed loads), read the slots under RCU, call `step()`, execute the actions, then re-arm the peer's timer at `next_deadline` (cancel + start) or leave it unarmed if there is none.

### 6.2 Wake bits

The passive keepalive and the stale rule both start on an edge only a worker sees. The automaton asks for it with `SetWake`.

Worker side, inside the existing "activity tick changed" branch only:

```
tick_field.store(now_tick, seq_cst)
if (wake.load(seq_cst) & BIT) {
    if (wake.fetch_and(~BIT, seq_cst) & BIT) {           // this worker took the edge
        if (!events.push(Activity{peer, BIT}))
            wake.fetch_or(BIT, seq_cst);                  // ring full: re-arm, retry at next tick change
    }
}
```

Control side, for `SetWake`: `wake.fetch_or(BIT, seq_cst)`, then re-read the tick field with `seq_cst`; if it already moved past the value used in the step, clear the bit again and evaluate the edge immediately.

Both sides do a store followed by a load of the other side's variable, so both use `seq_cst` operations. Do not use `std::atomic_thread_fence` (the TSan preset rejects it; see the Feature 2 seqlock decision). On x86-64 the `seq_cst` store costs about 20 cycles and runs once per tick change, not per packet.

The bit is restored when the push fails because, unlike Feature 2's other rare events, an edge is not raised again by the next packet.

### 6.3 Safety net

On the existing once-per-second liveness check, re-evaluate up to 256 peers round robin and compare with what is armed. Any difference is a bug (a lost edge or a wrong deadline): release builds act on it and count `lifecycle_sweep_corrections`; debug, ASan and TSan builds `STYX_ASSERT` that the count stays zero.

### 6.4 Commands to the handshake thread

Widen the control → handshake ring element to `{PeerId, u32 epoch, kind}` with kinds `Initiate`, `ZeroSlots`, `ZeroPending`, `Disable` (`ZeroKeys{slots}` and `ZeroKeys{pending}`, decision 0034). Deduplicate with a per-(peer, kind) flag; capacity ≥ 3 × `MaxPeers`; `STYX_ASSERT` on overflow.

Handshake thread rules:

- Drain the command ring **before** each batch of network input.
- Ignore a command whose epoch differs from the peer's published epoch.
- `Initiate`: build and send the initiation (message 1) to the stored endpoint; if there is none, return `HandshakeFailed(no_endpoint)`.
- `ZeroSlots`: retire every slot through Feature 1's CAS protocol (zeroization stays in the RCU callback). `ZeroPending`: destroy the pending handshake state for the peer. `Disable`: both.
- Refuse initiations from a peer whose published `enabled` flag is false (count, no reply).
- On completing a handshake as initiator, re-check the epoch after consuming the response and before installing the keypair; on mismatch, destroy it.
- Every result carries the epoch it was produced under.
- Report `HandshakeSeen` for every authenticated handshake message from a peer.

Control never writes keypair slots. Only the handshake thread (install, retire) and the owner worker (promote) do.

### 6.5 Staged packets

To purge, control increments `staged_gen` and rings every worker's doorbell. On the doorbell path (Feature 2's "retry staged peers"), a worker first drops staged packets stamped with an older generation. Workers stamp each staged packet with the generation current when it was staged.

### 6.6 Worker changes (complete list)

1. `rx_data` and `tx_first_since_rx` updates (§3.2), on the tick-change path.
2. Wake bit handling (§6.2), on the tick-change path.
3. `NextPromoted` event pushed by the owner worker when `commit()` promotes `next` (once per handshake).
4. Staged packet generation stamp and purge (§6.5).
5. Packets routed to a disabled peer are dropped and counted (checked only on the "no usable keypair" path).
6. Endpoint proposals applied on the doorbell path (§7.3).
7. `Roam` bit checked in `commit()`'s endpoint update (§7.1).

Nothing else on the worker changes. The per-packet path gains no load, store, branch or atomic operation outside these.

---

## 7. Roaming

### 7.1 Rule

With `Roam = on` (default, A3), the peer's endpoint moves to a packet's source address when:

| Packet | Moves the endpoint |
|---|---|
| authenticated data or keepalive whose counter is greater than `max_counter_seen` for its keypair | yes (Feature 1's rule, unchanged) |
| authenticated data with counter ≤ `max_counter_seen` (delayed or reordered) | no |
| handshake initiation that passed the responder pipeline (timestamp newer than the last accepted) | yes |
| handshake response matching our pending handshake | yes |
| cookie reply | no |

A delayed packet from the old path therefore never moves the endpoint back. (A delayed *initiation* from the old path can, until the next data packet from the new path: accepted, record it in a comment.)

### 7.2 `Roam = off`

The configured endpoint never changes. Handshake responses still go to the initiation's source address; that is the protocol, and it does not change the stored endpoint.

### 7.3 Endpoint proposals (single writer)

The endpoint seqlock has one writer: the owner worker. For handshake-derived updates:

- The handshake thread writes the source address into the peer's **endpoint proposal**: a second small seqlock (same layout and memory ordering as the endpoint, Feature 2 §7.1) with a u32 generation, written only by the handshake thread. Then it rings the owner worker's doorbell.
- The owner worker, on its doorbell path and before retrying staged packets, copies a proposal whose generation is newer than the last one it applied into the endpoint, if `Roam = on`.
- Confirmation keepalives are addressed to the address carried in `InitiatorComplete`, so they never depend on the proposal having been applied.

---

## 8. Time jumps, path changes and restarts

### 8.1 `TimeJump` and `PathChanged`

Feature 2's wheel raises `TimeJump` when the loop's clock advanced by more than 5 s between iterations. `PathChanged` comes from a testhooks-only hook in this feature. For each enabled peer:

| State | Action |
|---|---|
| no usable key, `AlwaysOn`, endpoint known | Init at once; reset `backoff_k` |
| no usable key, `OnDemand` | nothing |
| usable key | `SendKeepalive` at once; if `AlwaysOn` and nothing authenticated received for 15 s, also Init |

`PathChanged` also emits `ClearSourceAddress` for every peer.

### 8.2 Many peers

Process fan-out events (and startup) in batches of 256 peers per control loop iteration. Initiations caused by a fan-out are spread uniformly over max(0.5 s, n / 1,000 s) for the n peers that need one. A single peer acts immediately.

### 8.3 Startup

Every peer starts from its configured intent: `Disabled`; `Idle` (`OnDemand`, or `AlwaysOn` without endpoint); `Connecting` with Init (`AlwaysOn` with endpoint, or `OnDemand` with endpoint and a persistent keepalive, through the "keepalive demand" condition, as WireGuard initiates for such a peer when the interface comes up), spread per §8.2.

Expected time to traffic after a crash restart:

| Our role | Time to traffic |
|---|---|
| always-on, endpoint known | restart + 1 RTT |
| on-demand, we send first | restart + 1 RTT |
| responder, the peer sends first (its keys still in use) | up to 15 s + jitter: the peer's stale rule. Our learned endpoint is lost, and its packets under old indices are dropped as unknown. This is a protocol limit; record it in the decision file |

---

## 9. Differences from WireGuard (none on the wire)

The table is kept current in decision 0035, which adds the differences M1 made visible (two zeroing clocks, same-tick receives, timer resolution, jitter steps).

| Behaviour | WireGuard | Styx | Why it is safe for a stock peer |
|---|---|---|---|
| Endpoint update from data | every authenticated packet | only on a new highest counter | fewer updates; the peer cannot observe it |
| Persistent keepalive | restarted by traffic either way | restarted by outbound traffic only | more keepalives, never fewer; keepalives are always accepted |
| Retry past the budget | gives up until new traffic | `AlwaysOn`: backoff, never gives up | initiations stay ≥ 5 s apart, within any responder's limits |
| Dead-peer probe | none | `AlwaysOn`: initiation after 30 s of silence | an ordinary handshake |
| Confirmation keepalive | only if nothing queued | always | one extra 32-byte packet per handshake |
| Resume and path change | nothing special | immediate keepalive; re-handshake when stale | ordinary packets |
| `OnDemand` everything else | — | identical; enforced by the conformance traces in §11.1 | — |

---

## 10. Intent API (for the control socket later)

In `src/styx/lifecycle/intent.hpp`, called on the control thread:

```cpp
PeerStatus set_intent(PeerId, Intent);   // declarative, idempotent, returns at once
PeerStatus status(PeerId) const;          // phase, unresponsive, intent, epoch,
                                          // current key age, last rx/tx, attempts
void       kick(PeerId, KickReason);      // PathChanged for one peer
```

- `set_intent` never waits for the network, a handshake, or another thread. Repeating the same intent returns the current status and changes nothing.
- After `set_intent(Disabled)` returns: control emits no further initiation or keepalive for the peer, the handshake thread drops its pending state at its next command drain, all slots are retired, and staged packets are purged at each worker's next doorbell.
- Transition events (`Up`, `Down`, `Unresponsive`, `Recovered`, `Disabled`, with reason codes) go into a bounded control-local ring of 1,024 entries that overwrites the oldest, with a sequence number per event. The control socket feature will stream it; in this feature tests read it through a testhooks accessor and it is logged at info level (peer id and reason only, never addresses inside the tunnel or keys).

### 10.1 Config

Add to the interim config (A9):

```
[StyxPeer]
PublicKey = <base64>          ; must match a [Peer]
Mode = on-demand              ; on-demand | always-on | disabled
Roam = on                     ; on | off
ProbeAfter = 30               ; seconds, always-on only; 0 disables
```

Unknown keys, a `PublicKey` with no matching `[Peer]`, or two sections for one peer are errors (exit 2). Extend the config fuzz target to cover the section.

---

## 11. Tests

### 11.1 Automaton (`tests/lifecycle/`, no threads, no sockets)

- **Table tests:** one per row of §4.5, plus each guard's false branch.
- **WireGuard conformance traces:** one scripted trace per behaviour confirmed in C2, run with `OnDemand`, asserting the same actions at the same times (within jitter bounds).
- **Reference model:** `tools/lifecycle-model/`, Python 3, written from **this document only**, not from the C++. A differential test feeds identical random input traces (with fixed jitter values supplied as input) to both and requires identical actions and deadlines.
- **A peer that never completes:** `OnDemand` and `AlwaysOn` peers whose initiations are never answered; `ZeroKeys{pending}` is emitted 540 s after the last initiation (P6), and never while retries keep `last_init` fresh.
- **An always-on peer that keeps retrying:** `ZeroKeys{slots}` at 540 s after the last derivation while the retries continue (decision 0034).
- **Randomized traces:** 10^6 traces of up to 2,000 inputs at random times, both intents, with and without endpoint and persistent keepalive; P1 to P10 checked after every step.
- **Bounded exhaustive explorer:** time restricted to "interesting" instants (each pending deadline, one tick before and after it, and a few arbitrary points), every input at every instant, depth 40, visited states hashed. P1 to P10 on every reachable state. C++, no new dependency.

### 11.2 Driver (`tests/engine/`)

- Wake bits under TSan: two worker threads and control generating edges; every armed edge yields exactly one `Activity` or is caught by control's re-check; repeat with the event ring forced full.
- Epoch cancellation: `Disable` injected at every step of the handshake thread (testhooks fault points from Feature 2); no slot install, keepalive or initiation for an old epoch (P5), checked against a testhooks event log.
- `lifecycle_sweep_corrections` is zero at the end of every test.
- The allocation guard (Feature 2) reports no allocation on workers or the handshake thread.

### 11.3 netns (root), against kernel WireGuard and wireguard-go, both roles, W = 1 and W = 4

| Test | Pass condition |
|---|---|
| Lost handshake at rekey: an nftables rule drops the first k initiations (k = 1, 3, 11) during a saturating transfer | no data loss attributable to the rekey (Feature 2's windowed rule); the rekey completes after k retries |
| Dead peer: peer black-holed mid-transfer | on-demand: stale rule at 15 s + jitter, give-up after 18 retries, staged packets dropped; always-on: `Unresponsive` within 42 s, `Down` at key expiry, backoff spacing per §5 in the packet capture |
| Peer restart: the WireGuard interface is deleted and recreated | traffic again within 15 s + jitter (on-demand) or within the next retry (always-on) |
| Suspend: testhooks clock offset of 6 s, 100 s and 1 h | handled per §8.1; traffic again within one RTT plus one handshake |
| Roaming: the peer changes address mid-transfer; the old path is delayed 200 ms with netem | the endpoint moves once and never back; receive stays on the owner worker |
| `Roam = off`: the peer sends from a second address | stored endpoint unchanged; handshakes still complete |
| NAT keepalive: receive-only UDP flow through a netns NAT with a 30 s UDP timeout, `PersistentKeepalive = 25` | the mapping survives 10 minutes |
| Disconnect during connect: always-on peer with an unreachable endpoint | `set_intent(Disabled)` returns in under 1 ms; the capture shows no initiation after it |
| Roaming client: wireguard-go client with `PersistentKeepalive = 25` switching between two source addresses every 20 s | no failed handshake; the endpoint follows each switch within one packet |
| Crash restart: Feature 2's 100-iteration `SIGKILL` loop | time to traffic within §8.3's bounds for each mode |
| Feature 2's interop matrix | unchanged and green |

Tests that need more than 2 minutes (540 s zeroing, the 10-minute NAT run) carry the `slow` label.

### 11.4 Fuzzing

Extend the config parser target with `[StyxPeer]`. Add a target that drives `step()` from fuzzer bytes (input kind, time delta, activity values) and asserts P1 to P10.

---

## 12. Repository layout added by this feature

```
src/styx/lifecycle/       constants.hpp, automaton.{hpp,cpp}, conditions.hpp,
                          schedule.hpp (retry, backoff, jitter pool), intent.hpp,
                          events.hpp
src/styx/engine/          lifecycle_driver.{hpp,cpp} (replaces interim_lifecycle),
                          handshake command ring element, endpoint proposal,
                          worker activity and wake bits
tests/lifecycle/          table, conformance, differential, property, explorer
tests/engine/             wake bits, epoch cancellation
tests/netns/lifecycle/    §11.3
tools/lifecycle-model/    Python reference model (tests only)
fuzz/                     + step() target, + [StyxPeer] in the config target
```

`styx::lifecycle` depends only on `styx::proto` constants and core types. It must build and test without the engine.

---

## 13. Milestones

Each milestone ends with all presets building, all tests green and the local CI jobs green for its gate. Do them in order. Commit locally; do not push.

**M0. Checks and inventory.**
C1 to C5, each recorded in `docs/decisions/`. No production code. If C1 or C2 shows a behaviour that contradicts §4, stop and report before M1.
*Gate:* decision files exist; the owner has seen the C1 table.

**M1. The automaton.**
`styx::lifecycle`: constants, `step()`, conditions, schedule, events; the reference model; table, conformance, differential, randomized and explorer tests; the §9 decision table; the `step()` fuzz target.
*Gate:* all §11.1 tests green in every preset; explorer finishes depth 40 in under 10 minutes in the release preset and reports the number of states; `step()` median under 200 ns, recorded.

**M2. Driver, replacing the interim lifecycle.**
§6 complete except roaming: evaluation, one timer per peer, wake bits, safety net, widened handshake commands and epoch rules, staged-packet generations, `NextPromoted`, `[StyxPeer]` parsing with `Mode` and `ProbeAfter`, the intent API and event ring. Remove the 1 s check timer and `interim_lifecycle`.
*Gate:* §11.2 green under TSan and ASan; Feature 2's full interop matrix (its M3 gate) green against kernel WireGuard and wireguard-go; the netns "lost handshake at rekey" test green.

**M3. Liveness and recovery.**
Always-on backoff and probe, `Unresponsive`/`Recovered`, `TimeJump` and `PathChanged` handling with fan-out spreading, startup per §8.3, the testhooks clock offset and path-change hooks.
*Gate:* netns tests for dead peer, peer restart, suspend, disconnect during connect and crash restart green.

**M4. Roaming.**
§7: the `Roam` bit, endpoint proposals with a single writer, `Roam = off`.
*Gate:* netns roaming, `Roam = off`, NAT keepalive and roaming-client tests green; the endpoint seqlock still has exactly one writer (add a debug-build `STYX_ASSERT` on the writer's thread id).

**M5. Baselines.**
Rerun Feature 2's per-packet measurement on mains power with the same method; measure control-thread cost for 10,000 simulated active peers and a `TimeJump` with 100,000 peers.
*Gate:* per-packet send and receive still within Feature 2's gate (send ≤ 85, receive ≤ 160 cycles over the Feature 1 baseline), and Feature 3's delta at most 1 cycle per packet; §14 targets met or explained in a decision file. Optional, manual, not a gate: repeat the phone trial from Feature 2 with the phone switching between Wi-Fi and mobile data, and add what happened to `docs/manual/phone-trial.md`.

---

## 14. Performance expectations

| Item | Target |
|---|---|
| Data path: added cycles per packet (send and receive) | ≤ 1, within measurement noise; Feature 2's gate still met |
| `step()` | < 200 ns median, no allocation |
| One evaluation (snapshot, slot read, step, timer re-arm) | < 400 ns |
| Lifecycle work for 10,000 peers with traffic both ways | < 0.5 % of one core |
| `TimeJump` with 100,000 peers | first batch handled within 1 ms; all keepalives sent within 100 ms; initiations spread per §8.2 |
| `set_intent(Disabled)` | < 1 ms on control; handshake thread drops its state within one input batch (< 20 ms under an initiation flood) |
| Safety net | < 50 µs per second |

Why the data path stays flat: every worker change runs when a peer's activity tick changes, at most once per 4.19 ms per peer per worker. At 1 Mpps to one peer that is once per ~4,200 packets, so even the ~20-cycle `seq_cst` store amortises to under 0.01 cycles per packet.

Report median and interquartile range over repeated runs with CPU model, compiler, flags and frequency-scaling state, on mains power (Feature 2 showed battery throttling distorts timing tests).

---

## 15. Definition of done

- M0 to M5 complete; every preset, both compilers, the 32-bit build, the privileged netns job, `release-audit` and the `slow` label green locally.
- C1 to C5 and every deviation from this document recorded in `docs/decisions/`, plus the §9 table.
- `interim_lifecycle` and the 1 s check timer removed; no code path still depends on them.
- Feature 1's golden vectors and Feature 2's interop, crash and release-audit tests unchanged and green. Never weaken an earlier test to make this feature pass.
- Invariants 4 and 5 still hold: a new keypair never replaces a working one until confirmed, and handshake messages never share a queue with data.
- Nothing pushed. The owner pushes.
