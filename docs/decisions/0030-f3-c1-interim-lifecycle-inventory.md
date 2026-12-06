# 0030: Feature 3 C1, what the interim lifecycle does today

**Status:** check, Feature 3 M0, 2026-12-06. For the owner's review
before M1 (§13 M0 gate).

## Context

Feature 3 replaces Feature 2's interim lifecycle
(`src/styx/engine/interim_lifecycle.{hpp,cpp}`) and its per-peer check
timer with the automaton of §4. C1 asks for an inventory of what the
interim code does, marked kept, replaced or moved, so that no behaviour
the Feature 2 interop tests depend on changes silently.

## What was read

At `04c7376` (`main`), plus `6e6750a` (the Feature 3 document):

- `src/styx/engine/interim_lifecycle.{hpp,cpp}`;
- the `LifecycleActions` implementation and ring handling in
  `control.cpp`;
- `handshake_thread.cpp`;
- the worker's receive, send, staging and roaming code in `worker.cpp`;
- `SessionTable::encrypt`, `commit` and `retire_all` in
  `session/sessions.cpp`;
- `HandshakeEngine::create_initiation` and the outcome flags in
  `session/handshake.cpp`;
- `shared.hpp`: the rings, `PeerActivity` and `WantReason`.

## How the pieces talk today

| Path | Mechanism |
|---|---|
| Worker → control | `WorkerEvent` SPSC ring per worker: `handshake_wanted` (detail `staged`, `rekey_on_send`, `rekey_on_receive`), `endpoint_changed`, `promoted`, `pool_exhausted`. Dropped and counted when full. `handshake_wanted` is deduplicated by the `PeerActivity::handshake_wanted` flag (worker sets with exchange, control clears). |
| Where "rekey wanted" is raised, send side | `SessionTable::encrypt` returns `rekey_wanted = we_initiated && (age ≥ 120 s ∨ first + n ≥ REKEY_AFTER_MESSAGES)`; the worker raises `rekey_on_send` after a successful encrypt (`worker.cpp` `encrypt_and_queue`). Control's own keepalives go through the same `encrypt` but **ignore** `rekey_wanted`. |
| Where "rekey wanted" is raised, receive side | `SessionTable::commit` returns `rekey_wanted = we_initiated && age ≥ 165 s`, on every packet; the worker raises `rekey_on_receive`. No once-per-session latch: the `handshake_wanted` flag deduplicates until control clears it (on `established` or give-up). |
| Handshake thread → control | `HandshakeResult` SPSC ring, never dropped (the thread blocks while full): `initiation_sent`, `initiation_failed`, `responded`, `established` (with `needs_confirmation`), `cookie_reply_sent`, `cookie_stored`, `dropped`. No epoch. |
| Control → handshake thread | `HandshakeRequest` SPSC ring: `initiate` (deduplicated by `PeerActivity::initiation_requested`), `zero_keys`. Drained before each job and between jobs. |
| Per-packet facts | `PeerActivity` ticks `last_rx`, `last_data_rx`, `last_tx`, `last_data_tx`, relaxed store-on-change by workers. Control also stores `last_tx` when it sends a keepalive. Handshake messages, sent or received, touch none of them. |

## The inventory

| # | Behaviour today | Where | Feature 3 | Note |
|---|---|---|---|---|
| 1 | At start, a peer with an endpoint **and** a persistent keepalive begins a handshake (WireGuard does the same when the interface comes up) | `InterimLifecycle::start` | **replaced, conflicts with §8.3** | §8.3 starts an `OnDemand` peer in `Idle`. Persistent keepalive (§4.4) needs a usable key, so such a peer would never connect until it has traffic. See "Points for the owner" 1. |
| 2 | A `handshake_wanted` event starts an attempt unless one is running; no 5 s rate limit at control (the handshake thread's `create_initiation` has none either) | `on_handshake_wanted`, `begin_attempt` | replaced | §4.5 Init: rate-limited to one initiation per 5 s. A rekey request right after a completed handshake is therefore sent at once today and deferred by Feature 3. |
| 3 | Retry 5 s + jitter after each `initiation_sent` or `initiation_failed` | `arm_retry` | replaced | §4.5 Retry. Jitter today is xorshift64 seeded once from the system RNG, uniform [0, 333] ms inclusive. §5 requires `SystemRandom` draws. |
| 4 | Give up when 90 s (REKEY_ATTEMPT_TIME) passed since the attempt began: clear `handshake_wanted`, purge staged packets (generation bump + doorbells), log | `on_retry` | replaced | Time-based today, count-based in §4.5 (see decision 0031 on the count). The 540 s zeroing is **not** armed at give-up, unlike WireGuard. |
| 5 | A retry with no endpoint: `initiation_failed`, retried on the same schedule until give-up | `handshake_thread initiate`, `on_handshake_result` | replaced | §4.5: `HandshakeFailed(no_endpoint)` → purge, `Idle`. Workers never stage without an endpoint (`no_endpoint` counter), so no interop test depends on it. |
| 6 | `cookie_stored`: nothing; the armed retry timer resends with the cookie | `on_handshake_result` | kept | The retry schedule continues (§4.5 has no row; it is not an input). |
| 7 | `established` (initiator): cancel retry, clear `handshake_wanted`, restart the 540 s zero timer, start the check timer, and send a confirmation keepalive if `needs_confirmation` | `on_handshake_result` | replaced (same effect) | Feature 1 sets `needs_confirmation = true` for every initiator completion, so today the keepalive is **always** sent: A6 is already the behaviour. It is addressed to the **stored** endpoint, not the response's source; §4.5 `SendKeepalive{to = src}` changes that. |
| 8 | `responded`: restart the 540 s zero timer, start the check timer | `on_handshake_result` | replaced | §4.5 `ResponderComplete`: `last_derived = now`; `SetWake(RX)`. |
| 9 | `promoted` (responder keypair confirmed by the first data): restart the 540 s zero timer again | `on_promoted` | replaced (same effect) | WireGuard does **not** restart its zeroing timer on confirmation. §4.5 does (Complete sets `last_derived`). Keys live at most 540 s after the confirming packet instead of after the derivation; harmless, recorded. |
| 10 | 540 s after the last install: `zero_keys` to the handshake thread, which calls `SessionTable::retire_all` (slots only); the check timer stops | `on_zero` | replaced | `retire_all` does **not** wipe a pending handshake's state; only the next `create_initiation` does. §6.4's `ZeroKeys` destroys it. Staged packets are not purged today; §4.5 purges. |
| 11 | Check timer, armed while keys exist, at the earliest rule deadline and at most 1 s ahead | `check` | replaced | §6: one timer per peer at the exact earliest deadline, plus wake bits for edges only workers see. |
| 12 | Passive keepalive: data received after the last send of any kind; keepalive 10 s after the first such receive seen by the check | `check` | replaced | Same rule as §4.4. Today's start is up to 1 s late (sampled); §6.2's wake bit removes the sampling. |
| 13 | Persistent keepalive: nothing sent (data or keepalive) for K s | `check` | replaced (same rule) | Outbound only already (A4). Handshake messages sent do not reset it today; in WireGuard they do (decision 0031 (b)); §4.4 includes `last_init`. |
| 14 | Stale rule: data sent after the last receive; after 15 s with nothing received, a non-retry handshake | `check` | replaced | Today: no jitter, measured from the latest data send seen by the 1 s sample rather than the first one, and a received **handshake** does not count as a receive. §4.4 fixes all three (`tx_first_since_rx`, `stale_jitter`, `last_hs_seen`). |
| 15 | Key expiry (180 s), message limits, nonces | data path, `SessionTable` | **kept**, unchanged | Principle 2. |
| 16 | Endpoint updates: only the owner worker, only on a new highest counter (`endpoint_candidate`) | `worker.cpp roam` | kept; handshake updates added | Handshake messages never move the endpoint today (decision 0032, C3). |
| 17 | Staged packets: per worker, per peer FIFO of 64, retried on the doorbell; purged by `drop_staged_generation` bumps | `worker.cpp` | replaced (same mechanism) | §6.5 renames the field to `staged_gen`; a worker that sees a newer generation drops older stamps. Same design. |
| 18 | `established` rings every worker (staged retry); `promoted` rings the other workers | handshake thread, worker | kept | §4.5 `RingDoorbells` in Complete. |
| 19 | Time jumps: the wheel can report one (`TimerWheel(now, on_jump, ctx)`), but control constructs it without a callback, so nothing happens | `control.cpp` | moved to M3 | §8.1. |
| 20 | Intent, disabled peers, epochs, cancellation | none | new | §3, §6.4, §10. |

## What the Feature 2 interop tests depend on

The netns tests configure the engine without `PersistentKeepalive` and
start every exchange with a staged packet or a stock-side initiation.
They rely on rows 2, 3, 7, 8, 9, 10, 14, 15, 16 and 18. Every one of these keeps its observable effect in
§4.5, except:

- **the 5 s rate limit (row 2):** it can delay a rekey that follows a
  handshake by up to 5 s;
- **the retry count (row 4):** see decision 0031.

Neither changes a pass condition of an existing test. The rekey runs
rekey at 120 s, long after the previous handshake.

## Points for the owner

1. **Startup with a persistent keepalive (row 1).** WireGuard initiates at
   once for a peer with an endpoint and a persistent keepalive. So does
   Feature 2. Under §8.3 an `OnDemand` peer like that stays `Idle`, and
   its keepalive never fires, so the "OnDemand identical to WireGuard"
   line of §9 would not hold. **Proposed:** an `OnDemand` peer with an
   endpoint and K > 0 starts in `Connecting` with Init, spread per §8.2,
   like `AlwaysOn`. Expiry with no demand would then go back to `Idle`,
   as now.
2. **Zeroing after a give-up (rows 4 and 10).** See decision 0031,
   finding 3.

## Owner decisions (2026-12-06)

- **Point 1 accepted:** an on-demand peer with an endpoint and a
  persistent keepalive starts connecting at startup. It is written as the
  "keepalive demand" condition (decision 0031, owner decision 4), which
  also reconnects such a peer after expiry or a give-up, as WireGuard
  does.
- **Point 2 accepted** as decision 0031, owner decision 3.
- **The inventory stands as the reference for M2's replacement.**
