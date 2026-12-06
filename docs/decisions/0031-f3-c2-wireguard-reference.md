# 0031: Feature 3 C2, WireGuard's reference behaviour

**Status:** check, Feature 3 M0, 2026-12-06. Findings 1 and 2 differ from
§4.5 of the Feature 3 document. As C2 requires ("the source wins: stop
and report"), M1 waits for the owner.

## Sources

- **Linux:** `drivers/net/wireguard/{timers.c,send.c,receive.c,messages.h}`
  at tag `v7.2` of torvalds/linux, fetched from git.kernel.org on
  2026-12-06. Host kernel: 7.2.14.
- **wireguard-go:** `device/{timers.go,send.go,receive.go,constants.go}` at
  `v0.0.0-20261024220952-b3bc704ef0ee`, the `tools/xcheck/go.mod` pin
  that the netns tests run. Read from the local module cache.

## Points (a) to (h)

| Point | Linux | wireguard-go | Agrees with the document |
|---|---|---|---|
| (a) A keepalive sent does not start the 15 s stale rule; a keepalive received does not trigger a passive keepalive | `create_data_done`: `wg_timers_data_sent` only if a non-keepalive went out. `consume_data_done`: `wg_timers_data_received` only for `skb->len != 0` | same (`dataSent` only for non-keepalive length; `dataPacketReceived`) | yes |
| (b) Handshake messages, sent and received, count as authenticated traffic | initiation sent and response sent: `any_authenticated_packet_traversal` + `_sent`. Every handshake message consumed (initiation or response): `_received` + `_traversal` | same | yes |
| (c) The 5 s initiation rate limit applies to retransmissions | `send_queued_handshake_initiation(peer, is_retry)` checks `last_sent_handshake` whatever `is_retry` | `SendHandshakeInitiation(isRetry)` the same | yes, but see finding 2 |
| (d) A non-retry initiation resets the attempt counter; retransmission gives up when the counter exceeds 18 | `if (!is_retry) attempts = 0`. Expiry: `if (attempts > MAX_TIMER_HANDSHAKES) give up; else ++attempts, retransmit`, with `MAX_TIMER_HANDSHAKES = 90 / 5 = 18` | identical (`> MaxTimerHandshakes`) | the text of (d) yes; **§4.5's guards no**, finding 1 |
| (e) Jitter uniform in [0, 333 ms) | `get_random_u32_below(HZ / 3)` jiffies: [0, 333) ms at HZ = 1000, in 4 ms steps at HZ = 250 | `fastrandn(334)` ms: integers 0 to 333 inclusive | yes, to within 1 ms; finding 4 |
| (f) Send-side rekey: `counter > REKEY_AFTER_MESSAGES ∨ (initiator ∧ age > REKEY_AFTER_TIME)` | `keep_key_fresh` (send.c), run after every data or keepalive send | `keepKeyFreshSending`, the same expression | yes; **Feature 1 groups it differently**, finding 5 |
| (g) The endpoint is updated from initiations and responses as well as data | `wg_socket_set_peer_endpoint_from_skb` after a successful `consume_initiation` and `consume_response` | `SetEndpointFromPacket` in both cases | yes; Feature 2 does not (decision 0032, C3) |
| (h) A key-confirmation keepalive after consuming a response | `wg_packet_send_keepalive`: if nothing is staged, queue a keepalive; then send what is staged | `SendKeepalive` the same | yes; WireGuard sends it only when nothing is staged, as §9 says |

Other facts that §4 relies on:

- **540 s zeroing.** Both implementations restart it on every session
  derivation: response sent, and response consumed. They do not restart
  it on confirmation by the first data packet.
- **Receive-side rekey.** Both use `initiator ∧ age > 165 s`, once per
  session, through `sent_lastminute_handshake`, which
  `handshake_complete` resets. This matches §4.5's `lastminute_sent`.
- **Endpoint from data.** Both update it from every authenticated data
  packet that passes the replay check. That includes packets reordered
  within the window. wireguard-go uses the last valid packet of a batch.
  This matches §9's first row.

## Findings

1. **The retry budget is 19 retransmissions, not 18.**
   - **What WireGuard does.** The attempt counter is checked before it is
     incremented: `attempts > 18` gives up, otherwise `++attempts` and
     retransmit. A full failed attempt is therefore the first initiation
     plus 19 retransmissions, 20 initiations in all. Linux's give-up
     message prints `MAX_TIMER_HANDSHAKES + 2` = 20. That is about
     20 × 5.17 s ≈ 103 s of trying.
   - **What §4.5 does.** It retries while `attempts < 18` and gives up at
     `attempts ≥ 18`, after 18 retransmissions (19 initiations). §5 says
     the same ("18 retransmissions").
   - **The conflict.** "`OnDemand` everything else: identical" (§9) and
     the conformance traces (§11.1) would fail by one initiation.
   - **Proposed:** keep MAX_RETRIES = 18 and change the guards to
     WireGuard's: retry while `attempts ≤ 18`, give up when `attempts > 18`
     (19 retransmissions), in both `Connecting` and `Rekeying`. Change §5's
     sentence to match.
   - **A7 is unaffected.** It counts unanswered attempts during a rekey
     and flags at `attempts` = 2.
2. **The 5 s rate limit also counts handshake responses we sent.**
   - **What WireGuard does.** Both implementations stamp
     `last_sent_handshake` when they send a response, not only an
     initiation. An initiation within 5 s of answering the peer's own
     initiation is suppressed.
   - **What §4.5 does.** Its Init and Retry rate-limit on `last_init`
     only, and P2 likewise counts only `RequestInitiation`.
   - **The difference.** With simultaneous initiations, WireGuard sends
     its own initiation only if it has not just answered one. Styx would
     send both.
   - **Is it wire-visible?** Neither side rejects the extra initiation,
     so it is not a wire break. But it is a behaviour difference that §9
     does not list.
   - **Proposed:** on `ResponderComplete` also set `last_init = now`, so a
     sent response stamps the rate limit as in WireGuard. P2 then reads
     "two handshake messages we send", whether initiations or responses.
     The alternative is to keep §4.5 as written and add a row to the §9
     table.
3. **WireGuard arms the 540 s zeroing at give-up; §4.4 can miss it.**
   - **What WireGuard does.** When retransmission gives up, it arms
     `zero_key_material` if it is not already pending: "destroying any
     residue that might be left of a partial exchange", meaning the
     pending handshake's ephemeral and chaining state.
   - **What §4.4 does.** "zeroing due" is measured from `last_derived`. A
     peer that never completed a handshake has none (it is "never"), so
     its pending handshake state would never be zeroed. Feature 2 has the
     same gap: decision 0030, row 10.
   - **Proposed:** add a `last_attempt_end` time (or reuse `last_init`).
     "Zeroing due" becomes `now ≥ max(last_derived, last_init) + 540 s`,
     while any slot **or pending handshake state** exists. This covers the
     residue in every phase, and P6 extends to "540 s after the last
     derivation or initiation".
4. **Jitter range.** wireguard-go can draw 333 ms (`fastrandn(334)`).
   Linux draws below 333 ms. §2's [0, 333 ms) is within 1 ms of both, and
   the conformance traces compare within jitter bounds. No change.
5. **Feature 1's send-side rekey test differs from WireGuard's.**
   - **What Feature 1 does.** `SessionTable::encrypt` computes
     `we_initiated && (age ≥ 120 s || counter + n ≥ REKEY_AFTER_MESSAGES)`.
   - **The difference.** The message-count rekey is gated on being the
     initiator, which WireGuard does not do. And both comparisons use `≥`
     where WireGuard uses `>`.
   - **What C2(f) says.** Align with WireGuard and record it. That is a
     change to Feature 1 code: `rekey_wanted` in `sessions.cpp:310`.
   - **Proposed:** make it
     `counter + n > REKEY_AFTER_MESSAGES || (we_initiated && age > 120 s)`
     in M1. Add a unit test for the responder hitting the message limit.
     Any existing Feature 1 test that pins the `≥` boundary will need its
     expectation moved by one, not weakened. I would list each one in the
     M1 decision.
   - The receive-side test (`≥ 165 s`) gets the same `>`.
