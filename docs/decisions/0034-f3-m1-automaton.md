# 0034: Feature 3 M1: the automaton, what the traces found, open questions

**Status:** M1. Part A records how the code reads the parts of §4 the
document left open; they are now written into §4.5 and §4.7. Parts B and C
were accepted by the owner on 2026-12-06 (Part D) and are in the document.

## Context

`styx::lifecycle` implements §4: `step()`, the §4.4 conditions, the retry and
backoff schedule. Sixty-three table tests cover each row of §4.5 and each
guard's false branch. A randomized-trace harness (`tests/lifecycle/sim.hpp`)
plays the workers, the handshake thread and the remote peer, and checks P1
to P10 after every step. The release preset runs the spec's 10^6 traces of
up to 2,000 inputs (228 s on mains); every other run does 2,000.

## A. Interpretations (within the document's latitude)

1. **Init resets the budget.** A non-retry initiation sets `attempts = 0` and
   `backoff_k = 0` even when the 5 s limit holds it back, as WireGuard's
   non-retry path does. Held back, it arms `next_retry = last_init + 5 s +
   jitter`. A retry held back the same way re-arms without counting.
2. **Backoff past the budget (always-on).** At `attempts > 18`: `backoff_k =
   1`, `next_retry = now + 10 s (+ up to 25 %)`, nothing sent. Each backoff
   deadline sends one retry and steps `k` to at most 3. Initiations then
   go out 10, 20, 30, 30 … s apart.
3. **Completions in any enabled phase.** InitiatorComplete and NextPromoted
   move to Established from Idle, Connecting or Rekeying. `Up` only from
   Idle or Connecting. ResponderComplete in Established applies Responded and
   stays Established (a peer-initiated rekey; §4.5 has no row for it).
4. **Keepalives in Rekeying.** Passive and persistent keepalives also run in
   Rekeying; the send-side age check after a keepalive runs only in
   Established, with Feature 1's aligned rule (`we_initiated` and age
   `> 120 s`).
5. **What counts as sent / heard.** "Sent" is the latest of `tx_data`,
   `last_ka_sent` and `last_init` (which a sent response also sets, 0031).
   "Heard" is the later of `rx_any` and `last_hs_seen`; both completions set
   `last_hs_seen`. The probe counts from the later of "heard" and
   `last_derived`.
6. **No endpoint.** Init with no endpoint counts `no_endpoint` and purges
   staged packets; a row that would enter Connecting goes to Idle (keeps
   P3). `HandshakeFailed(no_endpoint)` with a usable key stays Established
   and stops retrying.
7. **Wake bits.** `State.wake_wanted` tracks the bits asked for; `SetWake` is
   emitted only for missing bits; Activity clears the bit it reports.
8. **Epochs.** The epoch check applies to InitiatorComplete,
   ResponderComplete and HandshakeFailed; a mismatch counts `stale_result`.
9. **Bounded evaluation.** Due conditions are acted on one at a time in
   priority order and re-evaluated; more than 8 rounds is an internal
   invariant failure (`STYX_ASSERT`).
10. **EnablePeer** is an action beside DisablePeer, so the driver publishes
    the enabled flag at the same point in the action order.

## B. Found by the randomized traces: proposed amendments (built)

1. **The probe needs an endpoint.** An always-on peer that holds a key only
   because it answered the remote's handshake, and has no endpoint, found
   the probe due forever: Init refuses, so nothing moved the deadline, and
   the evaluation loop hit its bound. The stale rule already requires an
   endpoint; the probe now does too. Test: `ProbeNeedsAnEndpoint`.
2. **The passive keepalive counts from the first unanswered receive.** The
   §4.4 row arms it at `rx_data + 10 s`, but `rx_data` is the *latest* data
   tick, so steady inbound data keeps pushing the deadline later and P7
   (and §5: "after receiving data, if nothing is sent within 10 s, send a
   keepalive") fails. WireGuard arms its timer on the first receive and
   cancels it on any send. Built:
   - `State.ka_from` remembers the first `rx_data` observed after the last
     send (WAKE_RX makes that observation exact), and the condition is
     `now ≥ ka_from + 10 s`;
   - while it is armed the automaton also asks for WAKE_TX, so a send that
     answers the data disarms it within a tick;
   - a receive in the same tick as a send counts as unanswered (`rx_data ≥
     sent`): ticks cannot order them, and the cost is at most one extra
     keepalive where the other choice can send nothing.
   Tests: `PassiveKeepaliveCountsFromTheFirstUnansweredData`,
   `ASendDisarmsThePassiveKeepalive`. No new worker field.

## C. Conflicts in the document's wording: owner decision needed

1. **P4 versus two reachable transitions.** P4 says `Down` exactly on
   Established/Rekeying → Connecting and `Up` exactly on Connecting →
   Established. Two transitions the table allows fall outside it:
   - the expiry-with-demand row emits `Down` and runs Init, and with no
     endpoint Init cannot enter Connecting, so the peer goes to Idle;
   - a response that arrives after an on-demand give-up moves Idle →
     Established.
   Built: `Down` in the first case (the tunnel did go down; staying silent
   would be a silent failure) and `Up` in the second (it pairs the earlier
   `Down`). **Proposal:** reword P4 as "`Down` exactly when a usable key is
   lost while there is demand for one; `Up` exactly on entering Established
   from Idle or Connecting".
2. **P9 versus owner decision 2.** A response we send counts toward our 5 s
   limit (0031). A remote that keeps initiating at less than 5 s intervals
   therefore holds our own initiation back indefinitely: WireGuard does the
   same, and a handshake is in progress throughout, but P9 says "an
   initiation is requested within 30 s plus jitter". Built: the checker
   counts a sent response as a handshake attempt. **Proposal:** reword P9 as
   "an initiation is requested, or a response sent, within …".
3. **P10 versus lazily read activity.** Control reads the workers' ticks only
   when it evaluates, so an early `Deadline` may see newer observations and
   move the deadline later. Built: the checker requires that an early
   deadline produce no actions and never pull the deadline earlier (that
   would be a missed wake), and that a second delivery at the same instant
   change nothing. **Proposal:** reword P10 to say so.
4. **Zeroing for an always-on peer that keeps retrying (the accepted rule
   from 0031 has a gap).** The rule zeroes at `max(last_derived, last_init)
   + 540 s`. An always-on peer that went dark keeps initiating, so
   `last_init` stays fresh and its expired session keys are never zeroed.
   WireGuard zeroes keys 540 s after the last derivation regardless of
   retries. Built: the accepted rule as written; the test
   `AnAlwaysOnPeerThatNeverCompletesIsNotZeroedWhileRetrying` pins it.
   **Proposal:** two clocks: zero the slots when `now ≥ last_derived +
   540 s`, and zero pending handshake state when `now ≥ last_init +
   540 s`. A never-completing peer is still covered (owner decision 3), and
   expired keys no longer outlive 540 s because of retries.

## D. Owner decisions (2026-12-06)

All four of part C accepted as proposed:

1. **P4** reworded: `Down` exactly when a usable key is lost while there is
   demand for one; `Up` exactly on entering Established from Idle or
   Connecting.
2. **P9** counts a sent response.
3. **P10** as worded in C3.
4. **Zeroing on two clocks.** Slots at `last_derived + 540 s`, pending
   initiation state at `last_init + 540 s`, with a table test for an
   always-on peer that keeps retrying past 540 s
   (`AnAlwaysOnPeerThatKeepsRetryingHasItsKeysZeroedAt540Seconds`).

How the two clocks are built:

- `residue` splits into `slots_residue` (set by Complete and Responded) and
  `pending_residue` (set by every initiation sent). `ZeroKeys` carries
  `slots` or `pending`; the handshake command ring gets `ZeroSlots` and
  `ZeroPending` (§6.4).
- **Expiry now comes before zeroing** in the priority order. A deadline
  delivered late (after a suspend) can find both due; with expiry first
  the peer has left the keyed phases before any zeroing runs. Slot zeroing
  is not armed at all in a keyed phase: a usable key was derived less than
  180 s ago, so it cannot be due there.
- **Settle.** The randomized traces showed that a peer in Connecting
  without retries is waiting only for its responder keypair to be
  confirmed. Once that is zeroed it waited for nothing and had no deadline
  (P3). After either zeroing, such a peer goes to Idle (purging staged
  packets), and an always-on peer with an endpoint starts again with Init.
  A peer that is retrying goes on. Test:
  `AnUnconfirmedResponseGoesIdleAfter540Seconds`.

The document also gains §4.7, the exact evaluation order (action order,
the four points where jitter is drawn, the evaluation loop), so that the
Python reference model can be written from the document alone and match
the C++ action for action.

## Not done yet in M1

See the M1 sections below as they are added.
