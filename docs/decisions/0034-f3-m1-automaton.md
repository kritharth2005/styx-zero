# 0034: Feature 3 M1: the automaton, what the traces found, open questions

**Status:** M1. Part A records how the code reads the parts of §4 the
document left open; they are now written into §4.5 and §4.7. Parts B and C
were accepted by the owner on 2026-12-06 (Part D) and are in the document.

## Context

`styx::lifecycle` implements §4: `step()`, the §4.4 conditions, the retry and
backoff schedule. Sixty-three table tests cover each row of §4.5 and each
guard's false branch. A randomized-trace harness (`tests/lifecycle/sim.hpp`)
plays the workers, the handshake thread and the remote peer, and checks P1
to P10 after every step. The spec's 10^6 traces of up to 2,000 inputs run
under the label `slow` (Part E); the release preset runs 10^5, every other
run 2,000.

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

## E. M1 results (2026-12-06)

Measured on an i7-12700H, P-core 2, mains power, GCC 16.2.1, release
preset (`-O3`), governor powersave with turbo on.

| §11.1 item | Where | Result |
|---|---|---|
| Table tests | `tests/lifecycle/table_test.cpp` | 67 tests: every §4.5 row and guard branch (64 at M1, the on-demand and always-on settle test of 20f13b8, and the two E2 boundary tests) |
| WireGuard conformance traces | `conformance_test.cpp` | 15 traces, one per C2 behaviour (point (g) is roaming, M4) |
| Reference model, differential | `tools/lifecycle-model/`, ctest `LifecycleDifferential` | 300 traces, 1,183,165 steps, identical actions and deadlines; a one-character change on either side is caught |
| A peer that never completes; an always-on peer retrying past 540 s | table tests | pass |
| Randomized traces | `property_test.cpp` | 10^6 traces (label `slow`); 10^5 in the release preset; 2,000 elsewhere. Times in Part E |
| Bounded explorer | `explorer_test.cpp` | depth 40 (label `slow`): 4,962,929 states, about 93 million checked steps; depth 30 in the release preset; depth 12 elsewhere. Times in Part E |
| `step()` fuzz target | `fuzz/lifecycle_fuzz.cpp` | 200,000-input smoke run in the fuzz preset |
| §9 table | decision 0035 | |
| `step()` benchmark | `styx_bench`, `lifecycle/step-*` | 27.4 ns [27.3, 27.7], 86 cycles, over 784,008 recorded steps (state copy included); 20.6 ns, 71 cycles, for a quiet deadline in Established; 0 allocations. Target < 200 ns |

**The explorer's visited set.** Keyed on exact times (relative to now) it
merged almost nothing: 0.7 million states at depth 8, 10 million at depth
10, and growing about 4× per level with times bucketed field by field. It
is keyed instead on what the automaton will do next: for each §4.4
condition, the time until it is due, bucketed at the thresholds the rules
use (a tick, 1, 5, 5.333, 10, 15, 15.333, 25, 30, 37.5, 120, 165, 180 and
540 s), plus the key's age, the slack on the P2, P7 and P9 monitors, and
the flags and counters (`Sim::fingerprint`). With that key the
no-endpoint configurations are exhausted by depth 16 and the others add
at most 141,036 states in any one level, falling to under 60,000 by
depth 40.

**The explorer is sound but not complete.** Every state it reaches is a
concrete state produced by real inputs, and P1 to P10 are checked on it
in full, so any violation it reports is real. But two concrete states
with the same key are treated as one: only the first is expanded, and
whatever the second alone could lead to is never visited. The bucketed
key therefore does not prove that no reachable state within depth 40
violates a property; it only searches a large, systematically chosen part
of them. The randomized traces, the fuzzer and the differential test
cover the same properties by other routes. With the same-tick keepalive
bug put back, the explorer reports P7 at depth 4, the fuzzer within 2
million inputs, and the randomized traces within the first 200 seeds.

## E. Where the full runs go, and what they cost (owner request, 2026-12-07)

The 10^6 traces and the depth-40 explorer carry the label `slow`, which
every test preset leaves out. They run by hand
(`ctest --test-dir build/release -L '^slow$'`) and in the fuzz CI job's
slow step (`ctest --preset fuzz-slow`, ASan and UBSan, Clang 19). The
release preset runs shorter versions of the same tests.

Measured on the i7-12700H on mains power. Release: GCC 16 on the host.
Fuzz: Clang 19 in the `styx-ci` container (`tools/ci/run-local.sh fuzz`).

| Test | Preset | Time |
|---|---|---|
| `LifecycleProperties.Traces100k` (10^5 traces) | release | 23 s |
| `LifecycleExplorer.Depth30` | release | 10 s |
| `LifecycleProperties.MillionTraces` (10^6 traces) | release, by hand | 233 s |
| `LifecycleExplorer.Depth40` | release, by hand | 14 s |
| `LifecycleProperties.MillionTraces` | fuzz-slow (ASan, UBSan) | 2,450 s |
| `LifecycleExplorer.Depth40` | fuzz-slow (ASan, UBSan) | 117 s |

The release preset gains 33 s, against the 4 minutes the full runs cost
there before. The fuzz job's slow step grows from 10 minutes (the config
parser campaign) to about 53, almost all of it the 10^6 traces under ASan
(10.5 times their release time). The job has no `timeout-minutes`, so
GitHub's 360-minute default applies. On a 2-vCPU runner the step may take
longer than it does here. If 53 minutes per push is too much, the 10^6
traces could move to a scheduled job; that is the owner's call.

**The split (owner decision, 2026-12-07).** 53 minutes per push was too
much. Under the fuzz preset (ASan and UBSan) the runs now go:

| Where | Preset, label | Runs | Time |
|---|---|---|---|
| Every push, the fuzz job's slow step (`ci.yml`) | `fuzz-slow`, label `slow` | `LifecycleProperties.Traces100k` (10^5 traces), `LifecycleExplorer.Depth40` | about 4 min (estimated: a tenth of the 10^6 time) and 117 s |
| Nightly at 03:17 UTC, and by hand (`nightly.yml`, job `fuzz-nightly`) | `fuzz-nightly`, label `nightly` | `LifecycleProperties.MillionTraces` (10^6 traces) | 2,450 s; `timeout-minutes: 180` |

The fuzz slow step drops back to about 16 minutes. The release preset and
the by-hand release runs are unchanged. The `nightly` label is new; every
test preset but `fuzz-nightly` leaves it out. Locally, the nightly job runs
with `tools/ci/run-local.sh fuzz-nightly`, which is not in the default job
list. A failure there shows up only in the next morning's run, not on the
push that caused it. The 10^5 traces on push check the same properties
on a tenth as many traces; in M1 every seeded bug was found within the
first 200 seeds.

### E2. Stale rekey requests in Established (owner decision, 2026-12-07)

Found by the M2 netns lost-handshake run (kernel WireGuard, W = 4, k = 1).
A worker raised a `rekey_send` request against the old keypair. It
reached control after the new keypair's `InitiatorComplete`, because
control drains handshake results before worker rings. §4.5's
Established row had no guard, and A1 held the Init back to
`last_init + 5 s + jitter`. Styx therefore sent a second, needless
handshake 5.2 s after the rekey had completed. WireGuard drops a
request made within REKEY_TIMEOUT of its last sent initiation.

The owner chose to drop such requests. §4.5 now has the row: in
Established, `HandshakeWanted(rekey_send)` or `HandshakeWanted(rekey_recv)`
with `now < last_init + 5 s` is dropped. It initiates nothing, arms
nothing, and leaves `lastminute_sent` and the retry budget as they were.
The guard covers only these worker requests in Established. Retries in
Connecting and Rekeying, the always-on backoff and probe, key expiry,
the stale rule, keepalives and 540 s zeroing do not pass through it.
The reference model has the same row.

Table tests cover both sides of the boundary:
`EstablishedRekeyRequestUnder5sAfterTheLastInitiationIsDropped` (5 s
less 1 ns) and `EstablishedRekeyRequestAt5sAfterTheLastInitiationRekeys`
(5 s), each for both causes. Two Rekeying tests had requested their
rekey at the instant of the handshake, exactly the case now dropped.
They request it 5 s later, with their assertions unchanged. Reverting
only the model's row fails `LifecycleDifferential`.

