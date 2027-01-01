# 0075: Feature 6 follow-ups: resume, settle time, the sweep race

**Status:** built 2026-12-31 while the laptop was in use. Only light work
was done: few build jobs and short netns runs. No timing.

## 1. Resume and path change reach the lifecycle (Feature 3 §8.1)

**What happened before** (F3 to F5 on `main`, and F6 up to 0073): the
automaton handled `TimeJump` and `PathChanged`, but nothing fed them in.
The timer wheel had no jump callback before F6, and `kick` had no caller.
After a resume, the lifecycle only ran the timers that had expired. So:
- an idle peer with a usable key got no keepalive. If its NAT mapping or
  our address changed, nothing reached it until our next data packet;
- an always-on peer that had gone stale did not re-handshake until its
  own retry or rekey deadline;
- keys older than 180 s expired as usual, and the next packet started a
  handshake (1 round trip). Data a user sends after a resume therefore
  recovers in at most 1 RTT. What was missing is the unprompted keepalive
  and the early re-handshake.

New netns test `NetnsLifecycle.w2.kernel.resume`. It stops the engine for
7 s with SIGSTOP; the BOOTTIME clock moves on, as in a suspend. It then
expects a keepalive at B within 1 s.
- Before the fix: it failed ("no keepalive within 1 s of resuming"). The
  engine logged `time-jump` and sent nothing.
- After: the keepalive arrives within 20 ms. 3 of 3 runs pass.

**Change:**
- The wheel's jump calls `LifecycleDriver::fan_out`. It evaluates
  `time_jump` for 256 enabled peers at once, and the next 256 on each
  following wheel tick (§8.2's batches).
- A path change goes through the same fan-out. Feature 7 will raise it
  from netlink. For now only a testhook raises it: with
  `--test-path-change-on-hup`, SIGHUP does. The same test checks it (a
  keepalive within 20 ms).
- **Not built:** §8.2's spreading of the initiations a fan-out causes over
  max(0.5 s, n / 1000 s). With at most 256 peers needing one, they all go
  in the first batch. For more peers the handshake thread's queue limit
  applies.

**Found with it:** the liveness check (Feature 2 §8.3) took the time
since its previous sample at face value. After a suspend of more than
5 s, a worker with pending work that had not yet run could make the
engine abort. `LivenessMonitor::restart()` now runs at a jump, so the next
sample only records. Test: `LivenessTest.RestartIgnoresTheGap`.

## 2. Time to settle (§11)

Rule 2 of 0070 polled for the first data once a second, so a clean path
settled about 1 s after the session came up. The poll interval now equals
the time spent waiting so far, kept between 10 ms and 1 s. It is still
pure and control-only, and the model changed the same way; the
differential agrees.
- netns, clean 1500 path: `established` to `settled` takes 13 ms, which
  is 10 ms plus two round trips.
- Test: `PathDriverTest.DataSoonAfterConnectSettlesSoon` (data 3 ms after
  connect). It failed with the 1 s poll.
- Why not an event at the first data packet: it would need a third wake
  bit, set on the worker's per-packet path, and would change Feature 3's
  wake protocol. The poll costs at most 7 extra checks per peer while it
  waits.

## 3. The intermittent sweep correction in the roam test (0072)

The cause is a race in Feature 3's sweep, not in Feature 6.
- A worker stores an activity tick, then takes the wake bit and raises
  its event (`touch_activity`).
- A sweep that ran between those two steps saw the new tick with the bit
  still set. It treated the edge as missed, which asserts in debug
  builds.
- Bulk traffic both ways, as in the roam test, makes the window likely.

`LifecycleDriver.SweepLeavesAnEdgeOnItsWay` reproduces it every time
(abort before the fix). The sweep now remembers the ticks of each peer's
last evaluation. It skips a peer whose wanted tick has moved since,
because that edge's event is on its way. The roam test passed 3 of 3
afterwards.

**A second window (found 2027-01-01 on PR #3).** A worker's data send
stores `tx_first_since_rx`, then `tx_data`. A sweep that read `tx_data`
between the two saw the new `tx_first_since_rx` with the old `tx_data`.
The stale rule then looked due 15 s out, earlier than the armed timer,
and the sweep counted a correction. This needs data in, data out, then an
empty packet in (a keepalive or a path probe), so neither the stale rule
nor the passive keepalive is armed. The path MTU tests do exactly that.
- In CI the responder's engine asserted. Its peer then sent initiations
  for 100 s with no answer, and the test hit ctest's 120 s timeout
  (`NetnsMtu.w1.path-1400-4` and `path-1500-6`, runs 53186478682 and
  53186474246).
- The watchdog dump showed the assert in `styxB.log`.

`WakeSeen` now carries `tx_first_since_rx`, read after `tx_data`. The
sweep treats a moved `tx_first_since_rx` like a moved tick.
`LifecycleDriver.SweepLeavesAHalfStoredSendAlone` asserts without the fix.

**In a release build** the assertion is compiled out. The sweep logs
`warning what=lifecycle_sweep_correction`, counts it, and evaluates the
peer with a deadline input. Nothing is due, so the evaluation only arms
the stale timer at the time the send's own event would arm it a moment
later. There is no extra handshake, no keepalive and no change of phase.
The one visible effect is the counter: `lifecycle-summary` reports
`lifecycle_sweep_corrections=1`, which the netns tests fail on in every
build (run.sh).

**A skipped peer is always picked up later.** The sweep skips a peer in
three cases:
- a wanted bit a worker took: its event is queued. If the queue was
  full, the worker gives the bit back, so the next sweep no longer skips.
- a handshake request flag: cleared when its event is handled, or by the
  worker at once if the queue was full.
- a moved tick (this section): the event may have been dropped, with the
  bit given back and no later tick change to retry it. The first skip
  now remembers the ticks. A sweep that finds the same ticks at the
  peer's next visit (a second later) evaluates it, as a correction.
  `LifecycleDriver.SweepCorrectsAnEdgeWhoseEventWasDropped` checks this.

**Every multi-step write the sweep reads** (in `observe`):

| Write | Writer | Status |
|---|---|---|
| `last_rx`, then `last_data_rx` | worker, on receive | Safe. Both are covered by `wake_rx`. When `wake_rx` is not wanted, a receive only moves deadlines later: the stale rule disarms, the probe moves out, and the passive keepalive keeps its first receive. |
| `tx_first_since_rx`, then `last_data_tx` | worker, on send | Fixed above. |
| `last_tx` (any send, including control's keepalives and probes) | worker, control | Safe: the lifecycle does not read it. |
| endpoint store, then `endpoint_changed` (which the lifecycle ignores) | worker, on roam | Safe. Only presence is read, and roaming follows a receive that already moved `last_rx`. That receive disarms the stale rule. It arms the probe no earlier than the passive keepalive, which is armed whenever `wake_rx` is not wanted. |
| current keypair (promotion), then `promoted` | worker | Safe. Before the event the responder is Connecting, where a usable key arms nothing new. In a keyed phase the newer key only moves expiry later. |
| keypair from the handshake thread, then its result | handshake thread | Safe, for the same reason. |
| send counter past REJECT_AFTER_MESSAGES | worker | Not reachable: a rekey is requested at REKEY_AFTER_MESSAGES, far below it. |
| `handshake_wanted`, wake bits | worker | The skips above. |

## 4. CF-4 send at W = 1 (0074)

The path word is now read with the per-wakeup endpoint cache, not once
per super-packet. Measured 2026-12-31 on an idle laptop on mains, F5
(8bce4fa), the F6 tip (ad4c946) and the tip with this change, alternating.
CF-4 median of 7 runs, cycles per packet, send / receive:

| W | F5 | F6 tip | F6 + cache |
|---|---|---|---|
| 1 | 74.6 / 123.7 | 77.8 / 116.3 | 74.5 / 119.4 |
| 2 | 113.1 / 167.5 | 113.4 / 169.0 | 111.9 / 168.2 |
| 4 | 128.4 / 184.5 | 126.1 / 184.1 | 126.4 / 183.6 |

Send at W = 1 is back within 2 of F5, so the change landed (7523a06).
Speed (5 runs each way) and syscalls per packet are the same for all
three. The W = 4 caps (115 / 175) are still missed by every build (0074).
