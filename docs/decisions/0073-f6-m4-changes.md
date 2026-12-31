# 0073: Feature 6 M4, path changes

**Status:** built 2026-12-31 on feature-06-path-mtu. Owner review pending
(written overnight).

## What M4 adds

The automaton has had verify and raise since M1 (0070). M4 connects the
restarts to their sources and tests them in namespaces.

| §6 restart source | Where it comes from |
|---|---|
| Endpoint change (roaming), including a change of address family | the worker's `endpoint_changed` event (M3) |
| A change of HIGH: route, device MTU or TUN MTU | the once-a-second route check (M2, M3) |
| Resume | the timer wheel's `TimeJump`, which reports more than 5 s between two loop passes. Control now passes `on_jump`, which restarts every configured peer's path. |
| Network change | no engine source yet, see below |

- A `ptb-sent n=N` event line comes from the once-a-second counter poll,
  for the first 20 changes. The tests use it to order PTBs against the
  phase lines.
- Testhooks: `--test-pmtu-raise S` sets §6's raise interval to S seconds
  (`pmtu::State::raise_every`, default 600 s).

## Correction to 0071: a first search is "probing"

0071 made a `Search` with a confirmed size publish that size as settled.
In a first search, that size is only the lower bound found so far: after
`HIGH` fails and `LOW` succeeds, E is 1280 until the bisection ends. The
roam test (§9 test 5, "no PTB before settling") caught PTBs being sent for
1280 about 5 s before the search settled at 1336. Linux keeps a learned
MTU for 10 minutes, so every sender would have stayed at 1280; §4 avoids
PTBs while probing for exactly this reason. Now:
- a first search publishes its lower bound with the probing flag: TCP is
  re-cut to it, and there is no PTB;
- a raise search, entered from `Settled`, keeps the settled size as
  settled, as 0070 rule 5 always said. `pmtu::State::raising` marks it.
The model (`model.py`) changed the same way, and the C++/Python
differential still agrees. New unit checks:
`PmtuAutomaton.FirstSearchIsProbingUntilSettled`, and in
`RaiseFindsAGrownPath`, no probing flag after the raise.

## Also changed in M4

- Probing now starts on the lifecycle's Up transition, through a default
  no-op `DriverIo::on_transition` hook. M3 started it at every
  `established`, and a rekey also logs `established`, so a Stock peer
  would have had 3 more hellos every 2 minutes.

## Found on the way (Feature 3, for the owner)

The lifecycle automaton handles `time_jump` and `path_changed` (Feature 3
§8.1, unit tested). The engine driver never feeds them:
- the wheel had no `on_jump` until this change, which uses it for paths
  only;
- `LifecycleDriver::kick` has no caller.
So suspend/resume and network-change handling in Feature 3 exist only in
the pure automaton. Feeding the lifecycle from the same `on_jump` is one
line, but it changes Feature 3's behaviour, so it is left for review.
**Fixed later, in 0075:** the driver now fans both inputs out.
Network-change detection (a route or address netlink subscription) has no
source in the engine yet; Feature 7 owns routes and addresses.

## Tests

- **Unit:** `PathDriverTest.VerifyFindsAShrinkAndRaiseFindsGrowth`. The
  path drops from 1420 to 1340: one blackhole, then a new search settles
  within 8 bytes. It grows back, and the next raise (10 s) finds 1420.
- **netns:**
  - `NetnsMtu.w2.shrink-{4,6}` (test 3): the path drops from 1500 to 1400
    under a 55 s TCP transfer. Probing restarts within 40 s (the verify
    runs every 30 s and needs 3 losses), E settles within 8 bytes and the
    transfer completes with the right hash. Then the path grows back and
    a raise finds the TUN MTU within 40 s (testhooks raise, 10 s).
  - `NetnsMtu.w2.roam` (test 5): B moves from a 1500 path to a 1400 path
    (a second router link for its second address) under a TCP transfer.
    The transfer completes, A settles at 1340, and no PTB comes before A
    settles (to the second, from the `ptb-sent` line).
