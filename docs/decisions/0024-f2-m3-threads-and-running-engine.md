# 0024: Feature 2 M3, threads, steering and a running engine

**Status:** accepted for M3.
**Date:** 2026-12-04

## Context

M3 delivers §1 (threads), §3 (steering), §6 (worker loop), §7 (peer
object), §8.1 (start path) and §9 (interim parts), with Checks K1
(decision 0022) and K3 (decision 0023). This record lists the choices the
feature document leaves open and the places where the code differs from a
literal reading of it.

## Layout

`src/styx/engine/`:

| File | What |
|---|---|
| `shared.{hpp,cpp}` | ring messages, `PeerTable` (§7), counters and heartbeats, `RouteTable`, tick helpers, index-table sizing |
| `runtime.hpp` | `Runtime`: everything the threads share, built before they start |
| `worker.{hpp,cpp}` | `styx-w<i>` (§6) |
| `handshake_thread.{hpp,cpp}` | `styx-hs` |
| `control.{hpp,cpp}` | the control loop on the main thread (`styx-ctl`) |
| `interim_lifecycle.{hpp,cpp}` | `LifecyclePolicy` and WireGuard's rules (§9.3) |
| `startup.{hpp,cpp}`, `reconcile.hpp` | §8.1 steps 6 to 9 and the reconcile list |

The §11 name `peer.hpp` became `shared.hpp`: the peer table shares that
header with the ring message types, which the same threads use.

## Choices

- **Pools and scratch are built on their worker thread**, before it
  reports on the startup latch. `BufferPool::create` must run on the
  owner thread (its owner check, and NUMA first touch, §5.1). So step 6
  allocates everything else and each worker allocates its own pool. Every
  allocation still happens before READY.
- **The handshake and control threads send through a worker's socket.**
  The handshake thread answers from the socket the message arrived on
  (`HandshakeJob::worker`) and sends initiations from the owner worker's
  socket. The control thread sends keepalives the same way, with its own
  buffer (§1: control sends keepalives itself). `sendto` on a UDP socket
  is safe from any thread. All sockets share the port, so the peer sees one
  source either way, and no extra socket joins the reuseport group (an
  extra member would change the group's size and the steering, decision
  0022).
- **Keys are zeroed on the handshake thread.** The 540 s rule's
  `retire_all` changes a peer's keypair slots. Feature 1's slots are
  installed by the handshake thread, so control sends it a `zero_keys`
  request on the control→handshake ring instead of retiring them itself.
  That ring holds 2 × `max_peers`.
- **The index table is sized for the owner filter.** A peer may use only
  the indices whose low byte steers to its owner, about 1/W of the slots.
  `index_table_live_for(P, W)` is the larger of 5P and
  5 · ceil(P/W) · 256 / floor(256/W) (and at least 64), so every owner's
  share of slots is at most a quarter full, as the whole table is without
  a filter. `PeerTableTest.FilteredAllocationNeverRunsOutAtFullLoad`
  fills every peer's 5 indices through the filter for W = 1 to 64 and up
  to 200 peers.
- **liburcu's call_rcu thread is created before READY**
  (`urcu_memb_get_default_call_rcu_data()`). Otherwise the handshake
  thread's first keypair retirement creates it, allocating after READY.
- **Promotion rings the other workers.** The worker that promotes a
  responder keypair (its owner) rings every other worker's doorbell, so a
  worker with packets staged for that peer retries them. Installing an
  initiator keypair does the same from the handshake thread. Control's
  "drop staged" (90 s without a handshake) bumps a per-peer generation and
  rings the workers.
- **Staging (§5.3).** Each worker holds at most 64 packets per peer and at
  most a quarter of its Small buffers in all, in fixed lists built at
  startup. When full, the peer's oldest packet is dropped (counted as
  `queue_full_drop`, the Feature 1 test peer's name).
- **A misrouted data packet is dropped, never committed.** If a data
  packet's keypair belongs to a peer this worker does not own, it is
  counted as `misrouted` and dropped. Steering makes this impossible; the
  check keeps `commit()` single-threaded per peer if it ever is not. The
  netns tests require `misrouted=0`.
- **Send batching.** A worker groups the packets of one wakeup by peer and
  encrypts each group with one `encrypt()` call: one counter reservation
  per group, not per packet. It reads a peer's endpoint seqlock at most once
  per wakeup.
- **Under load.** The handshake thread pops at most 512 jobs at a time. A
  full pop means the ring held at least 512, and the engine counts as under
  load for the next second (§2).
- **Result ring full.** The handshake thread rings control and waits 1 ms
  at a time until there is room. It takes no input meanwhile (§2: never
  drop).

## Interim lifecycle (§9.3)

WireGuard's rules on the control thread's wheel, per peer: a retry timer
(5 s + 0 to 333 ms jitter, given up after 90 s, which drops staged
packets), a zero-keys timer (540 s after the last handshake), and a check
timer for the activity rules. Rekey on send (120 s) and on receive (165 s)
come from Feature 1's `rekey_wanted` flags, which the workers forward as
`handshake_wanted` events. The cookie secret rotates lazily in Feature 1's
`CookieChecker`, so it needs no timer.

**The activity rules use a check timer, not one timer per rule.** Workers
never touch the wheel (§2), so control learns of packets only through the
per-peer ticks. While a peer has keys, its check timer is re-armed to the
earliest deadline the ticks give, and at most 1 s ahead. The rules are the
passive keepalive (10 s), the persistent keepalive and the new handshake
after 15 s with no receive. A rule that starts at "the first packet since
..." (WireGuard arms its timer on that packet) starts at the tick of the
newest such packet when the check first sees it, so it runs up to 1 s late.
That costs one timer event per peer per second while the peer has keys.
Feature 3 replaces the policy.

## Key expiry is enforced per packet, not by the check timer

Checked before M4, at the owner's request. Neither limit relies on the
check timer or any other control-thread timer:

- **REJECT_AFTER_TIME (180 s), send.** `SessionTable::encrypt`
  (`src/styx/session/sessions.cpp`) refuses the batch when the current
  keypair's age is 180 s or more. Workers call it for every outgoing batch,
  and control calls it for each keepalive.
- **REJECT_AFTER_TIME, receive.** `SessionTable::decrypt` drops with
  `expired` before the replay check or the AEAD, for every datagram.
- **REJECT_AFTER_MESSAGES, send.** `encrypt` takes the batch's counters
  with one `fetch_add` and refuses the batch unless all of them are below
  the limit.
- **REJECT_AFTER_MESSAGES, receive.** The replay window
  (`src/styx/session/replay.hpp`) rejects a counter at or above the limit,
  both in `may_accept` and in `check_and_set`.

The time that the age is measured against is the worker's `now_`,
read from CLOCK_BOOTTIME once per epoll wakeup, before the wakeup's
packets are handled. A wakeup handles at most `worker_batch` (64)
packets in each direction. So the check can be late only by the time one
wakeup takes to run, microseconds, not seconds. Control's keepalive reads
the clock just before it encrypts. The handshake thread never encrypts
data.

The check timer only drives WireGuard's activity rules (keepalives, the
15 s no-reply handshake), and the 540 s zero-keys timer only frees memory
of keys that `encrypt` and `decrypt` already refuse. If either is late,
no packet is sent or accepted under an expired key. Tests:
`SessionsTest.KeypairOlderThanRejectAfterTimeIsUnusable` (both
directions), `SessionsTest.BatchUsesConsecutiveCountersAndRespectsTheLimit`
(send counter) and `tests/session/replay_test.cpp` (receive counter).
Nothing needed fixing, so no test was added.

## Events and the test harness

The engine logs lifecycle events on the control thread, on stderr, as
`styx-engine: t=<CLOCK_MONOTONIC seconds> <event> ...`. The vocabulary is
the Feature 1 test peer's (`established`, `responded`, `promoted`,
`keepalive-tx why=...`, `keepalive-rx`, `cookie-reply-sent`,
`cookie-stored`, `rekey-wanted`, `drop what=...`, `summary`), plus
`endpoint-changed peer= worker=`, `worker-summary`, `handshake-gave-up`
and `keys-zeroed`. Workers never log: control polls their counters once a
second and logs the first 3 of each drop kind. No line carries a key,
packet bytes or an inner address.

So `tests/netns/run.sh` runs the engine in place of the test peer when
`STYX_NETNS_ENGINE` is set. It writes a config with a dummy peer first, so
the stock peer is PeerId 1 and its owner is worker 1 % W, which exercises
steering at W > 1. It also preloads the alloc guard. Mapped test-peer
options:

- `--initiate` sends one packet into the tunnel, so the engine starts the
  handshake the way it would for real traffic.
- `--under-load` floods the engine's handshake thread for real with
  `styx_netns_flood` from a third address.

There is a new scenario, `roam`. The stock peer moves from 192.0.2.2 to
192.0.2.4 during a 2 × 2,000 pps transfer. The test requires that the
owner worker, and no other, logs the new endpoint, that the tunnel works
both ways afterwards, and that every data packet was received on the
owner worker.

## M3 gate tests

`NetnsEngine.w{1,2,4}.{kernel,wggo}.*` (label `netns`):

- basic, with each side initiating;
- cookie, with the stock peer initiating to the engine under load;
- roam;
- rekey, the full W × implementation × role matrix: 12 runs of about 3
  minutes each, serialized with the existing rekey runs. In CI they use the
  windowed rule of decision 0017 (`STYX_REKEY_STRICT=0`). The four at
  W = 4 carry label `netns` only. The other eight (W = 1 and W = 2) also
  carry label `slow`. The `netns` test preset leaves label `slow` out, and
  the `netns-slow` preset runs only that label. CI runs the two presets as
  two entries of the `netns` job's matrix, on separate runners. Locally:
  `tools/ci/run-local.sh netns-slow`. (Split revised after Feature 2's
  first GitHub run; see "CI split, revised 2026-12-06" below.)

The steering regression test is decision 0022's `SteeringK1.*`. The alloc
guard (`tools/alloc-guard/`, LD_PRELOAD) arms on the engine's `ready` line
and counts allocations per thread name. A test fails if a `styx-w*` or
`styx-hs` thread allocates after READY.

## Process tests

A running engine now needs root, for its TUN device and sockets.
`tests/engine/test_engine_process.py` keeps the cases that need no root:

- usage and exit codes;
- the lock (held from Python);
- the private runtime directory;
- a missing config, or one not owned by root, exits 2;
- as root only, a group-readable config or an invalid line exits 2.

The cases that need a running engine moved to
`tests/netns/engine/test_engine_running.py` (`Engine.Running`, label
`netns`): READY and the signals, the second instance, restart after
SIGKILL, thread names and an unreachable notify socket. It uses a real
config, W = 2, in a namespace of its own.

## Not in M3

These belong to M4: the 1 s join deadline on SIGTERM, liveness checks and
WATCHDOG, and startup fault injection. M3 sets the stop flag, rings the
doorbells and joins.

## CI split, revised 2026-12-06 (owner decision)

**What happened.** The first GitHub runs of Feature 2 (runs #5 and #6,
on `e904198` and `a289048`) were cancelled by the `netns` job's
30-minute limit. Run #6 had passed all 60 tests, 3 s before the limit;
run #5 was killed during its last two. The other 15 jobs passed, and so
did `netns-slow`, in 17 minutes of its 40.

**Why it took 30 minutes.** All rekey runs and the stream-sensitive
scenarios share the `styx_netns_stream` resource lock, so they run one
after another whatever the preset's `jobs: 8`. In run #6 (ubuntu-24.04
hosted runner):

| Part | Runs | Minutes |
|---|---|---|
| Rekey, about 154 s each (Feature 1's 4 and the engine's W = 1 kernel and W = 4) | 10 | 25.7 |
| Other locked scenarios: roam, crashloop, sigterm, wedge, backpressure, socket-drops | 11 | 3.0 |
| Configure and build | | 1.5 |
| **Job total** | | **30.1** |

The unlocked tests ran in parallel alongside them.

**The decision.** It keeps every run gating; none is moved to a job that
does not gate.

- The engine's W = 1 kernel rekey pair moves from `netns` to `slow`.
- The rule is now: W = 4 in `netns`, W = 1 and W = 2 in `netns-slow`.
- Each job then runs 8 rekey runs:

| Job | Rekey runs | Expected minutes | `timeout-minutes` |
|---|---|---|---|
| `netns` | Feature 1's 4, engine W = 4 (4) | about 25 (8 × 2.57 + 3.0 + 1.5) | 40 (was 30) |
| `netns-slow` | engine W = 1 and W = 2 (8) | about 22 (8 × 2.57 + build) | 40 |

The whole run finishes in about 25 minutes instead of 30, with about 60 %
headroom on each job.

Rejected alternatives:

- **Raising only the limit:** every push still waits 30 minutes.
- **Moving the rekey matrix to a job that does not gate the run:** it
  would drop M3's rekey gate. Nothing in these jobs measures cycles, so
  the hosted runners' unstable cycle counts are no reason to move it.
