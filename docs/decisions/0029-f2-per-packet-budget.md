# 0029: Feature 2's per-packet budget, and the 50-cycle target moved to Feature 4

**Status:** owner decision, 2026-12-06. It accepts the proposal in
decision 0027.

## Context

§14 asked that Feature 2's added per-packet cost on a worker, system
calls excluded, be under 50 cycles amortised at a batch of 32. The owner
ruled on 2026-12-05 that this means everything Feature 2 adds per packet
(decision 0026).

Measured:

- **At M5 (0026):** 108 cycles on send and 207 on receive.
- **After M5b's four fixes (0027):** 79 [79, 82] on send and 154 [153,
  157] on receive. Still over 50.

## Decision

1. **Feature 2's regression gate: send ≤ 85 and receive ≤ 160 cycles per
   packet.**
   - **Measured as in 0027:** W = 1, mains power, one unpaced single flow
     (batches of about 64), Release engine. The figure is the median of
     five `run.sh baseline` runs with `STYX_BASELINE_PROFILE_ONLY=1`.
   - **What counts:** Feature 2's total as `baseline_report.py` counts it:
     engine, rt, os, liburcu and vdso symbols, user-mode cycles only.
   - **Headroom:** the gate is about 6 % above today's medians. It is just
     above the upper quartiles (82, 157) and the worst single runs (82.5,
     159.4).
   - **A change that crosses the gate** needs a reason, recorded like any
     other deviation.
2. **The under-50-cycle target moves to Feature 4.** Features 2 and 4
   together, with batched TUN I/O, under 50 cycles per packet on a worker,
   system calls excluded. It is recorded as CF-4 in
   `docs/features/carry-forward.md`, with 0027's candidates.
3. **§14 is updated to say both.**

## Reasons

**§14's 50 was built from three per-wakeup items.** The epoll wakeup, the
clock read and the RCU section cost 5 to 8 cycles per packet as measured
(0026), well inside it.

**It leaves out per-packet work that §5, §6 and §9 require.** As measured
on the final M5b code (0027, one `-g` run: 83 send, 154 receive):

| What | Send | Receive |
|---|---|---|
| The interim one-`write`-per-packet TUN I/O (§9): the wrapper, and the user instructions just after each `write()` returns, which take the cache and TLB misses the system call leaves | n/a | 58 |
| The allowed-IPs lookup on every packet sent (§6), a linear scan of 2 prefixes here | 18 | n/a |
| A pool alloc and free per packet (§5). §14's own pool target, under 10 ns, is 6 cycles warm; in place it costs more | 10 | 25 |
| Activity ticks, counters and peer-table reads (§2) | 3 | 23 |
| The rest of the worker loop: dispatch, grouping, batch set-up | 45 | 40 |

**Feature 4 is where 50 becomes reachable.** It removes the per-packet TUN
system calls (§9), and with them the largest receive item, 58 cycles.
Without that item, receive would be about 96 today. Reaching 50 also needs
the per-packet bookkeeping cut further. 0027's candidates, none measured:

- activity ticks and counters once per batch instead of per packet;
- the peer-owner check once per peer per batch instead of per packet;
- frees returned to the pool in batches;
- on send, an allowed-IPs structure that does not scan every prefix once
  peers are many. Today's 18 cycles are for 2 prefixes.

## Checked on the final code

Five profile-only runs of `9f68781` (W = 1, mains power, 2026-12-06):

- **Send: 80.3 [77.7, 80.4]**, range 76.8 to 81.0.
- **Receive: 153.1 [152.3, 154.2]**, range 149.6 to 154.8.

Both are inside the gate, in line with 0027's 78.6 and 154.2. The code
now has two changes since 0027 measured it, and neither moved the
figures:

- The clang-tidy fix makes `tx_packet` take a span.
- The socket-drop poll (decision 0028) runs on the control thread only.

## What changed

- `docs/features/02-engine-runtime-skeleton.md` §14: the per-packet
  paragraph now states the gate and its method, and records the revision
  and the move, like the MPSC row's revision after M1.
- `docs/features/carry-forward.md`: a Feature 4 section with CF-4.
