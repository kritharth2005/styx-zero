# 0022: Check K1, receive steering with reuseport classic BPF

**Status:** accepted (Feature 2 M3).
**Date:** 2026-12-04

## Context

Feature 2 §3 steers each data message to the worker that owns its peer, so
`commit()` runs on one thread per peer without a lock (A2). It relies on a
classic BPF program attached with `SO_ATTACH_REUSEPORT_CBPF` to the
workers' `SO_REUSEPORT` group of dual-stack UDP sockets. Check K1 asks
whether, for UDP:

- (a) the program sees the packet starting at the UDP payload (offset 0 =
  the first byte of the Styx header word);
- (b) an answer greater than or equal to the number of sockets falls back to
  the kernel's hash;
- (c) a socket's index in the group is its bind order and stays fixed while
  no socket closes.

If (a) failed, A2's fallback (a per-peer lock around `commit()`) applied.

## What was checked

`tests/netns/engine/steering_test.cpp` (gtest binary
`styx_netns_engine_test`, label `netns`, needs root; it enters a network
namespace of its own and uses the loopback interface). It builds groups
with `os::open_udp_reuseport` (the engine's own socket code) and attaches
`os::steering_program(W)`, the §3.2 program, to member 0 after all members
are bound.

- **DataMessagesGoToTheMemberNamedByTheIndexLowByte** (a, c). For W = 1, 2,
  3, 4 and 7, from IPv4 and IPv6 clients and three source ports each: a data
  message for every low byte 0 to 255 of receiver_index (high bytes varied)
  must arrive at member `low % W` and nowhere else.
- **OtherMessagesFallBackToTheKernelHash** (b). Types 1, 2 and 3, and a
  type-4 word with a non-zero reserved byte, from 64 source ports: every
  datagram arrives; each 4-tuple always reaches the same member; the 64
  tuples use more than one member. Then the program is detached
  (`SO_DETACH_REUSEPORT_BPF`) and the same tuples are sent again: each
  reaches the member it reached under the program's out-of-range answer.
  So the fallback is the kernel's own 4-tuple hash.
- **ShortDatagramsGoToMemberZero.** Datagrams of 0, 1, 3 and 4 bytes (too
  short for `ldb [4]`, or for `ld [0]`) arrive at member 0, as §3.2 says:
  the failed load ends the program with 0. Worker 0 drops them.
- **MemberIndexIsBindOrderAndStaysFixed** (c). The mapping holds over three
  rounds 100 ms apart. It then closes member 1 of 4 and reports where
  messages go.

## Outcome

All four pass on the development host's kernel (Linux 7.2.14, Arch), run as
root in a privileged `ubuntu:24.04` container. **(a), (b) and (c) hold**, so
§3 is built as written and A2's fallback is not needed. The CI kernel (the
GitHub runner's) is checked by the same tests in the privileged netns job
when the branch is pushed; this record is updated if it disagrees.

Observed when a member closes: `0->0 1->3 2->2 3->0`. The kernel removes a
closed socket by moving the group's last socket into its index, so the
indices of the remaining workers change and the group shrinks to 3 (an
answer of 3 then falls back to the hash). **The engine therefore never
closes one worker's socket while the others run.** It does not: sockets
live as long as the process (crash-only, §8.2), and a worker whose thread
ends while the engine is running aborts the process (§1).

## Invariant: the steering group is built and closed whole

Recorded at the owner's request before M4:

- **No worker socket in the reuseport group is ever closed while any other
  worker runs.** Closing one moves the last socket into its index (above),
  so every packet steered by `index % W` would land on the wrong worker,
  which breaks §3's single-owner rule for `commit()` and the endpoint.
  Today the sockets live in `WorkerSlot` (`src/styx/engine/runtime.hpp`) and
  close only when the `Runtime` is destroyed, after `stop_threads` has
  joined every thread; a worker thread that ends while the engine runs
  aborts the process.
- **An M4 restart rebuilds the whole group.** Crash-only restart (§8.2) is
  a new process: it binds all W sockets afresh, in worker order, and
  attaches the program to member 0, as the first start does. No restart
  path may reopen, replace or re-bind a single member, or keep some
  members across a restart. A future change that needs one worker back
  without the others would have to close and rebuild all W sockets with
  every worker stopped, and it needs the owner's approval.

## Notes

- The program is attached to member 0 only; the group shares it.
- IPv4 peers reach the dual-stack sockets as IPv4-mapped addresses; the
  program sees the same payload either way.
- The tests stay as the steering regression test of the M3 gate.
