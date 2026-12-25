# 0048: Fixes for the three bugs the VM check found

**Status:** done, 2026-12-24. Owner asked to fix them before Feature 5
where no later feature covers them.

The QEMU check of 77b77e4 (three Debian VMs) found three engine bugs.
Each now has a netns test that failed before the fix.

## 1. No stale rehandshake (`NetnsEngine.w1.kernel.stale-learned`)

A peer whose session the other side forgot never rehandshook. The worker
sets `tx_first_since_rx` only when its value is "not after the last
receive", but it starts at `never_tick`, 2^31 ticks back, which
`tick_after` reads as after every tick. So it was never set, and the
Feature 3 stale rule never fired, for any peer. The VM saw it on a
responder only because initiators recover by other rules. Now a send also
replaces a value that is after the send's own tick (`restarts_tx_first`).
The engine gets through again after 16 s.

## 2. GSO over a small path MTU (`NetnsEngine.w1.kernel.small-underlay`)

With a 1280-byte underlay under a 1420 tunnel, a UDP_SEGMENT message
whose segments exceed the path MTU fails with EMSGSIZE and was dropped:
a 3 s TCP flow moved 4 MB (197 MB with `Offload = off`). Such a message
is now sent as single datagrams, which the kernel fragments (counter
`tx_gso_mtu_splits`): 172 MB. GSO stays on, since the next path may fit.
Path MTU discovery proper is Feature 6.

## 3. Workers spin after the TUN is deleted (`NetnsEngine.w2.kernel.tun-deleted`)

A deleted TUN makes every read fail with EBADFD and epoll report the fd
forever, so each worker spun at about 84% CPU. A worker whose TUN read
fails now removes the fd from its epoll set and flags its slot; control
logs `stopping: styx-wN lost its TUN queue (...)` and exits 1, which
systemd restarts (Feature 2 §8.2, crash-only).
