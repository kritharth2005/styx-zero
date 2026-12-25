# 0052: Feature 5 E5, decision 0048's fixes against §7

**Status:** check done, 2026-12-25. Two of the three rules hold as
written; the third moves the mark (below). Code at `27887be`.

## 1. Refused GSO send: same ciphertext, one datagram at a time

`Worker::flush_sends` (`engine/worker.cpp`): when `sendmmsg` fails on the
first queued message with `gso != 0` and `EMSGSIZE`, it counts
`tx_gso_mtu_splits` and calls `send_split(tx_[0])`; `EIO`/`EINVAL` (GSO
refused for good) takes the same call after turning `gso_` off.
`send_split` points one `iovec` per segment into the **same buffer** at
`k × gso` and sends them with `send_batch`, in buffer order, which is
counter order (the segmenter encrypts segments with consecutive counters
into consecutive strides). Nothing is encrypted again. It runs to the end
before `flush_sends` frees that buffer and moves to the next entry.

**Holds**, with one detail §7 does not state: if a split `send_batch`
returns an error or 0 (socket full), the remaining segments are counted in
`udp_send_error` and dropped, not kept for `EPOLLOUT` as unsplit messages
are. In stage 3 that keeps retirement from waiting on the socket.

Only the worker that encrypted calls it, from its own `tx_` batch. With
§2's stage 3 this is the owner, as §7 asks.

## 2. TUN removed: exit code 1

`Worker::lose_tun`: on a failed TUN read, the worker removes the fd from
its epoll set (asserted), sets `tun_lost_`, stores the error code in its
slot's `tun_lost` (release) and rings the control doorbell. The control
loop checks `tun_lost()` after each ring drain, logs `stopping: styx-wN
lost its TUN queue (read tun: ...)` and returns `exit_failure`, which is 1
(`engine/exit_code.hpp`).

**Holds.** The exit does not drain workers, so §7's "in-flight jobs need no
draining" matches. §7's orderly stop (owners wait for done flags, then
retire) is new work for M2/M3; today's orderly stop has no in-flight
state to wait for.

## 3. "First send since receive": where the mark is set

`Worker::note_sent`, called from `encrypt_and_queue` right after
`SessionTable::encrypt` returns `ok`, and from the virtio-net send path
after each super-packet's encrypt. It runs once per encrypt call (a batch
or a super-packet), and sets `tx_first_since_rx` only when `last_data_tx`
moves to a new tick and `restarts_tx_first(tx_first, last_rx, tick)` (0048's
fix) says so. Then `touch` publishes `last_data_tx` (seq_cst).

**Differs from §7.** Today the mark is set **after encrypt and before the
`sendmmsg`**, by whichever worker sends for the peer (several can,
Feature 2 §3.4), at most once per tick. §7 puts it in stage 3, after the
send. Moving it there:

- changes when, not whether: within the same wakeup, at the same tick,
  unless the send crosses a tick (4 ms), when the mark is one tick later;
  Feature 3's stale rule (15 s keepalive + 5 s rekey) is unaffected by one
  tick;
- keeps "once per job": a job is one encrypt call, as today;
- keeps the per-tick gate, so the atomic stays one load per job in the
  common case.

So §7's rule is a small move, not a conflict. M3 moves `note_sent` to
stage 3 and keeps `NetnsEngine.w1.kernel.stale-learned` as the guard.

## Their tests

`NetnsEngine.w1.kernel.stale-learned`, `.small-underlay` and
`NetnsEngine.w2.kernel.tun-deleted` exist (`tests/netns/CMakeLists.txt`).
§11.2 asks for them with `StealAlways` from M2/M3 on.
