# 0028: Count the datagrams the kernel drops at a worker's UDP socket

**Status:** owner decision, 2026-12-06. Feature 2.

## Context

Decision 0027 found the cause of the TCP retransmissions into the engine.
The kernel dropped datagrams at a worker's UDP socket because its receive
buffer was full, and the engine never saw them:

- Its counters and `drop` events cover only packets a worker has read.
- So the tunnel could lose traffic with nothing in the engine's log.
- That breaks the first priority in docs/ENGINEERING.md: the tunnel must not fail
  silently.

**The owner's decision:** close the gap in Feature 2.

- Once per stats period, the control thread reads the kernel's drop count
  for each worker's UDP socket.
- It exports the count as a counter and logs a warning when it rises.
- Nothing on the per-packet path.
- A netns test overflows a worker's receive buffer and checks both the
  counter and the warning.

## What was checked

**Where the count comes from.** The owner offered two sources, "whichever
is cheaper and per-socket".

| Source | Per socket | Cost per read, this machine |
|---|---|---|
| `getsockopt(SOL_SOCKET, SO_MEMINFO)`, element `SK_MEMINFO_DROPS` | yes, the socket's own `sk_drops` | **0.2 µs**, with 1 or 64 sockets open |
| `/proc/net/udp6`, `drops` column | yes, one line per socket, matched by inode | 23 µs with 1 socket in the namespace, 83 µs with 64. The kernel formats every UDP socket's line, then the reader parses text and matches inodes. |

Measured with `build/m5b/probe/drops_cost.cpp` on CPU 2: 200,000
`getsockopt` calls and 2,000 file reads. It is a throwaway probe and is
not committed.

**`SO_MEMINFO` is the choice:**

- It is about 100 times cheaper.
- Its cost does not grow with the number of sockets.
- It needs no text parsing or inode matching.

It has been in Linux since 4.12. A kernel that fills fewer elements than
`SK_MEMINFO_DROPS` is detected and reported as `EOPNOTSUPP`.

**That a full receive buffer moves this count.** Checked on Linux 7.2.14
by two tests:

- **`UdpTest.SocketDropsCountsAFullReceiveBuffer`.** A loopback socket
  with the smallest buffer receives 200 datagrams of 1,000 bytes. Some
  fit, the rest are counted.
- **The netns test below.** The engine's count equals the namespace's
  `Udp RcvbufErrors` exactly: 16,362 and 16,362.

## What was built

- **`os::socket_drops(fd)`**: one `getsockopt`. The kernel keeps 32 bits,
  which wrap; the caller takes differences mod 2^32.
- **The counter: `WorkerSlot::socket_drops.total`**, the total since the
  socket was opened.
  - It is written by the control thread only, on its own cache line,
    apart from the worker's counters. So a once-a-second write never
    touches a line the worker writes.
  - It appears as `socket_drops=` in each `worker-summary` line and in the
    `summary` total. Those lines are the engine's counter export until
    Feature 9's control socket.
- **The poll.** The stats timer already runs once a second
  (`poll_counters`, the liveness check). It now also calls
  `poll_socket_drops`:
  - one `getsockopt` per worker, so W × 0.2 µs per second on the control
    thread;
  - when a socket's count rose, it adds the difference and logs
    `warning what=udp_socket_drops worker=<i> new=<added> n=<total>`;
  - `run_control` polls once more after the loop ends, so the summary
    includes the last period.
- **The warning is not capped**, unlike the per-kind `drop` events, which
  log three times each:
  - It is the only sign of these drops, and it rises only while a worker
    falls behind.
  - At most one line per worker per second.
- **If the read fails** (an old kernel), it is logged once for that worker
  and not retried. The engine keeps running, because nothing else depends
  on this count.
- **Nothing on the data path changed.** The workers make no extra system
  call and touch no new memory.

## The test

`NetnsEngine.w2.kernel.socket-drops` (label `netns`, against the kernel,
W = 2). It uses a new test-only hook in `styx-engine-testhooks`:
`--test-wedge-for-ms N` stops the chosen worker for N ms, once, then lets
it carry on. The existing `--test-wedge-worker` hook stops it for good.

1. Stall worker 0 for 3 s at its first wakeup. That is under the 5 s
   liveness limit, so the engine must not abort.
2. From B, wake worker 0 with one datagram, then send 20,000 junk
   1,400-byte datagrams (28 MB) into its 8 MiB buffer. Their data-message
   header with receiver index 0 steers them to worker 0 at any W (§3.2).
3. Require the warning naming worker 0 while it is stalled.
4. Require pings both ways after it resumes.
5. Stop the engine with SIGTERM; it must exit 0, with no liveness abort.
6. Require `socket_drops` in worker 0's summary to be greater than 0, at
   least the last warning's `n=`, and at most the total. No other worker
   may warn.

First run (2026-12-06, debug build): the kernel counted 16,362
`RcvbufErrors`. The warning, worker 0's summary and the total all said
16,362.

## Not done

Each needs a decision of its own:

- Exporting the count through the control socket (Feature 9).

## Owner decisions after this record (2026-12-06)

- **Continuity in Feature 4:** required. Carry-forward CF-5: the same
  counter, the same warning, and the socket-drops netns test still
  passing after the I/O rewrite.
- **Overflow handling: no sender pushback.** UDP has no such mechanism.
  Instead, carry-forward CF-6: each worker socket's receive buffer
  becomes configurable (`SO_RCVBUFFORCE`, with a measured default), sized
  after batched I/O lands.
