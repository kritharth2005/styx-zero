# 0025: Feature 2 M4, crash-only stopping and liveness

**Status:** accepted for M4.
**Date:** 2026-12-04

## Context

M4 delivers:

- §8.2, stopping: a crash is a normal stop; SIGTERM joins the threads
  within 1 s.
- §8.3, abort and liveness: every thread has a heartbeat, a stuck thread
  aborts the process, and control sends WATCHDOG to systemd.
- §8.4, the systemd unit.
- Fault injection through the `os` layer.

This record lists the choices the feature document leaves open.

## Fault injection: a second build of `styx::os`, not a runtime seam

§11 says tests *substitute* `styx::os` to inject failures. The substitute
is the same source compiled a second time:

- **The copies.** `tests/engine-testhooks/CMakeLists.txt` compiles
  `styx_os`, `styx_rt` and `styx_engine` again, as `styx_*_faults`, with
  `STYX_FAULT_POINTS=1`. `styx_rt` is copied because it calls into
  `styx_os`: linking an original next to a copy would make which
  definition wins depend on link order.
- **Who links them.** Only `styx-engine-testhooks` links the copies.
  `styx-engine` links the originals.
- **The checks.** In the copies, each startup system call first asks
  `os::injected(call)` whether to fail. A failed call sets errno to EIO
  and takes the function's normal error path.
- **No seam in the release binary.** Without the macro, `injected` is a
  constant `false`: the check costs nothing and `styx-engine` contains no
  seam at all (docs/ENGINEERING.md invariant 11).
- **The denylist.** It gains `fault_point`, `STYX_FAULT_POINTS`,
  `arm_faults`, `test-fail-call` and `test-wedge`, with matching entries in
  the fixture. The headers are named `inject.hpp`, so a debug build's
  debug info, which holds file names, never shows a denylisted name.

The alternative was a settable global pointer, which the release binary
would carry, null. The substitute keeps the release audit's promise
literally.

**Which calls are checked.** Every system call on the start path:

- signals: `pthread_sigmask`, `sigaction`, `signalfd`;
- thread naming and creation: `pthread_setname_np`, `pthread_create`;
- the lock: `mkdir`, `open`, `flock`;
- reading the config: `open`, `fstat`;
- the packet pools: `mmap`, `madvise`;
- the TUN device: `open /dev/net/tun`, `ioctl TUNSETIFF`, and the three
  MTU and flag ioctls;
- the UDP sockets: `socket`, each `setsockopt`, `bind`;
- steering: `setsockopt SO_ATTACH_REUSEPORT_CBPF`;
- the event sources: `eventfd`, `timerfd_create`, `epoll_create1`,
  `epoll_ctl ADD`;
- systemd notification: `socket`, `sendto`.

The hot path's calls are not checked: receive and send batches, TUN reads
and writes, `epoll_wait`, the doorbells and the clocks.

**Not covered by injection:**

- **Feature 1's locked memory.** It makes its own `mmap`, `madvise` and
  `mlock` calls, and the crypto layer does not depend on `styx::os`. Its
  failure path, MemlockError naming the whole budget, has Feature 1's
  tests, and the engine-level test under "Too little locked memory"
  below.
- **liburcu's own threads.** liburcu creates them itself.

**The hook.** `styx-engine-testhooks --test-fail-call N` fails the Nth
checked call with EIO. The calls are counted across all threads, so their
order varies with scheduling, but their number does not. The hook prints
`fault: failing call N (<call>)`.

**The test.** `Engine.Running`'s `test_each_startup_call_failed_in_turn`
runs N = 1, 2, ... until a start reaches READY. Each failed start must:

- exit with code 1 or 2;
- log a line after the fault that names the §8.1 step: signals, thread
  name, lock, config, allocate, tun, udp, steering, reconcile, control,
  threads or notify. Step 7 names its part: tun, udp or steering.

A normal start must succeed after each one. The test also requires that
every kind of call in the list above was failed at least once.

**`std::thread` is replaced by `os::Thread`, which uses `pthread_create`.**
Under `-fno-exceptions`, a `std::thread` that cannot start aborts the
process; a start failure must exit 1 with a message instead.
`os::Thread::start` moves its closure to the heap for the hand-over, and
the new thread frees it before running. Both happen before READY.

## Stopping (§8.2)

- **The join deadline.** Each thread function sets `Heartbeat::exited`
  when it returns, then rings control's doorbell. `stop_threads` waits for
  the flags, in thread order, until 1 s after it set the stop flag,
  sleeping 1 ms between looks. A thread still running at the deadline
  aborts the process with `stop: styx-w<i> did not stop within 1 s`, or
  the same for `styx-hs`.
- **Then zeroing.** Only after the joins is the `Runtime` destroyed. That
  zeroizes the locked slabs, after `rcu_barrier` in `~SessionTable`
  (invariant 6). Then the process exits 0.
- **The test.** `NetnsEngine.w2.kernel.sigterm` sends SIGTERM while 20,000
  full-size packets a second flow each way, and requires exit 0 within
  1 s.

## Liveness (§8.3)

**Abort messages name the thread.** `STYX_ASSERT` failures end with
`thread <name>`, read with `pthread_getname_np` into a stack buffer, so
the message still never allocates. The name goes last so the existing
death-test patterns still match.

**The rule (`LivenessMonitor`, `src/styx/engine/liveness.{hpp,cpp}`).**
It runs on the control thread from the 1 s stats timer. For each other
thread it samples two things:

- **The heartbeat:** +1 per loop iteration.
- **Pending work.**
  - *Handshake thread:* its job ring or request ring has an element
    (`has_pending`, below), or its doorbell is readable.
  - *Worker:* its doorbell is readable, or its UDP socket or TUN queue
    has an event the worker is currently waiting for. One `poll(2)` with
    a zero timeout checks all three. The worker publishes its epoll
    interest for UDP and TUN in its heartbeat line whenever the interest
    changes (relaxed stores, rare), and control polls exactly those
    events.

A stall begins at the previous sample, because the heartbeat already had
that value then. It ends when the heartbeat moves or the pending work goes
away. A stall of 5 s (A7) aborts with
`liveness: styx-w<i> has had pending work and no progress for 5 s`.

**How long a wedge takes to abort, and the margin to the 7 s gate.**

1. **When the samples run.** The stats timer re-arms itself for 1 s after
   it runs, so sample k+1 runs at c(k+1) = c(k) + 1 s + d(k). Here d(k) is
   how late that sample ran: under one wheel tick (2^22 ns = 4.19 ms,
   decision 0021), plus however long control is busy or descheduled.
2. **The wedge.** A worker under traffic iterates thousands of times a
   second, and wedges at a time t, with c0 < t <= c1.
3. **c1** still sees a heartbeat that moved since c0, because the worker
   ran between c0 and t.
4. **c2** sees no movement and pending work, so the stall is dated from
   c1.
5. **The abort** comes at the first sample at least 5 s after c1. That is
   c6, five intervals later, since each interval is at least 1 s.
6. **The delay.** From the wedge to the abort:

   c6 - t = (c1 - t) + 5 s + d(1) + ... + d(5)
          <= (c1 - c0) + 5 s + d(1) + ... + d(5)
           = 6 s + d(0) + ... + d(5).

   With only the tick as lateness, that is at most 6 s + 6 x 4.19 ms =
   6.025 s.
7. **The exit.** Then `abort()`, then process exit: milliseconds.

Two cases end sooner, and one never ends:

- A worker that wedges before running any iteration after c0 is dated
  from c0 and caught at c5, about 5 s.
- A worker that wedges with no pending work is never caught, which is
  correct: it is failing no work.

**Measured** (`NetnsEngine.w2.kernel.wedge`, three runs): 6.022 s, 5.963 s
and 5.96 s, from the hook's "wedging" line, which the test polls every
50 ms, to the exit.

**The margin to the 7 s gate is about 1 s, roughly 0.98 s measured.** For
the gate to fail, control's six samples would together have to run about
1 s late, roughly 160 ms each, for example on an overloaded CI runner. If
that ever happens, the fix is to sample twice a second, which brings the
bound to 5.5 s plus lateness. It is not to raise the limit: A7's 5 s and
the gate's 7 s are the owner's numbers.

An idle thread woken by new work is not stuck: its stall starts at the
first sample that saw the work, and it ends at the next one.

**A worker that is held back is not stuck.** §5.3 has a worker set
sources aside on purpose:

- UDP and TUN while its pool is empty;
- TUN while a send batch waits for EPOLLOUT because the socket's buffer
  is full.

A source set aside can stay readable for as long as the link stays
blocked, and the worker sleeps meanwhile. A first version counted every
readable source as pending work, which would abort and restart-loop the
engine whenever the network held its send buffer full for 5 s. Only
sources in the current interest set count, as §8.3's "epoll sources
ready" says.

`NetnsEngine.w2.kernel.backpressure` checks this. A token bucket at
8 kbit/s on the engine's link keeps the socket's buffer full for 12 s
while traffic keeps arriving on TUN. Netem cannot do it: it orphans the
packets it queues, so the buffer never fills. The engine must stay up,
log no liveness line, and report `send_blocked` > 0 (a new worker
counter, in `worker-summary`), and the tunnel must work both ways once
the link is freed. With the first version's rule the engine aborted
about 6 s into the same backpressure.

**Ring observers.** `SpscRing::has_pending()` and `MpscRing::has_pending()`
are relaxed snapshots that any thread may call. The MPSC consumer's
`dequeue` index became a `std::atomic<usize>`, written by the consumer
only with relaxed stores, so a third thread may read it. On x86-64 and
AArch64 a relaxed load or store compiles to the same instruction as a
plain one. A TSan test runs an observer thread against both ends.

**WATCHDOG=1.** It is sent after each passing check, when `NOTIFY_SOCKET`
is set. A failed send is logged once and otherwise ignored, because
systemd acts on the silence. Each send costs one `socket` and one `sendto`
a second on the control thread.

**The wedge hook.** `--test-wedge-worker I --test-wedge-after-ms MS`. The
worker loop calls `engine::worker_fault_point(id)` once per wakeup, in the
fault-point build only. MS after worker I's first wakeup, the call prints
`fault: wedging worker I` and never returns. `NetnsEngine.w2.kernel.wedge`
wedges the stock peer's owner worker with pings flowing both ways. It
requires SIGABRT, the liveness line naming that worker, and an abort
within 7 s of the wedge.

## Crash loop

`NetnsEngine.w2.kernel.crashloop` runs pings both ways at 50 a second
each. It then repeats 100 times:

1. Wait 0 to 1 s.
2. SIGKILL the engine.
3. Restart it.
4. Require one ping each way to succeed within 10 s of the restart. A's
   ping goes first, because its packet makes the restarted engine
   initiate.

The kernel peer keeps its old session until then, and the engine drops
that session's packets as unknown indices.

The test times each restart twice, both from the restart:

- **To READY**, by watching the log.
- **To traffic both ways.** Pings retry with 0.2 s timeouts. The TUN
  device outlives the engine, so a ping sent before the new engine holds
  it is dropped; with 1 s timeouts, every measurement in a first version
  of the test rounded up to about 1 s.

The registered test (`NetnsEngine.w2.kernel.crashloop`) runs at W = 2
against the kernel. At the owner's request, the same scenario also ran
once at W = 1 and once at W = 20, this machine's CPU count, with 20 kills
each (`STYX_CRASHLOOP_ITERATIONS=20`). Results, 2026-12-05, debug build,
privileged container on the development host (Linux 7.2.14):

| W | kills | restart to READY, ms (p50 / p90 / max) | restart to traffic both ways, ms (p50 / p90 / max) |
|---|---|---|---|
| 1 | 20 | 20 / 20 / 21 | 34 / 37 / 39 |
| 2 | 100 | 20 / 21 / 21 | 34 / 36 / 40 |
| 20 | 20 | 49 / 50 / 51 | 63 / 65 / 66 |

Two things follow from the table:

- **Startup grows with W** by about 1.5 ms per worker: each worker brings
  its own TUN queue, socket, pool mapping and thread.
- **The handshake and first pings take about 14 ms** after READY,
  whatever W is.

Every restart is at least 150 times faster than the gate's 10 s. On every
run, the alloc guard saw no allocation on a worker or the handshake
thread after READY.

## Too little locked memory

`Engine.Running`'s `test_memlock_limit_below_need_exits_1` starts the
engine with RLIMIT_MEMLOCK at 64 KiB and without CAP_IPC_LOCK. The engine
is root, and root with CAP_IPC_LOCK ignores the limit, so the child drops
the capability from its bounding set before exec. At the default 64
peers the engine needs 372,736 bytes.

The test requires exit 1 and the step-6 message:

`allocate: mlock of 348160 bytes failed (ENOMEM 12): RLIMIT_MEMLOCK is
65536 bytes, 0 already locked; for 64 peers the engine locks 372736 bytes
at startup (keypair slab 348160, handshake secrets 24576): raise
RLIMIT_MEMLOCK to at least 372736 bytes (LimitMEMLOCK= under systemd) or
grant CAP_IPC_LOCK`

A normal start must then succeed. This is the locked-memory failure
that startup fault injection cannot reach (above).

## systemd unit (§8.4)

`packaging/styx-engine.service` holds §8.4's settings, plus `[Unit]
Description` and `[Install] WantedBy=multi-user.target`, without which the
unit cannot be enabled.

**LimitMEMLOCK is 367001600 bytes (350 MiB).** At MaxPeers = 65536, the
largest the config accepts, the engine locks:

| | bytes |
|---|---|
| keypair slab and handshake secrets (`session::memlock_budget`) | 366,481,408 |
| rounded up to | 367,001,600 |

So no valid config needs a different unit. The limit is a ceiling, not a
reservation: the default MaxPeers (64) locks 372,736 bytes. Running as
root with `CAP_IPC_LOCK`, the engine is not held to the limit at all.
`SystemdUnitTest` recomputes the budget and requires the limit to cover it
by less than 1 MiB. It also pins the unit's other §8.4 settings.

## Fuzzing the config parser

- **In CI.** `fuzz_config_10min` (label `slow`) runs the target with
  `-max_total_time=600`: one process, 10 CPU-minutes. The test presets
  leave label `slow` out. CI's fuzz job runs it as its own step through
  the `fuzz-slow` preset, which keeps the fuzz preset's sanitizer options.
- **Locally, one CPU-hour, once** (2026-12-05):
  - **Setup:** clang 19.1.1, fuzz preset (ASan, UBSan, libFuzzer);
    `fuzz_config -max_total_time=3600 -max_len=4096` from the checked-in
    seeds; one process on the development host.
  - **Result:** 186,515,653 runs in 3,601 s (51,795 a second), 6,968 new
    units, a corpus of 338 inputs, peak RSS 619 MB. No crash, leak or
    sanitizer report.

## Label `slow`

Long runs that CI runs as their own steps carry label `slow`. The `netns`
and default presets exclude it. The `netns-slow` and `fuzz-slow` presets
run only it.
