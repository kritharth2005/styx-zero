# Feature 2: Engine Runtime Skeleton

**Status:** done, 2026-12-06. Built on branch `feature-02-runtime-skeleton` and merged into `main` locally; milestones M0 to M5 and M5b are recorded in `docs/decisions/` 0018 to 0029. Items left for later features are CF-4 to CF-6 in `docs/features/carry-forward.md`.
**Read first:** [`docs/ENGINEERING.md`](../ENGINEERING.md), then `docs/features/carry-forward.md` (items CF-1 to CF-3 are closed by this feature).
**Delivers:** the `styx-engine` program: its threads, the rings between them, the timer wheel, the packet buffer pool, receive steering, the crash-only startup sequence, liveness checking, a systemd unit, and a release audit that proves the release binary carries no test hooks. It runs real tunnels against stock WireGuard using three interim parts (a config file, plain I/O, WireGuard's own timer rules), each behind an interface a later feature replaces.
**Does not deliver:** TUN or UDP offloads (Feature 4), the explicit peer lifecycle automaton and Styx's retry policy (Feature 3), the parallel crypto pipeline (Feature 5), path MTU (Feature 6), addresses, routes, firewall or DNS (Feature 7), persisted desired state (Feature 8), the control socket (Feature 9).

---

## 0. Assumptions and checks

**Assumptions** are defaults the owner has not confirmed yet. Build on them, but keep each one local so it is cheap to change.

- **A1. The skeleton carries real tunnels now** (confirmed by the owner 2026-12-03, no longer an assumption), using the interim parts in §9. They are deliberately small and each sits behind an interface (`ConfigSource`, the worker's I/O functions, `LifecyclePolicy`) so its replacement is an addition, not a rewrite.
- **A2. Receive is steered to a peer's owner worker by receiver index**, using classic BPF on a `SO_REUSEPORT` group (§3). Fallback if Check K1 fails: a per-peer lock around `commit()`.
- **A3. One worker by default**, configurable 1 to 64. W = 2 and W = 4 are tested in CI.
- **A4. `SIGTERM` is a bounded fast exit** (1 s deadline, then abort), with the secret slab zeroized. Nothing depends on it for correctness.
- **A5. Test hooks build only into a separate program, `styx-engine-testhooks`.**
- **A6. The timer wheel is an exact cascading wheel** (late by at most one tick, never early).
- **A7. Liveness numbers:** a thread with pending work that makes no progress for 5 s aborts the process; systemd `WatchdogSec=10`.
- **A8. One handshake thread.**

**Checks** must be done before code depends on them. Record each outcome in `docs/decisions/`.

- **K1. Reuseport BPF steering.** On the CI kernel and on a current distribution kernel, confirm that (a) for UDP sockets a program attached with `SO_ATTACH_REUSEPORT_CBPF` sees the packet starting at the UDP payload (offset 0 = first byte of the Styx header word), (b) a return value greater than or equal to the number of sockets in the group falls back to the kernel's hash, (c) a socket's index in the group is its bind order and stays fixed while no socket closes. Use a small netns test, which then stays as a regression test. If (a) fails, use the fallback in A2 and record why.
- **K2. vDSO `CLOCK_BOOTTIME`.** Confirm `clock_gettime(CLOCK_BOOTTIME)` does not enter the kernel on the target kernels (measure; expect about 20 ns). If it does, workers use `CLOCK_MONOTONIC` for their once-per-batch timestamp and the control thread converts; record the decision.
- **K3. Multi-queue TUN.** Confirm that a TUN device opened with `IFF_MULTI_QUEUE` and W queue fds spreads transmit flows across queues by flow hash and keeps one flow on one queue. Record what decides the queue on the CI kernel.
- **K4. HACL\* global init.** Find the one-time CPU-feature initialisation entry point in the vendored HACL\* distribution and confirm it is not safe to call concurrently (assume not). It runs in step 5 of the startup sequence, before any thread starts.

---

## 1. Process and threads

One process. Thread roles:

| Thread | Name | Count | Owns | Never does |
|---|---|---|---|---|
| control | `styx-ctl` | 1 | timer wheel, per-peer lifecycle state, config, signals (via `signalfd`), liveness checks, systemd notifications, logging, sending keepalives | bulk crypto; touching packet buffers |
| handshake | `styx-hs` | 1 | the responder pipeline, initiator state, cookie secret, per-source token buckets, the static private key | data packets |
| worker | `styx-w0` … | W | its UDP socket, its TUN queue, its buffer pool, the receive stage (`commit()`) of the peers it owns | timers, blocking calls, logging, allocation |

liburcu also runs its own `call_rcu` thread, which frees and zeroizes retired keypairs.

Sizing facts behind this: a full handshake costs about 847k cycles, so one handshake thread completes about 3,500 per second at 3 GHz, and cheap checks (length, mac1, cookie, token bucket) reject floods before any Diffie-Hellman. A keepalive is an AEAD over zero bytes plus one `sendmsg`; the control thread sends them directly because routing them through a worker would cost a ring operation and a wakeup each.

Rules for every thread:

- Name it with `pthread_setname_np`.
- Register it with liburcu (`urcu-memb`) before its first read-side section.
- Signals are blocked in every thread (mask set in `main` before any thread starts). Only the control thread receives them, through `signalfd`.
- A thread whose main function returns while the engine is not stopping calls `abort()`.
- The engine never forks.

---

## 2. Communication between threads

All rings are bounded and allocated at startup. Producer and consumer indices sit on separate cache lines, and each side caches the other side's index so an uncontended operation touches a shared line only when the cached value is exhausted.

| Link | Type | Element | Capacity | When full |
|---|---|---|---|---|
| workers → handshake | MPSC (bounded array with per-cell sequence numbers; one CAS per push, no atomic read-modify-write on pop) | `HandshakeJob`: message bytes copied (≤148), source address, arrival time, receiving worker id; 256 bytes | 4,096 | drop and count |
| handshake → control | SPSC | result: keypair installed for peer P, confirmation keepalive needed, handshake failed | 4,096 | never drop: the handshake thread stops taking input until there is room |
| control → handshake | SPSC | "initiate for peer P" | ≥ `max_peers` | cannot fill: a per-peer "initiation requested" flag deduplicates; `STYX_ASSERT` on overflow |
| worker i → control | SPSC, one per worker | rare events: handshake wanted for P, endpoint of P changed, pool exhausted | 1,024 | drop and count (every event is raised again by the next packet that needs it) |

- **Under load** (Feature 1's responder input): the handshake ring's depth is ≥ 512, or was within the last 1 s.
- **Doorbells:** each consumer that sleeps has an `eventfd`. A producer rings it only when the ring went from empty to non-empty.
- **Control → workers has no ring.** Control changes published state (peer table, keypair slots under RCU) and rings the worker's doorbell; the worker re-checks the peers it has staged packets for.
- **Per-packet facts** (last authenticated receive, last send) are per-peer `std::atomic<u32>` values in timer ticks, written with a relaxed store only when the value changed. The control thread reads them when a timer fires and re-arms for the remainder if the deadline moved (lazy re-arm). Workers never touch the timer wheel.

The data path does no ring operation per packet. A handshake message costs one MPSC push.

---

## 3. Receive steering by receiver index

`commit()` (Feature 1: replay check-and-set, slot promotion, roaming rule) must run on one thread at a time per peer. This section makes each peer's receive traffic arrive on exactly one worker, its owner, even when the peer changes address, so `commit()` needs no lock.

### 3.1 Sockets

Each worker opens its own UDP socket, dual-stack (`AF_INET6`, `IPV6_V6ONLY = 0`), with `SO_REUSEPORT`, bound to the listen port. Bind in worker order: worker i's socket is member i of the reuseport group.

### 3.2 Steering program

Attach to worker 0's socket with `SO_ATTACH_REUSEPORT_CBPF`, after all W sockets are bound:

```
ld  [0]                       ; header word as big-endian
jeq #0x04000000, data, other  ; type 4 with zero reserved bytes
data:  ldb [4]                ; low byte of receiver_index (wire is little-endian)
       mod #W
       ret a                  ; member 0 .. W-1
other: ret #0xffffffff        ; out of range: kernel falls back to its hash
```

A datagram too short for a load makes classic BPF return 0, so it goes to worker 0, which drops it.

### 3.3 Index allocation

- Each peer has an owner worker, fixed when the peer is added: `owner = peer_id % W`.
- Feature 1's local index allocator takes a predicate. The engine passes `(index & 0xff) % W == owner(peer)` for every keypair and pending handshake of that peer. Expected draws: W.
- Golden vectors use fixed indices and do not change. Add a unit test that the predicate is honoured and an allocation still redraws on collision.

### 3.4 Send side

The TUN device is opened with `IFF_MULTI_QUEUE`, one queue fd per worker (K3). The kernel picks the queue per flow, so one flow is encrypted on one worker, in order. Several workers can send to one peer at once; Feature 1's per-batch counter reservation already makes that safe. Each worker sends from its own socket; all share the port.

---

## 4. Time and the timer wheel

### 4.1 Clock

`MonoTime` is `CLOCK_BOOTTIME` in nanoseconds everywhere in the engine, so key ages include time spent suspended. A laptop that resumes after an hour must treat a 180 s keypair as expired, as its peer already has. Workers read the clock once per wakeup (K2), never per packet.

### 4.2 Wheel

- Exact hierarchical wheel with cascading (Varghese and Lauck, *Hashed and Hierarchical Timing Wheels*, SOSP 1987).
- Tick = 2^22 ns (about 4.19 ms). 4 levels × 256 slots, range 2^54 ns.
- Timers are intrusive nodes (doubly linked) embedded in their owner; start and cancel are O(1) with no allocation.
- One 256-bit occupancy bitmap per level; the next expiry is found with count-trailing-zeros.
- `advance(now)` jumps directly to the next occupied slot: its cost depends on how many occupied slots it passes, not on elapsed ticks. Eight hours of suspend is about 6.9 million ticks and must not be walked.
- Timers never fire early. They fire late by at most one tick plus loop latency.
- Driven by one `timerfd` on `CLOCK_BOOTTIME`, armed to the next expiry only. With no timer due, the control thread sleeps (no periodic tick).
- Callbacks run on the control thread, may start and cancel timers, and must not block.
- When `now` advances by more than REKEY_TIMEOUT (5 s) between two loop iterations, the wheel delivers a `TimeJump{elapsed}` event before firing expired timers. In this feature the interim lifecycle ignores it beyond logging; Feature 3 acts on it.

---

## 5. Buffer pool

### 5.1 Layout

- Per worker, per size class, one `mmap` region, allocated and first-touched by that worker's thread, with `MAP_POPULATE`, `madvise(MADV_HUGEPAGE)` and `madvise(MADV_DONTDUMP)`. Packet buffers hold users' plaintext and must never appear in a core dump.
- Size classes (counts are config values):

| Class | Stride | Use | Default count per worker |
|---|---|---|---|
| Large | 68 KiB: 256 B headroom + 64 KiB payload + tailroom | super-packets (Feature 4) | 64 |
| Small | 2 KiB | single packets, handshake replies, keepalives | 1,024 |

- A buffer is named by `BufId` (u32: class, worker, slot; plus a generation in debug builds). Metadata (`offset`, `length`, `segment_size`, `peer`, `flags`) is a separate array indexed by slot.
- Headroom covers the 16-byte data header and a 12-byte virtio-net header, so encryption stays in place.

### 5.2 Ownership

- A buffer has exactly one owner at a time: a thread, a ring, or the kernel. Passing it on is passing the `BufId`. This is the completion model, so an io_uring backend can be added later without changing the pool.
- Each pool has a local LIFO free stack (no atomics) and an MPSC return ring, as large as the pool, for buffers freed by another thread. The owner drains the return ring in batches when its stack runs low.
- Debug, ASan and TSan builds check the generation on every access (`STYX_ASSERT`) and poison freed buffers with ASan's manual poisoning interface.

### 5.3 Empty pool and full queues: backpressure, never allocation

- No buffer for a source: remove that source from the worker's epoll interest set; re-add it when buffers return. The kernel's own queue then fills and the kernel drops.
- `sendmmsg` returns `EAGAIN`: keep the unsent tail, wait for `EPOLLOUT`, stop reading TUN until the tail is sent.
- Never spin waiting for buffers or space.
- **Staged packets** (waiting for a keypair) keep their buffers: at most 64 per peer, oldest dropped first, and at most one quarter of each class per worker.
- Count every exhaustion. In debug builds, a source paused for 1 s with no buffer returned is a leak and aborts.

---

## 6. Worker loop

```
loop:
  wait on epoll (no timeout)
  now = clock_now()
  rcu_read_lock()
  serve ready sources round robin, at most B packets in total (B = 64):
    UDP: recvmmsg into Small buffers
         types 1–3 → copy into a HandshakeJob, push (drop + count if full), free buffer
         type 4    → decrypt(); commit()   // this worker owns the peer
                   → add to the TUN write batch
    TUN: read one packet (interim plain I/O)
         → allowed-IPs lookup → peer
         → usable keypair: encrypt in place, add to the sendmmsg batch
         → none: stage it; set the peer's "handshake wanted" flag and, if it was
           clear, push a HandshakeWanted event to control
  flush the TUN batch and the sendmmsg batch
  rcu_read_unlock()
  heartbeat++ (relaxed)
  if the doorbell rang: retry staged peers
```

- One RCU read-side section per wakeup, bounded by B, so grace periods stay short.
- No busy polling.
- **Interim plain I/O** (replaced by Feature 4): `recvmmsg` and `sendmmsg` with up to B messages for UDP; one `read` or `write` per packet for TUN.

---

## 7. Peer object

Dense `PeerId` (u32) into arrays sized from `max_peers` at startup. Group fields by writer, each group on its own cache line(s):

| Group | Writer | Fields |
|---|---|---|
| immutable | control, before the peer is published | public key, PSK handle, allowed IPs, owner worker, persistent keepalive interval |
| slots | Feature 1's rules (handshake thread installs, owner worker promotes) | `previous`, `current`, `next` |
| endpoint | owner worker only (roaming rule in `commit()`); control writes it only before publication | seqlock (§7.1): `atomic<u32>` sequence + the 28-byte `sockaddr_in6` in four `atomic<u64>` words. Readers retry while the sequence is odd or changed. No allocation on roam |
| activity | any worker, relaxed, store only on change | last receive tick, last send tick, handshake-wanted flag |
| lifecycle | control only | timer nodes, interim lifecycle state |
| handshake | handshake thread only | handshake state, greatest accepted timestamp, last initiation time |

### 7.1 Endpoint seqlock memory ordering

Use per-word acquire and release. Use no `std::atomic_thread_fence`.

```
writer (single writer):                reader:
  seq.store(s + 1, relaxed)   // odd     s1 = seq.load(acquire)
  w[i].store(v[i], release)   // each    v[i] = w[i].load(acquire)   // each
  seq.store(s + 2, release)   // even    s2 = seq.load(relaxed)
                                         retry if (s1 & 1) || s1 != s2
```

Why this is correct: if the reader sees any word from a write in progress, its acquire load synchronises with that word's release store, so the odd sequence stored before it is visible, and `s2` cannot equal `s1`. If `s1` is even, its acquire load synchronises with the writer's final release store, so the reader sees no word older than that write. This is the formulation in Boehm, *Can Seqlocks Get Along with Programming Language Memory Models?* (MSPC 2012).

Why not fences: GCC 16 rejects `std::atomic_thread_fence` under `-fsanitize=thread` (`-Werror=tsan`), because TSan does not model fences. A TSan-only code path would mean the TSan gate tests different code from what release ships. The per-word form gives the same guarantee, TSan checks the exact release code, and on x86-64 every acquire load and release store is a plain `mov`, so the machine code is the same as the fence version. On AArch64 it is four `ldar`/`stlr` instead of one `dmb`: a few cycles per read, and a reader runs once per send batch, not per packet. Record this in `docs/decisions/` as a deviation from the earlier text of this section.

The peer set is fixed at startup in this feature. Publish the peer table with RCU anyway; adding and removing peers at run time comes later.

---

## 8. Startup, stopping and liveness

### 8.1 Startup sequence

The engine has one start path, run on every start: boot, crash restart or upgrade. Each step is idempotent and either succeeds or exits with a message that names the step.

1. Block all signals; ignore `SIGPIPE`.
2. Parse arguments (hand-written; see §10).
3. Single-instance lock: `flock(LOCK_EX | LOCK_NB)` on `/run/styx/engine.lock`. Held: exit 2.
4. Load and validate the config (§9.1). Invalid: exit 2.
5. One-time global init (K4), liburcu registration of the main thread.
6. Allocate everything: the secret slab, pools, rings, peer arrays, timer wheel. After this, workers and the handshake thread never allocate.
7. Open TUN queues and UDP sockets, attach the steering program, set the MTU, bring the link up. Addresses and routes are configured outside the engine for now.
8. **Reconcile:** run the registered reconcile steps in order. Each is idempotent and repairs whatever a crash left. In this feature the list holds only a check that no other process holds the TUN name. Later features register their steps here; the mechanism (a static list of `{name, fn}`, run in order, each logged) is what this feature delivers.
9. Start the handshake thread, then the workers. Each signals ready through a startup latch; the control thread waits with a 5 s deadline, then aborts.
10. Notify systemd `READY=1`, then enter the control loop.

### 8.2 Stopping

- A crash (`STYX_ASSERT`, abort, `SIGKILL`, OOM kill) is a normal way to stop. Nothing may depend on a clean exit; step 8 repairs.
- `SIGTERM` or `SIGINT` (A4): set the stop flag, ring every doorbell, join threads with a 1 s deadline (abort if missed), zeroize the secret slab, exit 0.
- `SIGHUP` is ignored (reload belongs to a later feature).
- Exit codes: 0 clean stop, 2 usage or config error, anything else is a crash.

### 8.3 Abort and liveness

- `std::set_terminate` calls `abort()`. Abort messages name the thread and the failed condition and never contain keys, addresses from inside the tunnel or packet bytes.
- Every thread advances a heartbeat counter once per loop iteration (relaxed store to its own cache line).
- Once per second the control thread checks every other thread: if a thread has pending work (its ring is non-empty, or its doorbell or epoll sources are ready) and its heartbeat has not changed for 5 s (A7), call `abort()`.
- After a passing check, send `WATCHDOG=1` to systemd. A stuck control thread stops the notifications and systemd kills and restarts the engine.
- `sd_notify` is implemented directly (one `sendmsg` to the socket in `$NOTIFY_SOCKET`). Do not add libsystemd.

### 8.4 systemd unit

`packaging/styx-engine.service`:

```
[Service]
Type=notify
ExecStart=/usr/sbin/styx-engine --config /etc/styx/engine.conf
Restart=on-failure
RestartSec=1
RestartPreventExitStatus=2
WatchdogSec=10
OOMScoreAdjust=-900
LimitMEMLOCK=<slab size, computed and documented>
CapabilityBoundingSet=CAP_NET_ADMIN CAP_IPC_LOCK
RuntimeDirectory=styx
```

---

## 9. Interim parts

Each part below is replaced by a later feature. Keep it behind its interface, keep it small, and do not let other code depend on its details.

### 9.1 Config file (interface `ConfigSource`)

`styx-engine --config <path>`. The format is the one `wg showconf` prints, so the same keys work in the stock WireGuard app. `wg setconf` rejects the `[Styx]` and `[StyxPeer]` sections ("Line unrecognized"), so a file fed to it must have them removed first (decision 0032, C5); the `[Interface]` and `[Peer]` sections parse unchanged:

```
[Interface]
PrivateKey = <base64>
ListenPort = 51820
FwMark = 0            ; optional

[Peer]
PublicKey = <base64>
PresharedKey = <base64>     ; optional
AllowedIPs = 10.8.0.2/32, fd00:8::2/128
Endpoint = 192.0.2.1:51820  ; optional
PersistentKeepalive = 25    ; optional

[Styx]
InterfaceName = styx0
MTU = 1420
Workers = 1
MaxPeers = 64
PoolLarge = 64
PoolSmall = 1024
```

- Refuse to start (exit 2) if the file is not owned by root or is readable by group or others.
- The private key goes straight into the mlocked secret slab; the parse buffer is zeroized.
- Unknown keys are an error, not a warning.
- The parser runs as root on a local file: give it a fuzz target.

### 9.2 Plain I/O

§6. Replaced by Feature 4.

### 9.3 Lifecycle policy (interface `LifecyclePolicy`)

WireGuard's timer rules, without Styx changes, driven by the wheel on the control thread:

| Rule | Value |
|---|---|
| Initiate when a packet is staged and no handshake is in progress | — |
| Retry an unanswered initiation | REKEY_TIMEOUT (5 s) + uniform jitter 0 to 333 ms, until REKEY_ATTEMPT_TIME (90 s), then drop staged packets |
| Rekey on send, initiator of the current keypair | keypair age ≥ 120 s, or Feature 1's "rekey wanted" |
| Rekey on receive, initiator of the current keypair | keypair age ≥ 165 s |
| Passive keepalive after receiving without sending | 10 s |
| New handshake after sending without receiving | 15 s |
| Persistent keepalive | per peer, from config |
| Confirmation keepalive | at once, when Feature 1 flags it |
| Zero all keys | 540 s without a new handshake |
| Rotate the cookie secret | 120 s |

Feature 3 replaces this with an explicit automaton and Styx's own retry policy.

---

## 10. Release integrity (closes CF-1, CF-2, CF-3)

| Item | Build structure | Release-audit test |
|---|---|---|
| CF-1: the release `styx-engine` rejects `--test-ephemeral` | Hook options exist only in `src/styx-engine-testhooks/`, built only when `STYX_NETNS_TEST_HOOKS=ON`, producing `styx-engine-testhooks` (A5). The `release` preset forces the option off. CMake fails configuration if the option is on and the target being configured is `styx-engine` | Run the release binary with `--test-ephemeral` under the seccomp launcher (§10.1): exit code 2 and the usage message. Being killed by `SIGSYS` means it tried to open a socket, a TUN device or an io_uring, and the test fails |
| CF-2: the release binary contains no hook strings | Hook code lives in a `styx_test_hooks` library linked only by the testhooks program | `strings` and `nm -C` over the release binary against `tests/release/hook-denylist.txt` (`test-ephemeral`, `STYX_NETNS_TEST_HOOKS`, every hook symbol prefix). Any match fails |
| CF-3: the release binary builds only with `SystemRandom` | `DeterministicRandom` lives in a `styx_testing` library. A CMake check fails if any engine target links it. The engine's RNG type is an alias that is `SystemRandom` unless the hooks option is on | `nm -C` finds no `DeterministicRandom`; a compile-time test asserts the alias is `SystemRandom` in the release configuration |

`SystemRandom` calls `getrandom(2)` with flags 0: it waits at early boot until the kernel's generator is ready and never falls back to anything weaker.

### 10.1 Seccomp launcher for the CF-1 test

An empty network namespace alone does not prove CF-1: a socket opened and closed leaves no trace, and creating a namespace needs root or user namespaces, which the `release-audit` job and a plain `ctest` run do not have. So the test runs the binary under a small launcher that makes the forbidden actions fatal instead of trying to observe them afterwards.

- `tools/seccomp-launcher/` is a test-only program (never installed, never linked into an engine target). It forks; the child sets `PR_SET_NO_NEW_PRIVS` (so no root is needed), installs a seccomp BPF filter, and `execve`s the binary under test with the given arguments.
- The filter first checks `seccomp_data.arch` against the build's own architecture and kills the process on any mismatch, so a call through another ABI cannot slip past. It returns `SECCOMP_RET_KILL_PROCESS` for:
  - `socket` and `socketpair`;
  - `socketcall` on 32-bit x86, where the C library may reach `socket` through it (the i386 CI build runs this test too);
  - `ioctl` whose request argument is `TUNSETIFF` (creating or attaching a TUN device);
  - `io_uring_setup`.
  Everything else is allowed.
- The parent waits and reports the result: a normal exit with its code, or death by signal. The test expects exit code 2 and the usage text on standard error. `SIGSYS` fails the test and names the blocked call where the kernel reports it.
- If the launcher can also enter a new user and network namespace (`unshare(CLONE_NEWUSER | CLONE_NEWNET)`), it does so before installing the filter, and logs whether it did. The seccomp filter is the proof either way; the namespace is extra containment.
- A self-test proves the launcher works: running a tiny helper that calls `socket()` under the launcher must die with `SIGSYS`. Without it, a filter that blocks nothing would pass the CF-1 test.
- Argument parsing must stay ahead of any socket, TUN or io_uring setup in `main` (§8.1 already orders it that way), so an unknown flag exits before those calls are reached.

The checks carry the CTest label `release-audit` and run in CI against the release build artifact. Update `docs/features/carry-forward.md` to mark CF-1 to CF-3 closed by this feature, pointing at the tests. They are rechecked when the control socket feature is built.

---

## 11. Repository layout added by this feature

```
src/styx/os/            fd.hpp (RAII), epoll, timerfd, signalfd, eventfd, tun,
                        udp, reuseport_bpf, sd_notify, flock, system_random
src/styx/rt/            clock.hpp, timer_wheel.{hpp,cpp}, spsc_ring.hpp,
                        mpsc_ring.hpp, doorbell.hpp, buffer_pool.{hpp,cpp},
                        seqlock.hpp, heartbeat.hpp
src/styx/engine/        control, handshake_thread, worker, peer.hpp, startup,
                        reconcile.hpp, interim_config, interim_lifecycle
src/styx-engine/        main.cpp
src/styx-engine-testhooks/  main.cpp and hooks (only with STYX_NETNS_TEST_HOOKS=ON)
packaging/              styx-engine.service
tests/rt/ tests/engine/ tests/release/ tests/netns/engine/
tools/alloc-guard/      LD_PRELOAD allocation counter (tests only)
tools/seccomp-launcher/ seccomp launcher for the CF-1 release-audit test (tests only)
fuzz/                   + interim config parser target
```

`styx::os` is the only module that makes system calls. Tests substitute it to inject failures.

---

## 12. Milestones

Each milestone ends with all presets building, all tests green, and CI green for that milestone's gate. Do them in order. Commit locally; the owner pushes.

**M0. Program shell and release integrity.**
`styx-engine` `main`, argument parsing, exit codes, single-instance lock, `signalfd`, `sd_notify`, the `os` layer with RAII fds. The `styx-engine-testhooks` split, `styx_testing` and `styx_test_hooks` libraries, the CMake guards, the `release-audit` tests, and the carry-forward update. Check K4.
*CI gate:* a new `release-audit` job builds the `release` preset and runs `ctest -L release-audit`; all existing jobs stay green.

**M1. Rings, doorbells, seqlock, buffer pool.**
§2 primitives, §5 pool, §7 endpoint seqlock. Microbenchmarks in `bench/`.
*CI gate:* stress tests pass under TSan (4 producers, 10^7 items, no loss or duplication; no torn endpoint read) and ASan (pool poisoning and generation checks fire on deliberate misuse in death tests). Benchmark numbers recorded in a decision file.

**M2. Clock and timer wheel.**
§4. Check K2.
*CI gate:* property test against a reference model (sorted multimap) with random start, cancel and advance, 10^6 operations, never early, late by at most one tick; a jump test with 100,000 timers across 8 hours completes in under 10 ms in the release preset; start and cancel benchmarks recorded.

**M3. Threads, steering and a running engine.**
§1, §3, §6, §7, §8.1, §9. Checks K1 and K3.
*CI gate (privileged netns job):* the engine (W = 1, 2, 4) against kernel WireGuard and against wireguard-go, each side as initiator in one run and responder in the other: handshake, data both ways, keepalives; rekey during a saturating transfer with zero keypair drops (use the existing windowed rekey-loss rule); the peer changes source address mid-transfer and its receive traffic stays on its owner worker; responder forced under load so the cookie path runs end to end; steering regression test from K1. The allocation guard reports zero allocations on workers and the handshake thread after `READY` during these runs.

**M4. Crash-only and liveness.**
§8.2, §8.3, §8.4, fault injection through the `os` layer.
*CI gate (privileged netns job):* 100 iterations of `SIGKILL` at a random time during traffic, then restart: the tunnel carries traffic again within 10 s each time. `SIGTERM` exits 0 within 1 s under load. A testhooks-only hook that wedges a worker makes the engine abort within 7 s. Each startup system call, failed in turn, gives exit code 1 or 2 and a message naming the step, and the next normal start succeeds. The interim config parser fuzz target runs clean for 10 CPU-minutes in CI (one CPU-hour once, locally, recorded).

**M5. Baselines.**
Microbenchmarks from M1 and M2 rerun; per-packet worker overhead measured (§13); a netns baseline of single-flow throughput (iperf3, TCP and UDP) and tunnel-added ping RTT (p50, p99) for W = 1 and W = 4, so Feature 4 has a "before".
*CI gate:* all jobs green; numbers recorded in `docs/decisions/` with CPU, compiler, flags and frequency-scaling state. Optional, manual, not a gate: run the engine on the owner's laptop as a responder, with forwarding and NAT set up by hand, and connect a phone using the stock WireGuard app on the same LAN; write down what was needed in `docs/manual/phone-trial.md`.

---

## 13. Tests (summary)

- **Unit and property:** timer wheel against a model; rings under concurrent stress; pool exhaustion, remote free, generation and poisoning; seqlock under concurrent writes with self-checking patterns; index allocation predicate; interim config parser (valid, invalid, permissions).
- **netns (root):** steering regression; interop matrix (§12 M3); roaming; cookie path; crash loop; `SIGTERM` deadline; watchdog; startup fault injection.
- **No allocation after startup:** `tools/alloc-guard/` is an `LD_PRELOAD` library, built for tests only, that counts `malloc`, `calloc`, `realloc`, `aligned_alloc`, `posix_memalign` and `operator new` per thread name after the engine logs `READY`, and fails the test if a `styx-w*` or `styx-hs` thread allocates.
- **Release audit:** §10.
- **Fuzzing:** the interim config parser.

Never weaken an existing Feature 1 test to make a Feature 2 change pass.

---

## 14. Performance expectations

Baselines from Feature 1: receive about 200 cycles over the AEAD, send 3 to 12 cycles, handshake about 847k cycles. This feature's added per-packet cost on a worker, excluding system calls, is gated at **send ≤ 85 and receive ≤ 160 cycles per packet** (owner decision 2026-12-06, decision 0029). The figure is the median of five profile-only runs of `run.sh baseline`: W = 1, mains power, one unpaced flow, Release engine, Feature 2's total as `tests/netns/baseline_report.py` counts it (decision 0027). The epoll wakeup and clock read are per batch, the RCU section is per wakeup, and the data path does no ring operation.

**About the per-packet budget (revised after M5b).** The first draft asked for under 50 cycles amortised at a batch of 32. That figure counted the per-wakeup items (5 to 8 cycles as measured), but not the per-packet work this document requires: the allowed-IPs lookup on every send (§6), a pool alloc and free per packet (§5), the activity ticks and counters (§2), and the interim one-`read`-or-`write`-per-packet TUN I/O (§9), whose `write` alone leaves 58 cycles on receive. M5 measured 108 cycles on send and 207 on receive; M5b's four fixes brought them to 79 and 154 (decision 0027). The under-50 target moves to Feature 4, with batched TUN I/O (carry-forward CF-4, which lists the remaining candidates).

| Item | Target |
|---|---|
| Timer start or cancel | < 50 ns |
| Pool alloc + free, local, batched | < 10 ns per buffer |
| SPSC push + pop, uncontended | < 20 ns |
| MPSC push, 4 producers back to back, **aggregate** (total wall time ÷ total pushes) | < 150 ns, i.e. ≥ 6.7 M pushes/s across all producers |

**About the MPSC row (revised after M1).** The first draft asked for under 100 ns per push with 4 producers pushing back to back. M1 measured 389 ns per push per producer, and showed why: a bare shared counter updated by 4 threads with compare-and-swap already costs about 102 ns per update on the owner's laptop. That is the cost of moving one cache line between cores, a hardware floor that no one-CAS design can beat. The target is therefore aggregate throughput, which is what matters for the handshake ring: under an initiation flood, the ring must absorb more than the handshake thread can reject (cheap rejections cost about 1 µs each), so a few million pushes per second across all workers is enough. Record alongside it, without a target:
- per-push latency per producer, back to back;
- the bare contended CAS cost on the same machine, as the floor;
- a realistic-gap run: each producer does about 1 µs of unrelated work between pushes, like a worker pushing once per receive batch.

Keep the one-CAS ring. **Fallback**, only if a profile under a handshake flood or (from Feature 5) heavy remote buffer frees shows producers spending real time in push: one SPSC ring per producer, which costs about 12 ns per push, with the consumer polling W rings round robin.

The rows in `bench/`: `rt/mpsc-agg-4p` (the target), `rt/mpsc-push-*` (per-producer latency), `rt/cas-floor-*` (the floor, with `rt/fadd-floor-*` for comparison) and `rt/mpsc-gap{500,1000,2000}-{1,4}p` (spaced pushes; the 1-producer rows separate cold cache lines from contention). Numbers in decision 0020.

Report median and interquartile range over repeated runs, with CPU model, compiler, flags and frequency-scaling state (Hoefler and Belli, *Scientific Benchmarking of Parallel Computing Systems*, SC 2015). A profile that shows an allocation, a lock or a per-packet atomic read-modify-write on a worker is a bug in this feature.

---

## 15. Definition of done

- M0 to M5 complete, all CI jobs green for GCC and Clang, all presets, the 32-bit build, the privileged netns job and the new `release-audit` job.
- Checks K1 to K4 recorded in `docs/decisions/`, plus a decision for anything that deviated from this document.
- CF-1 to CF-3 marked closed in `docs/features/carry-forward.md`, with the tests that enforce them.
- Feature 1's golden vectors, interop and fuzz targets unchanged and green.
- No code from later features beyond the interim parts in §9 and the seams named here.
