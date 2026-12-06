# 0020: Feature 2 M1, rings, doorbells, seqlock and buffer pool

**Status:** accepted for M1. The seqlock form and the pool's populate
order are owner decisions (2026-12-03), and so is the MPSC target: < 150
ns per push aggregate throughput (2026-12-04).
**Date:** 2026-12-03, updated 2026-12-04

## Context

Feature 2 M1 delivers the §2 primitives (SPSC and MPSC rings, eventfd
doorbells), the §5 buffer pool and the §7 endpoint seqlock, with
microbenchmarks in `bench/`. This record covers where the implementation
departs from the document, and why.

## Owner decisions

### The endpoint seqlock orders each word, not with fences

§7 describes the seqlock as relaxed word loads and stores with
acquire/release fences around them. GCC (checked with GCC 16.2) rejects
`std::atomic_thread_fence` under `-fsanitize=thread`
(`-Werror=tsan`: "'atomic_thread_fence' is not supported with
'-fsanitize=thread'"), so the `tsan` preset would not build, and the M1
gate needs the seqlock stress test under TSan.

The owner chose the fence-free form:

- writer: sequence := odd (relaxed); each word stored with release;
  sequence := even (release);
- reader: sequence loaded with acquire; each word loaded with acquire;
  sequence loaded again (relaxed); retry if odd or changed.

It gives the same guarantee. A reader that sees any word from a write in
progress synchronizes with that word's release store, so its second
sequence load sees at least the odd value and it retries. On x86-64 every
one of these accesses compiles to a plain `mov`, the same code the fence
form produces. On AArch64 it costs four `ldar`/`stlr` instead of one
`dmb`. TSan checks exactly the code release builds run.

The revised Feature 2 document (2026-12-04) adopts this form as §7.1.

### Pool memory: madvise first, then populate

§5.1 asks for `MAP_POPULATE`, `MADV_HUGEPAGE` and `MADV_DONTDUMP`.
`MAP_POPULATE` faults every page in as a 4 KiB page during `mmap`,
before `MADV_HUGEPAGE` can apply, so the pool would start without huge
pages. The owner chose: map a 2 MiB-aligned region (over-map by 2 MiB
and trim), `madvise(MADV_HUGEPAGE)`, `madvise(MADV_DONTDUMP)`, then
`madvise(MADV_POPULATE_WRITE)` (Linux 5.14+; on `EINVAL` the calling
thread writes one byte per page instead). Everything is still resident
before the pool is used, and the worker thread does the faulting, so its
NUMA node gets the pages. Code: `styx::os::PacketMemory`.

Checked on the development host (kernel 7.2, THP `always`, defrag
`madvise`): an aligned 8 MiB region populated this way had 6 to 8 MiB in
huge pages (`AnonHugePages` in `/proc/self/smaps`). The rest fell back
to 4 KiB pages because free contiguous memory was low (756 MB free),
which is why huge pages are best effort. `MADV_HUGEPAGE` is also allowed
to fail with `EINVAL` (no THP in the kernel). The test checks the `hg`
and `dd` flags and full residency, not the huge-page count, which
depends on the host's memory state.

## Choices the document leaves open

### Doorbell: the consumer announces before it sleeps

§2 says a producer rings the doorbell only when the ring went from empty
to non-empty. Seeing that transition needs a store-then-load order on
both sides (a Dekker pair): the producer publishes its element and then
reads the consumer's position, and the consumer publishes its position
and then looks for the element. Both use sequentially consistent
accesses. They are not fences, because GCC rejects fences under TSan.

The first version read the consumer's pop index, which the consumer
writes on every pop, so that cache line moved to the producer on almost
every notify push. With one producer and a draining consumer, a 256-byte
MPSC notify push cost 91 ns (16 ns for a plain push). Now the consumer
keeps its position private and writes it to its own cache line only in
`empty_before_sleep()`. A notify push reports `pushed_wake` only when the
consumer has announced that it is waiting for exactly that element. That
is always an empty to non-empty transition, and it skips the ones where
the consumer is busy and will look again anyway. The same push now costs
25 ns. The buffer pool exposes the announcement for its return rings as
`nothing_returned_before_sleep()`, for a worker paused on an empty pool
(§5.3).

The stress tests (10^7 items, a consumer that sleeps on an eventfd
whenever the ring is empty) were checked against a deliberately broken
wake report. Both the SPSC and the MPSC test fail with "lost wakeup" in
that case.

### Buffer pool details

- `BufId` is a u32: bit 31 class, bits 24 to 30 worker (7 bits, W <= 64
  per A3 with room for a non-worker owner later), bits 0 to 23 slot. In
  Debug and sanitizer builds (`STYX_POOL_CHECKS`) it also carries a
  32-bit generation: odd while allocated, bumped on every free.
- The headroom is 256 B in both classes. §5.1 gives 256 B for Large
  only. 256 B also leaves a Small buffer 1,792 B of payload, which fits a
  1,500 B packet plus the 32 B of data header and tag.
- The owner drains the return ring, in batches of 64, only when its local
  stack is empty. `reclaim()` drains it all.
- A foreign or out-of-range `BufId` aborts in every build (one compare).
  The generation, owner-thread and double-free checks are on only where
  `STYX_POOL_CHECKS` is set. ASan builds also poison free buffers,
  including at once on a remote free.
- An empty class returns nothing and counts the event (`exhausted()`,
  written by the owner without a read-modify-write and read by anyone).

## Benchmarks (§14)

Run: `build/release/bench/styx_bench --cpu 2`, 2026-12-04. Intel Core
i7-12700H, measuring thread on P-core 2, other threads on P-cores 0, 4,
6, 8. Governor `powersave` with turbo on (`no_turbo` 0; 400 to 4,600
MHz), not pinned. GCC 16.2.1, Release, `-O3 -DNDEBUG -ffunction-sections
-fdata-sections`, pool checks off. Median [Q1, Q3] over 31 repetitions
(124 for the multi-producer MPSC cases). Cycles are user-mode core cycles
from perf_event_open. The frequency is not fixed, so single-thread
medians move by up to 2x between runs (`rt/spsc` was 1.5 ns on
2026-12-03, 1.0 ns here) while the cycle counts stay put.

| Case | Median ns [IQR] | Cycles | §14 target |
|---|---|---|---|
| SPSC push + pop, one thread (`rt/spsc`) | 1.0 [1.0, 1.0] | 5 | < 20 ns: met |
| SPSC notify push + pop (`rt/spsc-notify`) | 8.3 [8.3, 8.7] | 38 | n/a |
| SPSC, producer and consumer on two cores (`rt/spsc-2core`) | 2.0 [2.0, 2.0] per item | n/a | n/a |
| MPSC 256 B notify push + pop, one thread (`rt/mpsc-256B`) | 19.1 [18.2, 20.3] | 86 | n/a |
| Pool alloc + free, local, batches of 32 (`rt/pool`) | 1.4 [1.4, 1.4] per buffer | 6 | < 10 ns: met |
| Endpoint seqlock load | 4.8 [4.8, 4.8] | 21 | n/a |
| Endpoint seqlock store | 8.7 [8.7, 9.2] | 40 | n/a |

The multi-producer cases below are from a second run the same day
(same machine, flags and pinning; `rt/spsc` single-thread medians moved
to 3.6 ns at 5 cycles, so the clock was lower). The MPSC cases push
256-byte jobs with notify into a ring of 4,096 that never fills, while a
consumer on its own core drains it. Gap rows time each push alone and
subtract the cost of the two clock reads. The floor rows increment one
shared 64-byte-aligned counter with no ring at all.

| Case | P = 1 | P = 2 | P = 4 |
|---|---|---|---|
| Back to back, aggregate: ns per push for all producers together (`rt/mpsc-agg-Pp`) | 21.6 [17.7, 23.6] | 70.2 [68.4, 72.7] | **85.3 [80.8, 88.2]**: < 150 ns, met |
| Back to back, per-producer latency (`rt/mpsc-push-Pp`) | 21.6 [17.7, 23.6] | 139 [135, 143] | 321 [305, 334] |
| 500 ns between a producer's pushes (`rt/mpsc-gap500-Pp`) | 117 [114, 120] | n/a | 186 [174, 194] |
| 1 µs between a producer's pushes (`rt/mpsc-gap1000-Pp`) | 119 [116, 121] | n/a | 177 [173, 186] |
| 2 µs between a producer's pushes (`rt/mpsc-gap2000-Pp`) | 119 [118, 122] | n/a | 162 [158, 166] |
| Bare-CAS floor: `compare_exchange_weak` increment (`rt/cas-floor-Pp`) | 10.1 [9.8, 10.4] | n/a | 123 [116, 127] |
| `fetch_add` increment, for comparison (`rt/fadd-floor-Pp`) | 4.5 [4.5, 4.5] | n/a | 48.3 [47.8, 48.7] |

Every single-thread `rt/` row made zero heap allocations.

### The MPSC target is aggregate throughput (owner decision, 2026-12-04)

§14 asked for an MPSC push under 100 ns with 4 producers, and each
producer's back-to-back push costs 321 ns. Under back-to-back 4-way
contention the producers queue on the enqueue index's cache line: on
this machine a bare `compare_exchange_weak` increment of one shared
counter by 4 threads costs 123 ns per operation and `fetch_add` 48 ns
(`rt/cas-floor-4p`, `rt/fadd-floor-4p`), so no "one CAS per push" design
reaches 100 ns per producer there.

The owner chose option 1 of three (the others: claim slots with
`fetch_add`, or one SPSC ring per worker). §2's design stays, and §14 now
states the target as the ring's throughput: wall time over all pushes of
4 producers pushing back to back, < 150 ns per push (at least 6.7 M
pushes per second). That is 85.3 ns here (88.6 ns in the first run),
met with a margin of about 40%. Per-producer latency, the bare-CAS floor
and the gap rows are recorded without a target.

The gap rows show what a push costs when producers space their pushes,
as workers do: a worker pushes one job per handshake message, between
the other packets of its `recvmmsg` batch. With 500 ns gaps (a worker at
2 M packets per second, every packet a handshake message) a push costs
186 ns with 4 producers and 117 ns with one. The one-producer figure is
the cost of a push whose lines were last written by another core: the
enqueue index (written by the previous producer), and the cell's
sequence number and the job's four 64-byte lines (last written or read
by the consumer). It does not depend on the gap (117 to 119 ns from 500 ns to 2 µs).
Contention adds the rest, 43 to 69 ns. For scale, a handshake costs the
handshake thread about 847k cycles (§1), so a worker's push is not what
limits the handshake rate.

### Fallback: one SPSC ring per worker

If a profile of the engine shows workers stalled on the handshake ring's
enqueue index (CAS retries, or cycles in `MpscRing::claim`), replace the
MPSC ring with one SPSC ring per worker to the handshake thread (option
3). A push then contends with no other producer: 8.3 ns for a notify
push and pop on one thread, and still a cold-line cost when the consumer
has touched the cells, which the 1-producer gap rows put at about 118
ns. It removes only the contention part, 43 to 69 ns per push in the gap
rows. It costs:

- the handshake thread polls W rings and needs round-robin fairness
  between workers, so one flooded worker cannot starve the others;
- §2's "drop and count" and the under-load rule (depth >= 512) become
  per-worker counts or a sum over W rings;
- W rings of 4,096 x 256 B (1 MiB each) instead of one.

Code that pushes handshake jobs goes through `MpscRing::try_push_notify`
and the consumer through `pop_batch` and `empty_before_sleep`. Keeping
that surface lets either ring sit behind it.

The M1 gate (the TSan and ASan stress and death tests) does not depend
on this.
