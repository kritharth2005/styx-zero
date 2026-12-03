# 0020: Feature 2 M1, rings, doorbells, seqlock and buffer pool

**Status:** in progress for M1. The seqlock form and the pool's populate
order are owner decisions (2026-12-03).
**Date:** 2026-12-03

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

Run: `build/release/bench/styx_bench --cpu 2`, 2026-12-03. Intel Core
i7-12700H, measuring thread on P-core 2, other threads on P-cores 0, 4,
6, 8. Governor `powersave` with turbo on (`no_turbo` 0; 400 to 4,600
MHz), not pinned. GCC 16.2.1, Release, `-O3 -DNDEBUG -ffunction-sections
-fdata-sections`, pool checks off. Median [Q1, Q3] over 31 repetitions
(124 for the MPSC push cases). Cycles are user-mode core cycles from
perf_event_open.

| Case | Median ns [IQR] | Cycles | §14 target |
|---|---|---|---|
| SPSC push + pop, one thread (`rt/spsc`) | 1.5 [1.5, 1.6] | 5 | < 20 ns: met |
| SPSC notify push + pop (`rt/spsc-notify`) | 12.0 [12.0, 12.4] | 38 | n/a |
| SPSC, producer and consumer on two cores (`rt/spsc-2core`) | 4.2 [4.1, 4.2] per item | n/a | n/a |
| MPSC 256 B notify push + pop, one thread (`rt/mpsc-256B`) | 19.4 [19.0, 20.7] | 78 | n/a |
| MPSC 256 B notify push, 1 producer, consumer draining | 24.9 [23.7, 26.0] | n/a | n/a |
| MPSC 256 B notify push, 2 producers | 149 [141, 154] | n/a | n/a |
| MPSC 256 B notify push, 4 producers (`rt/mpsc-push-4p`) | 389 [362, 402] | n/a | < 100 ns: **not met** |
| Pool alloc + free, local, batches of 32 (`rt/pool`) | 1.6 [1.6, 1.7] per buffer | 6 | < 10 ns: met |
| Endpoint seqlock load | 5.7 [5.7, 5.7] | 21 | n/a |
| Endpoint seqlock store | 10.8 [10.8, 10.8] | 40 | n/a |

Every single-thread `rt/` row made zero heap allocations.

### The 4-producer MPSC push misses §14

In `rt/mpsc-push-4p`, four producers push back to back into a ring that
never fills while a consumer drains it. Each producer times its own
pushes. The cost grows with the number of producers (25, 149, 389 ns for
1, 2, 4), and a variant with no consumer at all was no faster. So the
consumer is not the cause: the producers contend with each other for the
enqueue index's cache line, and a failed CAS retries.

For scale, on this machine a bare `compare_exchange_weak` increment of
one shared counter by 4 threads costs 102 ns per operation, and
`fetch_add` costs 42 ns. That is the floor for any "one CAS per push"
design under back-to-back 4-way contention, before copying the 256-byte
job and reading the cell's sequence number. The ring adds about 3.8x on
top.

This is left for the owner. Options:

1. Keep §2's design and read the target as aggregate throughput: 389 ns
   per producer over 4 producers is 97 ns per push in total (10.3 M jobs
   per second). Workers push handshake messages between `recvmmsg`
   batches, not back to back, so real contention is lower.
2. Claim the slot with `fetch_add` instead of a CAS loop, keeping the
   drop-when-full rule with a margin of W slots. The bare-counter floor
   falls from 102 to 42 ns. This departs from §2's "one CAS per push".
3. Give each worker its own SPSC ring to the handshake thread, which
   polls W rings. A push is then uncontended (12 ns with notify), at the
   cost of the handshake thread scanning W rings and needing per-worker
   fairness. This departs from §2's single MPSC ring.

The M1 gate (the TSan and ASan stress and death tests) does not depend
on this choice.
