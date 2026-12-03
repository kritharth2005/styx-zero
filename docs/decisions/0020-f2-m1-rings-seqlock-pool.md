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
