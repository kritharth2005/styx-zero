# 0056: Feature 5 M1, the pipeline structures and how they differ from the spec

**Status:** M1 code complete, 2026-12-25. **Provisional:** the owner has not
yet chosen a CF-4 option (0054) or accepted the engine-to-engine target
(0053, 0055). Nothing in the engine uses these structures yet; M2 waits for
the owner.

## What was built

| Spec | File | Tests (§11.1) |
|---|---|---|
| §4 deque | `src/styx/engine/ws_deque.hpp` | `tests/engine/ws_deque_test.cpp`, GenMC |
| §5.1 `InflightTable` | `src/styx/engine/inflight_table.hpp` | `tests/engine/inflight_table_test.cpp`, GenMC (done flag) |
| §6.2 allowed-IPs trie | `src/styx/session/prefix_trie.{hpp,cpp}` | `tests/session/prefix_trie_test.cpp` |
| §6.1 index table | unchanged (0051) | two new tests in `tests/session/index_table_test.cpp` |
| §5.4 AEAD from threads | unchanged | `AeadTest.OnePassMatchesEverCryptFromHelperThreads` |
| benchmarks | `bench/bench_main.cpp` | `bench.smoke` |

- **Deque:** fixed-capacity Chase-Lev deque. Cells are atomics holding slot
  ids. `push` returns false when full, and the caller then runs the job
  itself. `steal` returns taken, empty or lost.
- **`InflightTable<Job, N = 16>`:** slots are 64-byte aligned. The owner
  keeps the open order and a free mask. `complete()` stores done with
  release, and `retire()` loads it with acquire. Retirement is one pass in
  open order that skips peers that already have an unretired slot.
- **Trie:** one path-compressed binary trie per family, with 128-bit keys,
  as in kernel WireGuard's `allowedips.c`.
  - Readers are lock-free under RCU and use acquire loads.
  - The control thread writes. Nodes are published with release before
    they are linked, and unlinked nodes are freed through `call_rcu`.
  - Inserting a prefix another peer holds moves it.
  - `remove_peer` removes every prefix of a peer.

## Deviations from the spec

1. **Seq_cst accesses instead of the paper's two seq_cst fences** (deque
   `take` and `steal`). TSan does not model `atomic_thread_fence`, and GCC
   refuses it under `-fsanitize=thread -Werror`. A seq_cst store and loads
   on `bottom` and `top` give the same ordering (GenMC checks it, below).
   On x86 the cost is one full barrier per `take`, the same as the fence.
   - §4 asks for "no read-modify-write on the uncontended path": `take`
     has none in C++ terms. Only its barrier remains, as in the paper.
   - `push` uses a release store on `bottom` instead of a release fence.
2. **Open order instead of a per-peer sequence number** (§5.1). The owner
   keeps slot ids in the order it opened them. Retiring in that order and
   skipping blocked peers gives each peer's order with no counter per
   peer. The tests check per-peer order with their own sequence numbers.
3. **File locations** (§10): the trie is in `session/` beside
   `allowed_ips`, its current users, not in `proto/`. The benchmarks are
   in `bench/bench_main.cpp` beside the `rt/` cases, not in
   `bench/pipeline/`.
4. **Index table kept** (§6.1), as 0051 proposed: the direct-mapped table
   already needs no tombstones or rebuild. M1 adds only the §11.1 tests.
   Provisional until the owner answers 0051.
5. **The trie is not wired in yet.** `session/allowed_ips` stays the data
   path until M4 (§6.3), which also moves the per-peer lists onto it.
6. **`tools/lint/run-clang-tidy.sh` skips `tests/genmc/`.** The GenMC
   models are C files with no compile commands.

## GenMC

- GenMC v0.20.0 (commit `fab5bba`), LLVM 19, built from
  `tests/genmc/Dockerfile`.
- `tests/genmc/run.sh` runs both models under RC11.
- The models are C copies of the deque and the done flag, with the same
  orderings (`tests/genmc/handoff.h`).

| Model | Shape | Result |
|---|---|---|
| `ws_deque.c` | owner pushes 3 and takes; 2 thieves steal twice | no errors, 49,096 executions |
| `done_flag.c` | owner opens 2 slots and pushes them; a thief steals and runs one; the owner runs the rest, waits for done and reads the output | no errors, 24 executions |

Each model was weakened once to check that GenMC catches the weaker
version. Every mutation was caught:

| Mutation | Model | GenMC |
|---|---|---|
| `take`'s `bottom` store relaxed | ws_deque | element taken twice |
| `steal`'s `bottom` load acquire | ws_deque | element taken twice |
| `push`'s `bottom` store relaxed | ws_deque, done_flag | lost element; thief sees a stale state |
| done store relaxed | done_flag | non-atomic race on the output |

GenMC is not part of CI: the image takes about 2 minutes to build. Run
`tests/genmc/run.sh` whenever `ws_deque.hpp` or the done flag changes.

## Test results

On `gcc-13` and `clang-19`, presets debug, release, asan and tsan; plus
i386 (gcc-13); `ctest`, netns and lifecycle labels excluded (no root):
**all green**. The 32-bit build skips the one-pass AEAD tests, as before,
because the one-pass AEAD needs AVX2.

TSan in the container needs ASLR off: `setarch -R`, with seccomp
unconfined. CI sets `vm.mmap_rnd_bits=28` instead.

## Microbenchmarks (release, one thread, all in L1)

`build/release-gcc/bench/styx_bench --cpu 2`: i7-12700H, P-core 2, on mains
power, GCC 13 `-O3`, 31 repetitions. Cycle counts were not available in
the container, so the table gives ns per operation: median [min, max].

| Case | ns | What one operation is |
|---|---|---|
| `engine/deque-push-take` | 12.1 [12.1, 12.1] | push, then take (one full barrier) |
| `engine/deque-push-steal` | 8.4 [8.3, 8.5] | push, then an uncontended steal (one CAS) |
| `engine/inflight-open-retire` | 2.9 [2.8, 3.0] | open, complete and retire per job, 16 slots, 4 peers |
| `rt/spsc`, for scale | 2.3 [2.3, 2.4] | push + pop |
| `rt/mpsc-256B`, for scale | 23.4 [20.8, 25.1] | push_notify + pop of 256 bytes |

None of them allocates. Contended costs (steals across cores, the cache
line moved by a done flag) can only be measured once the pipeline exists
(M2).

In the second full run, gcc-13 release failed once:
`TimerWheelJump.HundredThousandTimersAcrossEightHours` took 10.7 ms
against its 10 ms timing gate, under `ctest -j8`. Run alone 50 times, it
failed once more (10.71 ms). It passed in the first full run. This is an
existing timing gate (0021); the timer wheel did not change in M1.

## Next

M2 starts only after the owner chooses (a), (b) or (c) in 0054 and
accepts or revises the target (0055).
