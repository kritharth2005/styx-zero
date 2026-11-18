# 0002: liburcu vendoring, local patch and UBSan exemption

**Status:** decided (owner approved the patch and the scoped exemption, 2026-10-19).
**Date:** 2026-10-19

## Context

Feature 1 §4.3 publishes keypairs with liburcu's `urcu-memb` flavour and
zeroizes them in `call_rcu` callbacks. M0 vendors liburcu and builds it in
every preset, including asan (ASan + UBSan, `-fno-sanitize-recover=all`)
and tsan.

## Version and source

- **0.15.7**, the latest tag (2026-09-11), from the signed release tarball.
  sha256 and GnuPG verification are recorded in `third_party/liburcu/VERSION`.
- The tarball (not a git checkout) is vendored because it ships the generated
  `configure`. The build needs only `sh` and `make`, not autotools.

## Build

`cmake/StyxLiburcu.cmake` runs liburcu's own `configure` out of tree
through `ExternalProject`. It uses the same compiler, `-m32` and sanitizer
flags as the rest of the build, builds only `src/` and `include/`, and
exposes `styx::urcu_memb` (static `liburcu-memb.a` + `liburcu-common.a`).

Any change under `third_party/liburcu/src`, `include` or `configure` (a
version bump or a local patch) makes the build start from an empty liburcu
build tree (`fresh_tree` step). Neither ExternalProject nor liburcu's make
(configured with `--disable-dependency-tracking`) otherwise notices a changed
header. Without this step, reverting patch 0001 left an existing build running
the patched code, and restoring it left the unpatched code. Both were observed
before the fix, and the rebuild was verified after it.

Configure options worth noting:

- `--enable-compiler-atomic-builtins` in **every** preset. liburcu's
  ThreadSanitizer annotations only take effect with
  `CONFIG_RCU_USE_ATOMIC_BUILTINS` (`include/urcu/arch/generic.h`).
  Using it in all presets means TSan checks the same uatomic code that release
  runs. Confirmed by the owner (2026-10-19). It has not been benchmarked
  against the inline-asm uatomic; M4's micro-benchmark covers the read side.
- `--disable-maintainer-mode`, so that file timestamps from a git checkout
  never trigger an automake rerun.
- The sys_membarrier fallback is left at upstream's default, which falls
  back to barrier-based reads if `membarrier(2)` is unavailable. Whether
  Styx should instead refuse to start without it is a later feature's call.

## Local patch 0001: `call_rcu_data` allocation alignment

`call_rcu_data_init()` used `malloc()` for `struct call_rcu_data`, which is
declared `__aligned__(CAA_CACHE_LINE_SIZE)` (128 on x86). `malloc` only
guarantees `alignof(max_align_t)` (16), so the struct can be misaligned. That
is undefined behaviour, and the compiler is entitled to emit 128-byte-aligned
accesses on it.

- Found by the asan preset (`urcu-call-rcu-impl.h:450`, misaligned
  `struct call_rcu_data`).
- Still present upstream as of 2026-11-18 (see "Upstream status" below).
- Whether it reports depends on heap layout. With the patch reverted, the
  same binary halts or passes depending on the gtest flags passed. That is
  because flag parsing shifts where the struct lands in ASan's size-class
  region. Observed: no extra args → exit 1; `--gtest_also_run_disabled_tests`
  → exit 0.
- No current impact found: no aligned vector moves in `liburcu-memb.a`
  (release build, `objdump`).
- Regression test: `UrcuVendoredTest.CallRcuDataHasItsDeclaredAlignment`
  checks that the default and eight newly created `call_rcu_data` are
  `CAA_CACHE_LINE_SIZE`-aligned. It needs no sanitizer and runs in every preset.
  With the patch reverted it fails in debug and release (8 of 8 misaligned)
  and in asan (UBSan halts at the unlisted allocation site). In tsan it
  passes even unpatched, because TSan's allocator happens to return 128-aligned
  blocks for this size, so the bug does not occur there.
- Fix: `posix_memalign(.., __alignof__(*crdp), ..)`. It is freed with `free()`,
  which accepts it. Patch file:
  `third_party/liburcu/patches/0001-call-rcu-allocate-call_rcu_data-with-its-alignment.patch`.
  The vendored tree carries it applied; the commit before it is the pristine
  tarball.
- **Upstream report:** draft in
  [`docs/upstream/liburcu-call-rcu-data-alignment.md`](../upstream/liburcu-call-rcu-data-alignment.md),
  with a standalone reproducer (pristine 0.15.7, glibc `malloc`,
  `-fsanitize=alignment`: 5 of 5 runs report line 450; with the patch, line
  450 and every access through `crdp` no longer report). Still needed: no
  existing report was found (below). Not filed yet: it goes to
  https://bugs.lttng.org/projects/urcu after owner review. Record the ticket
  URL here once filed.

### Upstream status (checked 2026-11-18)

Path taken: **stay on 0.15.7 with patch 0001**. No release fixes the bug, and
master does not either, so there is no upstream change to align the patch with.

- **Latest release:** still `v0.15.7` (`bbc6bc94`). No newer tag on
  git.lttng.org or the GitHub mirror.
- **master:** `a6df537ffa987b8c68601be24ef17cf937d389c1` (2026-11-17,
  "rculfhash: set resize_initiated before queuing the resize work").
  **stable-0.15:** `34291578` (same change, unreleased).
- **Code:** `call_rcu_data_init()` still does `crdp = malloc(sizeof(*crdp))`
  at `src/urcu-call-rcu-impl.h:446` in all three. The file is byte-identical
  between v0.15.7 and master, and patch 0001 applies cleanly to master.
  `src/urcu.c` and `include/urcu/static/wfstack.h` are also unchanged, so the
  exemption table below still holds. The other `malloc` in that file (line 839,
  `free_all_cpu_call_rcu_data`) allocates a pointer array and is not affected.
  No upstream commit adds `posix_memalign` or another aligned allocator here
  (`git log -S posix_memalign --all`).
- **Reproduced** against the pristine 0.15.7 tarball (sha256 matches
  `VERSION`), GCC 16.2.1, the draft's exact build: 5 of 5 runs halt at line
  450. In recover mode, unpatched shows 45 distinct report sites, most of
  them accesses through `crdp`. Patched shows only the exempted idioms. Under
  `-fno-sanitize-recover`, the patched reproducer can then halt at line 927
  (exempt site 1, `container_of` on a static list head). Whether it does
  depends on where `.bss` lands: it did in the no-recover build and not in the
  recover build.
- **Existing reports searched:**
  - lttng-dev archive, every month from 2019-01 to 2026-11
    (https://lists.lttng.org/pipermail/lttng-dev/): no report. The only
    `call_rcu_data_init` hits are unrelated: a 2020-08 race report, the 2022-09
    signal-masking RFC and a 2023-03 TSan report. A related but different bug,
    `struct urcu_bp_reader` alignment
    (https://lists.lttng.org/pipermail/lttng-dev/2020-June/029655.html), was
    fixed in 0.14.1 / 0.13.4.
  - Gerrit (https://review.lttng.org, project `userspace-rcu`): no change
    mentions `posix_memalign`, and no open change touches the file.
  - GitHub mirror: issues are disabled, and no PR matches.
  - **bugs.lttng.org was not checked.** It blocks automated clients. Search
    it by hand for "call_rcu_data" and "alignment" before filing.
- **Revisit** when any of these happens: a liburcu release after 0.15.7 (run
  the re-verification below), a commit touching `call_rcu_data_init` on
  master, or a reply to our report once filed. Otherwise recheck at the next
  liburcu-related change.

## UBSan alignment exemption (exact sites)

With patch 0001 applied, UBSan's `alignment` check still reports four sites.
All are idioms that compute a member address on a pointer that is not a real
object and never load or store through it:

| # | Site | Function | Idiom |
|---|---|---|---|
| 1 | `src/urcu-call-rcu-impl.h:927` | `urcu_memb_barrier` | `cds_list_for_each_entry` loop end: `container_of` on the static list head `call_rcu_data_list` |
| 2 | `src/urcu-call-rcu-impl.h:934` | `urcu_memb_barrier` | same, second loop |
| 3 | `src/urcu.c:254` | `wait_for_readers` | `cds_list_for_each_entry_safe` over the registry and stack-local reader lists |
| 4 | `include/urcu/static/wfstack.h:145` | `_cds_wfs_push` (inlined into `urcu_wait_add`) | `CDS_WFS_END` is `(struct cds_wfs_head *)0x1` |

**Attribution.** All four are reached only from liburcu's own translation unit
`src/urcu.c`, which includes `urcu-call-rcu-impl.h`, `urcu-wait.h` and
`static/wfstack.h`. None is expanded inside Styx code. The liburcu macros
Styx code uses today (`rcu_assign_pointer`, `rcu_dereference`,
`rcu_xchg_pointer`, `caa_container_of`) produce no reports. So no Styx-side
`no_sanitize("alignment")` wrappers are needed. If a later feature expands a
listed idiom in Styx code, it routes those uses through small wrappers in one
Styx file marked `__attribute__((no_sanitize("alignment")))`. The exemption
below is never widened to cover them.

**Mechanism.**

1. Only liburcu is compiled with `-fsanitize-recover=alignment`
   (`cmake/StyxLiburcu.cmake`). Every other UBSan check stays
   non-recoverable there, and every check in Styx code stays
   non-recoverable. A non-recoverable report aborts without consulting
   suppressions.
2. `tests/sanitizers/ubsan-liburcu.supp` suppresses `alignment` in exactly
   the three functions above. The asan and fuzz test presets set
   `UBSAN_OPTIONS=...:halt_on_error=1:suppressions=<that file>`.
3. `halt_on_error=1` makes any alignment report outside those functions
   fatal, in liburcu as well.

**Limit.** UBSan matches suppressions by function (or file or module), not by
line. A *new* alignment report inside one of the three listed functions would
also be suppressed. Every other liburcu function and all Styx code are still
fully checked.

**Enforcement.**

- `UbsanGate.UnlistedAlignmentReportHalts` (asan preset) compiles a
  misaligned member access with liburcu's exact recover flag, in a
  function not listed. It passes only if UBSan reports it **and** the
  process halts before printing `CANARY-CONTINUED`.
- Negative control, run by hand: with the suppressions file removed from
  `UBSAN_OPTIONS`, the liburcu tests halt at site 1. With patch 0001
  reverted and suppressions on, the old allocation site (`call_rcu_data_init`,
  not listed) halts the process (exit 1), when heap layout makes the
  pointer misaligned (see above).

**Symbolization.** Suppressions match by function name, so the runtime must
symbolize. GCC's runtime does this internally. Clang's needs an external
`llvm-symbolizer`: without one, nothing matches and the liburcu tests fail. That
fails closed, but CI must not depend on luck. `cmake/StyxSanitizers.cmake`
therefore finds the `llvm-symbolizer` installed beside the Clang in use and
fails configure if there is none (on Ubuntu, package `llvm-18`). It prepends
that directory to `PATH` for every test.

**Canary under Clang.** The halt is an `abort()` (`abort_on_error=1`), which
ctest counts as a failure even when the output matches. So the canary runs
through `tests/sanitizers/run_canary.cmake`. That script passes only if the
process ended non-zero, the alignment report is present, and
`CANARY-CONTINUED` is absent.

Running a test binary outside ctest needs the same `UBSAN_OPTIONS` (and, with
Clang, `llvm-symbolizer` on `PATH`); otherwise the listed sites abort it.

## Re-verification on every liburcu bump (required)

The exemption is tied to 0.15.7's code. Any change to `third_party/liburcu`
(version bump, new patch) must, in the same change:

1. Re-apply or drop patch 0001 depending on whether upstream fixed it, and
   update `VERSION`.
2. Rebuild liburcu with recoverable UBSan and **no suppressions**, run the
   liburcu tests, and list every alignment report with its function
   (the method in "Attribution" above).
3. Confirm each report is still one of the idioms in the table, and still
   reached only from liburcu's own translation units. Update the table, line
   numbers and `tests/sanitizers/ubsan-liburcu.supp` to match exactly.
   Remove entries that no longer fire, and treat any new report as a
   finding to investigate, not something to add to the list by default.
4. Confirm `UbsanGate.UnlistedAlignmentReportHalts` still passes.
