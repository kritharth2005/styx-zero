<!--
DRAFT, not filed. Owner review required before filing (decision 0015,
"Teardown race found by TSan"). Destination as for the alignment report
(docs/upstream/liburcu-call-rcu-data-alignment.md):
https://bugs.lttng.org/projects/urcu, patch to review.lttng.org or a PR on
the GitHub mirror. Search bugs.lttng.org and lttng-dev by hand for an
existing report first, and re-check master: the file was byte-identical
between v0.15.7 and master a6df537f on 2026-11-18 (decision 0002), but that
check predates this draft. After filing, record the ticket URL in decision
0015.

Results below were produced on 2026-11-30 with the files in
build/tmp/urcu-report/ (not committed; rebuild with the commands given).
-->

Subject: rcu_barrier(): no acquire ordering between completed callbacks and the caller

**Affected versions:** 0.15.7 (tag v0.15.7, commit
bbc6bc94901aebe6380e4e798858b995a8d3fd5d), `src/urcu-call-rcu-impl.h:943-948`.

**Arch / configuration:** x86-64 with `--enable-compiler-atomic-builtins`:
missing in the C11 memory model, and ThreadSanitizer reports a race. Other
architectures: only ThreadSanitizer is affected (details below). No
misbehaviour on real hardware is claimed.

### Description

After `rcu_barrier()` returns, the caller usually touches or frees memory
that the callbacks it waited for wrote. It is the usual way to tear down an
object whose `call_rcu` callbacks point back at it. For that, the callbacks'
accesses must happen before the caller's.

The wait loop ends on a relaxed load:

```c
	for (;;) {
		uatomic_dec(&completion->futex);
		/* Decrement futex before reading barrier_count */
		cmm_smp_mb();
		if (!uatomic_load(&completion->barrier_count))	/* CMM_RELAXED */
			break;
		call_rcu_completion_wait(completion);
	}
	urcu_ref_put(&completion->ref, free_completion);
```

The release side is in place: each `_rcu_barrier_complete()` decrements
`barrier_count` with `uatomic_sub_return()`, a seq_cst RMW, after the
callbacks queued before it. The acquire side is missing. The full fence comes
*before* the load that observes 0. For fence-based synchronization
(C11 7.17.4p3, C++ [atomics.fences]p4), the acquire fence must be sequenced
*after* that load.

What follows the loop decides whether the caller gets an edge at all:

- **Builtins, not x86** (`builtins-generic.h`): `urcu_ref_put()` is
  `uatomic_sub_return()` with `CMM_SEQ_CST_FENCE`, which ends in
  `cmm_smp_mb()`, a seq_cst thread fence. That fence follows the load, so
  the model does have the edge, by accident of the reference count's
  implementation.
- **Without builtins** (`generic.h`): `urcu_ref_put()` is
  `__sync_add_and_fetch`, which GCC documents as a full barrier and which
  orders the later loads in hardware. These are legacy builtins, not C11
  atomics, so the C11 model says nothing either way.
- **Builtins on x86** (`builtins-x86.h`): `cmm_seq_cst_fence_after_atomic_rmw`
  is defined empty, since a `lock`-prefixed RMW is a full barrier in
  hardware. In the C11 model, a seq_cst RMW on `completion->ref` is not a
  fence for `barrier_count`. The only remaining edge is that same RMW chain
  on `ref`, and it exists only when the call_rcu thread's own
  `urcu_ref_put()` comes first in `ref`'s modification order. When the
  caller's comes first (the call_rcu thread still has to run
  `call_rcu_completion_wake_up()` before its own), there is no
  happens-before from the callbacks to the caller. In the reproducer
  below, that happens in at least one of 1,000 iterations in every run. x86 hardware (TSO)
  never reorders the later loads before the load of `barrier_count`, so
  this is a gap in the model, not a hardware bug.
- **ThreadSanitizer, any architecture:** TSan does not model standalone
  fences (GCC warns `-Wtsan` on `atomic_thread_fence`; liburcu wraps it in
  `_cmm_thread_fence_wrapper()` to silence that). Even where the model is
  satisfied, TSan sees no edge and reports a data race on any memory a
  callback touched and the caller touches after `rcu_barrier()`.

We hit it while tearing down a table whose `call_rcu` callbacks free into a
slab that the table's destructor then unmaps. TSan reported the callback's
last writes racing with the unmap. We now add our own release/acquire
counter on top of `rcu_barrier()`.

### Reproducer

```c
#include <stdio.h>
#include <stdlib.h>
#include <urcu/urcu-memb.h>

struct obj {
	struct rcu_head head;
	int done;	/* written by the callback, read after rcu_barrier() */
};

static void cb(struct rcu_head *head)
{
	struct obj *o = caa_container_of(head, struct obj, head);

	o->done = 1;
}

int main(void)
{
	int sum = 0;

	urcu_memb_register_thread();
	for (int i = 0; i < 1000; i++) {
		struct obj *o = calloc(1, sizeof(*o));

		if (!o)
			abort();
		urcu_memb_call_rcu(&o->head, cb);
		urcu_memb_barrier();
		sum += o->done;	/* must see 1 */
		free(o);
	}
	urcu_memb_unregister_thread();
	printf("%d\n", sum);
	return sum == 1000 ? 0 : 1;
}
```

Build liburcu 0.15.7 and the program with ThreadSanitizer (GCC 16.2.1, glibc,
x86-64):

```
./configure --disable-shared --enable-compiler-atomic-builtins \
    CFLAGS="-O2 -g -fsanitize=thread" LDFLAGS="-fsanitize=thread"
make && make install
gcc -std=gnu11 -O2 -g -fsanitize=thread repro.c \
    -lurcu-memb -lurcu-common -lpthread -o repro
```

Result: 5 of 5 runs exit with TSan's status 66 and report two races (the
program's own result is always 1000):

```
WARNING: ThreadSanitizer: data race
  Read of size 4 at 0x720800000010 by main thread:
    #0 main repro.c:34
  Previous write of size 4 at 0x720800000010 by thread T1:
    #0 cb repro.c:19
    #1 call_rcu_thread src/urcu-call-rcu-impl.h:393

WARNING: ThreadSanitizer: data race
  Write of size 8 at 0x720800000000 by main thread:
    #0 free
    #1 main repro.c:35
  Previous atomic read of size 8 at 0x720800000000 by thread T1:
    #0 ___cds_wfcq_next include/urcu/static/wfcqueue.h:344
    #1 ___cds_wfcq_next_blocking include/urcu/static/wfcqueue.h:373
    #2 call_rcu_thread src/urcu-call-rcu-impl.h:387
```

The second report is the call_rcu thread's last read of the `rcu_head` (its
queue link) against the caller's `free()`. It is the same missing edge.

### Proposed fix

```diff
--- src/urcu-call-rcu-impl.h
+++ src/urcu-call-rcu-impl.h
@@ -943,7 +943,7 @@ void rcu_barrier(void)
 		uatomic_dec(&completion->futex);
 		/* Decrement futex before reading barrier_count */
 		cmm_smp_mb();
-		if (!uatomic_load(&completion->barrier_count))
+		if (!uatomic_load(&completion->barrier_count, CMM_ACQUIRE))
 			break;
 		call_rcu_completion_wait(completion);
 	}
```

Reading 0 now reads from the last decrement, which lies in the release
sequence of every decrement, so every callback (each sequenced before its
thread's decrement) happens before `rcu_barrier()` returns. That holds in
the model on every architecture, and TSan sees it. Cost: none on x86-64
(an acquire load is a plain `mov`); on AArch64 an `ldar` instead of `ldr`,
once per `rcu_barrier()`.

With this change, and nothing else changed (same toolchain and flags),
the reproducer gives 5 of 5 clean runs (exit 0, no reports).

The other flavours share this implementation through
`urcu-call-rcu-impl.h`, so one change covers them all. A comment in
`rcu_barrier()`'s documentation stating the guarantee ("callbacks'
effects are visible to the caller on return") would make the contract
explicit.
