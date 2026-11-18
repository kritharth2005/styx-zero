<!--
DRAFT, not filed. Owner review required before filing (decision 0002).
Destination: https://bugs.lttng.org/projects/urcu (the GitHub mirror has
issues disabled); the patch can also go to review.lttng.org or a PR on the
GitHub mirror. lttng-dev, Gerrit and GitHub showed no existing report
(2026-11-18); bugs.lttng.org blocks automated search, so check it by hand
first. After filing, record the ticket URL in
docs/decisions/0002-liburcu-vendoring.md.
-->

Subject: call_rcu_data_init() allocates over-aligned struct call_rcu_data with malloc()

**Affected versions:** 0.15.7 (tag v0.15.7, commit bbc6bc94901aebe6380e4e798858b995a8d3fd5d).
Still present on master at commit a6df537ffa987b8c68601be24ef17cf937d389c1
(2026-11-17, "rculfhash: set resize_initiated before queuing the resize work")
and on stable-0.15 at 34291578, checked 2026-11-18: the `malloc()` is at
`src/urcu-call-rcu-impl.h:446` and the `__aligned__(CAA_CACHE_LINE_SIZE)` at
line 58.

**Arch:** x86-64 (any arch where CAA_CACHE_LINE_SIZE > alignof(max_align_t))

### Description

`struct call_rcu_data` is declared `__attribute__((__aligned__(CAA_CACHE_LINE_SIZE)))`
(`src/urcu-call-rcu-impl.h:58`), which is 128 bytes on x86. `call_rcu_data_init()`
allocates it with `malloc(sizeof(*crdp))` (`src/urcu-call-rcu-impl.h:446`). `malloc()`
only guarantees `alignof(max_align_t)` (16 on x86-64 glibc), so the object is
usually misaligned for its type.

Converting the returned pointer to `struct call_rcu_data *` when it is not
correctly aligned for that type is undefined behaviour (C11 6.3.2.3p7). The compiler may assume 128-byte alignment
when emitting code for the struct (for example, aligned vector stores when
zeroing it with wider ISA flags or under LTO). We found no miscompilation in
current builds; the report is about the latent UB and sanitizer noise.

### Reproducer

```c
#include <stdio.h>
#include <stdlib.h>
#include <urcu/urcu-memb.h>

static void cb(struct rcu_head *head) { free(head); }

int main(void)
{
	urcu_memb_register_thread();
	urcu_memb_call_rcu(malloc(sizeof(struct rcu_head)), cb);
	urcu_memb_unregister_thread();
	urcu_memb_barrier();
	puts("done");
	return 0;
}
```

Build liburcu 0.15.7 and the program with UBSan's alignment check (GCC 16.2.1, glibc):

```
CFLAGS="-O2 -g -fsanitize=alignment -fno-sanitize-recover=alignment" \
LDFLAGS="-fsanitize=alignment" ./configure --disable-shared && make && make install
gcc -O2 -g -fsanitize=alignment -fno-sanitize-recover=alignment repro.c \
    -lurcu-memb -lurcu-common -lpthread -o repro
```

Result (5 of 5 runs):

```
src/urcu-call-rcu-impl.h:450:2: runtime error: member access within misaligned
address 0x55abb8940040 for type 'struct call_rcu_data', which requires 128 byte alignment
```

### Proposed fix

```diff
--- src/urcu-call-rcu-impl.h
+++ src/urcu-call-rcu-impl.h
@@ -443,9 +443,13 @@ static void call_rcu_data_init(struct call_rcu_data **crdpp,
 	int ret;
 	sigset_t newmask, oldmask;
 
-	crdp = malloc(sizeof(*crdp));
-	if (crdp == NULL)
-		urcu_die(errno);
+	/*
+	 * struct call_rcu_data is aligned on CAA_CACHE_LINE_SIZE, which can
+	 * exceed what malloc guarantees (alignof(max_align_t)).
+	 */
+	ret = posix_memalign((void **) &crdp, __alignof__(*crdp), sizeof(*crdp));
+	if (ret)
+		urcu_die(ret);
 	memset(crdp, '\0', sizeof(*crdp));
```

The existing `free(crdp)` in `call_rcu_data_free()` remains valid for
`posix_memalign()` memory. With this change, the reproducer no longer reports
line 450, nor any of the later member accesses through `crdp`. In
`-fsanitize-recover=alignment` mode, those accesses account for most of the
45 distinct report sites seen without the fix.

Separately, UBSan also flags a few idioms that form a member address on a
non-object without dereferencing it. Examples are `cds_list_for_each_entry`
ending on the static `call_rcu_data_list` head (line 927), `urcu.c:254` and
`CDS_WFS_END` in `wfstack.h:145`. Whether line 927 fires depends on where the
list head lands in `.bss`, so with `-fno-sanitize-recover` the fixed
reproducer may halt there instead. Those are not part of this report.
