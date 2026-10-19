<!--
DRAFT, not filed. Owner review required before filing (decision 0002).
Destination: https://bugs.lttng.org/projects/urcu (the GitHub mirror has
issues disabled); the patch can also go to review.lttng.org or a PR on the
GitHub mirror. After filing, record the ticket URL in
docs/decisions/0002-liburcu-vendoring.md.
-->

Subject: call_rcu_data_init() allocates over-aligned struct call_rcu_data with malloc()

**Affected versions:** 0.15.7 (tag v0.15.7, commit bbc6bc94901aebe6380e4e798858b995a8d3fd5d).
Still present on master at commit 645fdc9b720606440a3b1ed74ad394e8eaad796b
(2026-07-28, "Use the official 'Autoconf-exception-macro' SPDX License ID"),
checked 2026-10-19: the `malloc()` is at `src/urcu-call-rcu-impl.h:446` and the
`__aligned__(CAA_CACHE_LINE_SIZE)` at line 58.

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
line 450.
