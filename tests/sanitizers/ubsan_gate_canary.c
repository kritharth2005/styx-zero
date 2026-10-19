/*
 * Canary for the liburcu UBSan exemption (decision 0002). Compiled with the
 * same recoverable-alignment flag as liburcu, it performs a misaligned member
 * access in a function that is NOT in ubsan-liburcu.supp. The test passes
 * only if UBSan reports it and halts before the process continues.
 */
#include <stdint.h>
#include <stdio.h>

struct __attribute__((aligned(64))) wide {
    int x;
};

static int __attribute__((noinline)) read_wide(struct wide const* w)
{
    return w->x;
}

int main(void)
{
    static unsigned char buf[256] __attribute__((aligned(64)));
    uintptr_t volatile offset = 8; /* volatile: keep the misalignment opaque */
    /* The misaligned cast is the point of this test. */
    /* NOLINTNEXTLINE(bugprone-casting-through-void) */
    struct wide const* w = (struct wide const*)(void const*)(buf + offset);
    int const v = read_wide(w);
    printf("CANARY-CONTINUED %d\n", v);
    return 0;
}
