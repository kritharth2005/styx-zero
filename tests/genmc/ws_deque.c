// Every pushed element is taken or stolen exactly once, in every execution
// GenMC finds: an owner that pushes and takes, two thieves.
#include "handoff.h"

#define N 3

static _Atomic int got[N];

static void* thief(void* arg)
{
    (void)arg;
    for (int i = 0; i < 2; ++i) {
        int v = steal();
        if (v >= 0) {
            atomic_fetch_add_explicit(&got[v], 1, memory_order_relaxed);
        }
    }
    return NULL;
}

int main(void)
{
    pthread_t a;
    pthread_t b;
    pthread_create(&a, NULL, thief, NULL);
    pthread_create(&b, NULL, thief, NULL);
    for (int i = 0; i < N; ++i) {
        assert(push(i));
    }
    for (int v = take(); v != EMPTY; v = take()) {
        atomic_fetch_add_explicit(&got[v], 1, memory_order_relaxed);
    }
    pthread_join(a, NULL);
    pthread_join(b, NULL);
    for (int i = 0; i < N; ++i) {
        assert(atomic_load_explicit(&got[i], memory_order_relaxed) == 1);
    }
    return 0;
}
