// Pull counting and park/wake (experiment 0064): the owner pushes and never
// takes, waking a helper while waiting jobs exceed twice the pullers. A
// helper pulls until the deque is empty, then parks. Every job is stolen,
// or a ring is still pending for a sleeper: no lost wake-up. Helper 0
// starts awake and uncounted, as a busy worker that steals between passes.
#include "handoff.h"

#define N 3
#define H 2
#define ROUNDS 4

static _Atomic int pulling;
static _Atomic int sleeping[H] = {0, 1};
static _Atomic int bell[H];
static _Atomic int got[N];

static long depth(void)
{
    return atomic_load_explicit(&bottom_, memory_order_relaxed) -
           atomic_load_explicit(&top_, memory_order_relaxed);
}

static void maybe_wake(void)
{
    int p = atomic_fetch_add_explicit(&pulling, 0, memory_order_seq_cst); // as the engine
    if (depth() <= 2L * p) {
        return;
    }
    for (int h = 0; h < H; ++h) {
        if (!atomic_load_explicit(&sleeping[h], memory_order_seq_cst)) {
            continue;
        }
        if (atomic_compare_exchange_strong_explicit(&pulling, &p, p + 1, memory_order_seq_cst,
                                                    memory_order_relaxed) &&
            atomic_exchange_explicit(&bell[h], 1, memory_order_acq_rel)) {
            atomic_fetch_sub_explicit(&pulling, 1, memory_order_seq_cst); // rung, not yet awake
        }
        return;
    }
}

static bool queued(void)
{
    return atomic_load_explicit(&top_, memory_order_seq_cst) <
           atomic_load_explicit(&bottom_, memory_order_seq_cst);
}

static int steal_retry(void)
{
    int v = steal();
    return v == LOST ? steal() : v;
}

static void* helper(void* arg)
{
    int const h = (int)(long)arg;
    bool pull = false;
    bool awake = h == 0;
    bool more = false; // the last round ended wanting another
    for (int r = 0; r < ROUNDS; ++r) {
        more = true;
        if (pull) { // a busy pass also announces a sleep (epoll with no timeout)
            atomic_store_explicit(&sleeping[h], 1, memory_order_seq_cst);
            atomic_store_explicit(&sleeping[h], 0, memory_order_relaxed);
            if (atomic_exchange_explicit(&bell[h], 0, memory_order_acquire)) {
                atomic_fetch_sub_explicit(&pulling, 1, memory_order_seq_cst); // counted twice
            }
        }
        if (!awake) {
            if (!atomic_exchange_explicit(&bell[h], 0, memory_order_acquire)) {
                more = false;
                break; // parked: a later ring stays pending
            }
            atomic_store_explicit(&sleeping[h], 0, memory_order_relaxed);
            awake = pull = true; // the waker counted it
        }
        int v = steal_retry();
        if (v >= 0) {
            atomic_fetch_add_explicit(&got[v], 1, memory_order_relaxed);
            if (!pull) {
                atomic_fetch_add_explicit(&pulling, 1, memory_order_seq_cst);
                pull = true;
            }
            continue;
        }
        if (v == LOST) {
            continue;
        }
        if (pull) { // empty: announce the sleep, stop pulling, look once more
            atomic_store_explicit(&sleeping[h], 1, memory_order_seq_cst);
            atomic_fetch_sub_explicit(&pulling, 1, memory_order_seq_cst);
            pull = false;
            if (queued()) {
                atomic_store_explicit(&sleeping[h], 0, memory_order_relaxed);
                continue;
            }
        }
        awake = false;
        more = false;
        if (atomic_load_explicit(&bell[h], memory_order_relaxed)) {
            more = true;
        }
    }
    if (more) {
        return (void*)1; // the model stops here, short of the next round
    }
    if (pull) {
        return (void*)1;
    }
    return NULL;
}

int main(void)
{
    pthread_t t[H];
    for (long h = 0; h < H; ++h) {
        pthread_create(&t[h], NULL, helper, (void*)h);
    }
    for (int i = 0; i < N; ++i) {
        assert(push(i));
        maybe_wake();
    }
    bool unfinished = false;
    for (int h = 0; h < H; ++h) {
        void* r = NULL;
        pthread_join(t[h], &r);
        unfinished = unfinished || r != NULL;
    }
    bool all = true;
    for (int i = 0; i < N; ++i) {
        int g = atomic_load_explicit(&got[i], memory_order_relaxed);
        assert(g <= 1);
        all = all && g == 1;
    }
    bool pending = false;
    for (int h = 0; h < H; ++h) {
        pending = pending || atomic_load_explicit(&bell[h], memory_order_relaxed);
    }
    assert(all || pending || unfinished);
    int bells = 0;
    for (int h = 0; h < H; ++h) {
        if (atomic_load_explicit(&bell[h], memory_order_relaxed)) {
            ++bells;
        }
    }
    // No count leaks: once every helper parked, only pending rings hold one.
    assert(unfinished || atomic_load_explicit(&pulling, memory_order_relaxed) == bells);
    return 0;
}
