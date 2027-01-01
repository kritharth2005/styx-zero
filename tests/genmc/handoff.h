// C copies of WsDeque and the InflightTable done flag (Feature 5 §11.1),
// with the same memory orderings, for GenMC. Keep in step with the headers.
#include <assert.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>

#define CAP 4
#define MASK (CAP - 1)
#define EMPTY (-1)
#define LOST (-2)

static _Atomic long top_;
static _Atomic long bottom_;
static _Atomic int cells[CAP];

static bool push(int v)
{
    long b = atomic_load_explicit(&bottom_, memory_order_relaxed);
    long t = atomic_load_explicit(&top_, memory_order_acquire);
    if (b - t > MASK) {
        return false;
    }
    atomic_store_explicit(&cells[b & MASK], v, memory_order_relaxed);
    atomic_store_explicit(&bottom_, b + 1, memory_order_release);
    return true;
}

static int take(void)
{
    long b = atomic_load_explicit(&bottom_, memory_order_relaxed) - 1;
    atomic_store_explicit(&bottom_, b, memory_order_seq_cst);
    long t = atomic_load_explicit(&top_, memory_order_seq_cst);
    if (t > b) {
        atomic_store_explicit(&bottom_, b + 1, memory_order_relaxed);
        return EMPTY;
    }
    int v = atomic_load_explicit(&cells[b & MASK], memory_order_relaxed);
    if (t == b) {
        bool won = atomic_compare_exchange_strong_explicit(&top_, &t, t + 1, memory_order_seq_cst,
                                                           memory_order_relaxed);
        atomic_store_explicit(&bottom_, b + 1, memory_order_relaxed);
        if (!won) {
            return EMPTY;
        }
    }
    return v;
}

static int steal(void)
{
    long t = atomic_load_explicit(&top_, memory_order_seq_cst);
    long b = atomic_load_explicit(&bottom_, memory_order_seq_cst);
    if (t >= b) {
        return EMPTY;
    }
    int v = atomic_load_explicit(&cells[t & MASK], memory_order_relaxed);
    if (!atomic_compare_exchange_strong_explicit(&top_, &t, t + 1, memory_order_seq_cst,
                                                 memory_order_relaxed)) {
        return LOST;
    }
    return v;
}
