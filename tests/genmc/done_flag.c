// The owner opens a slot (plain job bytes), pushes its id; a thief steals it,
// reads the job, writes the result and marks it done (release). The owner sees
// the job's input in the thief and the result once it reads done (acquire).
#include "handoff.h"

enum { free_state, open_state, done_state };

static int job_in[2];
static int job_out[2];
static _Atomic int state[2];

static void run(int s)
{
    assert(atomic_load_explicit(&state[s], memory_order_relaxed) == open_state);
    assert(job_in[s] == 10 + s);
    job_out[s] = job_in[s] * 2;
    atomic_store_explicit(&state[s], done_state, memory_order_release);
}

static void* thief(void* arg)
{
    (void)arg;
    int s = steal();
    if (s >= 0) {
        run(s);
    }
    return NULL;
}

int main(void)
{
    pthread_t a;
    pthread_create(&a, NULL, thief, NULL);
    for (int s = 0; s < 2; ++s) {
        job_in[s] = 10 + s;
        atomic_store_explicit(&state[s], open_state, memory_order_relaxed);
        assert(push(s));
    }
    for (int s = take(); s != EMPTY; s = take()) {
        run(s);
    }
    // Retire: wait for each slot's flag, then read its output.
    for (int s = 0; s < 2; ++s) {
        while (atomic_load_explicit(&state[s], memory_order_acquire) != done_state) {
        }
        assert(job_out[s] == 2 * (10 + s));
    }
    pthread_join(a, NULL);
    return 0;
}
