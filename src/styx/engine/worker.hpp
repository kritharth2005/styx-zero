#pragma once

// A worker thread (feature 2 §1, §6): owns one UDP socket of the reuseport
// group, one TUN queue, one buffer pool, and the receive stage (commit) of
// the peers it owns (§3). It never logs, never blocks except in epoll_wait,
// never allocates after it reports ready, and never touches the timer wheel.

#include "styx/core/types.hpp"
#include "styx/engine/runtime.hpp"

namespace styx::engine {

// Thread entry for worker `id`: names the thread "styx-w<id>", registers
// with RCU, builds its pool and scratch on this thread (NUMA first touch,
// §5.1), reports ready (or failure) on the startup latch, then runs the
// §6 loop until rt.stopping. A return while the engine is not stopping
// aborts (§1).
void run_worker(Runtime& rt, u32 id) noexcept;

} // namespace styx::engine
