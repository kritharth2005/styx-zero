#pragma once

// The start path's steps 6, 7 and 9 (feature 2 §8.1). Each logs a line
// naming the step when it fails.

#include "styx/engine/config.hpp"
#include "styx/engine/runtime.hpp"
#include "styx/os/thread.hpp"
#include "styx/session/random.hpp"

#include <memory>
#include <vector>

namespace styx::engine {

// Step 6: allocates everything the threads share (secret slabs, rings,
// peer arrays, index table) and moves the config's secrets into locked
// memory. Step 7: opens the TUN queues and UDP sockets, attaches the
// steering program, sets the MTU and brings the link up. Null on failure.
[[nodiscard]] std::unique_ptr<Runtime> build_runtime(EngineConfig& cfg,
                                                     session::RandomSource& rng) noexcept;

// Step 9: starts the handshake thread, then the workers, and waits on the
// startup latch for at most 5 s (a missed deadline aborts). False if a
// thread reported a failure; the caller then stops the ones that started.
[[nodiscard]] bool start_threads(Runtime& rt, std::vector<os::Thread>& threads) noexcept;

// §8.2: sets the stop flag, rings every doorbell and joins the threads.
// A thread that has not returned within 1 s aborts the process, with a
// message naming it.
void stop_threads(Runtime& rt, std::vector<os::Thread>& threads) noexcept;

} // namespace styx::engine
