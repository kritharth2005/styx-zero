#pragma once

// styx-engine's start path (feature 2 §8.1), shared by the styx-engine
// program and the test-only styx-engine-testhooks program.

#include "styx/session/random.hpp"

#include <span>

namespace styx::engine {

// Runs the engine until it is told to stop, and returns the process exit
// code (engine/exit_code.hpp). `argv` is main()'s. `rng` is the engine's
// randomness: styx-engine passes engine::Random (SystemRandom); only the
// testhooks program passes anything else.
//
// Every step runs on every start (boot, crash restart, upgrade), is
// idempotent, and either succeeds or returns with a log line naming it.
[[nodiscard]] int run(std::span<char* const> argv, session::RandomSource& rng) noexcept;

} // namespace styx::engine
