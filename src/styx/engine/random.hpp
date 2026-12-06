#pragma once

// The engine's random source (feature 2 §10, CF-3).
//
// styx-engine constructs exactly this type and nothing else. There is no
// build option, flag or config key that selects another RandomSource:
// tests that need fixed randomness use the separate styx-engine-testhooks
// program, which passes its own source to engine::run(). The release-audit
// tests check that this alias is SystemRandom and that no other source is
// linked into the release binary.

#include "styx/session/random.hpp"

namespace styx::engine {

using Random = session::SystemRandom;

} // namespace styx::engine
