// Feature 2 §10, CF-3: styx-engine can only be built with the system random
// source. engine::Random is the one type the styx-engine program constructs
// (src/styx-engine/main.cpp); it is SystemRandom in every configuration,
// release included, with no option that changes it.

#include "styx/engine/random.hpp"
#include "styx/session/random.hpp"

#include <gtest/gtest.h>

#include <type_traits>

namespace styx::engine {
namespace {

static_assert(std::is_same_v<Random, session::SystemRandom>,
              "styx-engine must use the system random source (CF-3)");

TEST(ReleaseAuditRandom, EngineRandomIsSystemRandom)
{
    // The static_assert above is the check; this records that it compiled
    // in this configuration.
    EXPECT_TRUE((std::is_same_v<Random, session::SystemRandom>));
}

} // namespace
} // namespace styx::engine
