// Feature 3 §11.1 randomized traces: random inputs at random times, both
// intents, with and without an endpoint and a persistent keepalive; P1 to
// P10 checked after every step (tests/lifecycle/sim.hpp).
//
// The spec's run is 10^6 traces of up to 2,000 inputs. That is about 10^9
// steps, so the count comes from STYX_LIFECYCLE_TRACES: the release preset
// registers a run with 10^6 (label `lifecycle-long`); every preset runs
// 2,000.

#include "random_trace.hpp"
#include "sim.hpp"

#include "styx/core/types.hpp"

#include <gtest/gtest.h>

#include <cstdlib>
#include <string>

namespace styx::lifecycle {
namespace {

using testing::Sim;

u64 trace_count()
{
    // NOLINTNEXTLINE(concurrency-mt-unsafe): read once, before any thread exists
    char const* v = std::getenv("STYX_LIFECYCLE_TRACES");
    return v != nullptr ? std::strtoull(v, nullptr, 10) : 2'000;
}

// Runs trace `seed`; returns the violation, or an empty string.
std::string run_trace(u64 seed)
{
    Sim sim = testing::random_sim(seed);
    testing::drive_random(sim, seed);
    if (sim.violation()) {
        return "seed " + std::to_string(seed) + ": " + sim.violation().what;
    }
    return {};
}

TEST(LifecycleProperties, RandomTracesKeepP1ToP10)
{
    u64 const n = trace_count();
    u64 failures = 0;
    for (u64 seed = 1; seed <= n; ++seed) {
        std::string const bad = run_trace(seed);
        if (!bad.empty()) {
            ADD_FAILURE() << bad;
            if (++failures == 10) {
                break;
            }
        }
    }
}

} // namespace
} // namespace styx::lifecycle
