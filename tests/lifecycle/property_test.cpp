// Feature 3 §11.1 randomized traces: random inputs at random times, both
// intents, with and without an endpoint and a persistent keepalive; P1 to
// P10 checked after every step (tests/lifecycle/sim.hpp).
//
// The spec's run is 10^6 traces of up to 2,000 inputs. That is about 10^9
// steps, so the count comes from STYX_LIFECYCLE_TRACES: the release preset
// registers a run with 10^6 (label `lifecycle-long`); every preset runs
// 2,000.

#include "sim.hpp"

#include "styx/core/time.hpp"
#include "styx/core/types.hpp"
#include "styx/lifecycle/automaton.hpp"

#include <gtest/gtest.h>

#include <array>
#include <cstdlib>
#include <string>

namespace styx::lifecycle {
namespace {

using testing::Rng;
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
    Rng pick(seed ^ 0xa5a5'5a5a'1234'5678ULL);
    Config cfg;
    // Persistent keepalive: 25 s, 1 s or none (twice as likely).
    constexpr std::array<u16, 4> keepalives{25, 1, 0, 0};
    cfg.persistent_keepalive_s = keepalives.at(pick.below(keepalives.size()));
    if (pick.chance(4)) {
        cfg.probe_after_s = static_cast<u16>(pick.below(3) * 20);
    }
    bool const endpoint = !pick.chance(4);
    Sim sim(seed, cfg, endpoint);
    sim.set_intent(pick.chance(2) ? Intent::always_on : Intent::on_demand);
    u64 const inputs = 1 + pick.below(2'000);
    for (u64 i = 0; i < inputs && !sim.violation(); ++i) {
        // Mostly short gaps, sometimes long ones, so every timer gets reached.
        u64 const r = pick.below(100);
        i64 dt = 0;
        if (r < 60) {
            dt = static_cast<i64>(pick.below(2'000)) * ns_per_ms;
        } else if (r < 90) {
            dt = static_cast<i64>(pick.below(30)) * ns_per_s;
        } else {
            dt = static_cast<i64>(pick.below(600)) * ns_per_s;
        }
        sim.advance(dt);
        sim.event(static_cast<u32>(pick.below(Sim::event_kinds)));
    }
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
