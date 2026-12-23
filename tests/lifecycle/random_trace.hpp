#pragma once

// One randomized trace (§11.1): a configuration and a sequence of inputs
// at random times, both chosen from a seed. Used by the property test and
// by the trace dumper for the differential test.

#include "sim.hpp"

#include "styx/core/time.hpp"
#include "styx/core/types.hpp"
#include "styx/lifecycle/automaton.hpp"

#include <array>

namespace styx::lifecycle::testing {

// The configuration for trace `seed`: persistent keepalive 25 s, 1 s or
// none (twice as likely); sometimes a probe of 0, 20 or 40 s; an endpoint
// three times in four.
inline Sim random_sim(u64 seed)
{
    Rng pick(seed ^ 0xa5a5'5a5a'1234'5678ULL);
    Config cfg;
    constexpr std::array<u16, 4> keepalives{25, 1, 0, 0};
    cfg.persistent_keepalive_s = keepalives.at(static_cast<usize>(pick.below(keepalives.size())));
    if (pick.chance(4)) {
        cfg.probe_after_s = static_cast<u16>(pick.below(3) * 20);
    }
    bool const endpoint = !pick.chance(4);
    return Sim(seed, cfg, endpoint);
}

// Drives `sim` through up to 2,000 inputs, stopping at a violation.
inline void drive_random(Sim& sim, u64 seed)
{
    Rng pick(seed ^ 0x5a5a'a5a5'8765'4321ULL);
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
}

} // namespace styx::lifecycle::testing
