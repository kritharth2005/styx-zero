// Feature 3 §11.1 bounded exhaustive explorer: from a disabled peer, every
// move (each environment input, and time moved to each pending deadline,
// one tick either side of it, and 1 s and 20 s on) at every reached state,
// breadth first to a fixed depth, with visited states hashed
// (Sim::fingerprint). P1 to P10 are checked after every step, as in the
// randomized traces. Jitter is fixed at its maximum, the worst case for
// the time bounds.
//
// The spec's run is depth 40 in the release preset (label
// lifecycle-long), under 10 minutes; every preset runs depth
// STYX_LIFECYCLE_EXPLORE_DEPTH, 12 by default. STYX_LIFECYCLE_EXPLORE_TRACE
// prints the new states found at each depth.
//
// The visited set is keyed on an abstraction (Sim::fingerprint): what each
// condition is due in, bucketed at the thresholds the rules use. Every
// state reached is concrete and checked in full; the key only decides which
// states are expanded further, so any violation reported is real.

#include "sim.hpp"

#include "styx/core/types.hpp"
#include "styx/lifecycle/automaton.hpp"

#include <gtest/gtest.h>

#include <chrono>
#include <cstdlib>
#include <iostream>
#include <string>
#include <unordered_set>
#include <utility>
#include <vector>

namespace styx::lifecycle {
namespace {

using testing::Sim;

u32 explore_depth()
{
    // NOLINTNEXTLINE(concurrency-mt-unsafe): read once, before any thread exists
    char const* v = std::getenv("STYX_LIFECYCLE_EXPLORE_DEPTH");
    return v != nullptr ? static_cast<u32>(std::strtoul(v, nullptr, 10)) : 12;
}

struct Explored {
    u64 states = 0;
    u64 steps = 0;
    u32 depth = 0;
    std::string violation;
};

Explored explore(Config cfg, bool endpoint, u32 depth)
{
    Explored r;
    // NOLINTNEXTLINE(concurrency-mt-unsafe): read once, before any thread exists
    bool const trace = std::getenv("STYX_LIFECYCLE_EXPLORE_TRACE") != nullptr;
    Sim root(1, cfg, endpoint);
    root.make_deterministic(0xffff);
    std::unordered_set<u64> seen{root.fingerprint()};
    std::vector<Sim> frontier{root};
    std::vector<Sim> next;
    for (; r.depth < depth && !frontier.empty(); ++r.depth) {
        next.clear();
        for (Sim const& from : frontier) {
            for (u32 m = 0; m < Sim::explore_moves; ++m) {
                Sim to = from;
                if (!to.explore(m)) {
                    continue;
                }
                r.steps += to.steps() - from.steps();
                if (to.violation()) {
                    r.violation = "move " + std::to_string(m) + " at depth " +
                                  std::to_string(r.depth + 1) + ": " + to.violation().what;
                    return r;
                }
                if (seen.insert(to.fingerprint()).second) {
                    next.push_back(std::move(to));
                }
            }
        }
        std::swap(frontier, next);
        if (trace) {
            std::cout << "  depth " << r.depth + 1 << ": " << frontier.size() << " new\n"
                      << std::flush;
        }
    }
    r.states = seen.size();
    return r;
}

TEST(LifecycleExplorer, EveryReachableStateKeepsP1ToP10)
{
    u32 const depth = explore_depth();
    u64 total = 0;
    auto const start = std::chrono::steady_clock::now();
    for (bool const endpoint : {true, false}) {
        for (u16 const keepalive : {u16{0}, u16{25}}) {
            Config cfg;
            cfg.persistent_keepalive_s = keepalive;
            Explored const r = explore(cfg, endpoint, depth);
            ASSERT_TRUE(r.violation.empty())
                << "endpoint " << endpoint << ", keepalive " << keepalive << ": " << r.violation;
            std::cout << "explorer: endpoint " << endpoint << ", keepalive " << keepalive
                      << ": depth " << r.depth << ", " << r.states << " states, " << r.steps
                      << " steps\n";
            total += r.states;
        }
    }
    auto const secs = std::chrono::duration<double>(std::chrono::steady_clock::now() - start);
    std::cout << "explorer: depth " << depth << ", " << total << " states in " << secs.count()
              << " s\n";
    ::testing::Test::RecordProperty("states", std::to_string(total));
}

} // namespace
} // namespace styx::lifecycle
