// libFuzzer target for the lifecycle automaton (feature 3 §11.4): drives
// step() through the test simulation (tests/lifecycle/sim.hpp) from fuzzer
// bytes and traps on any violation of P1 to P10. An internal invariant
// failure aborts through STYX_ASSERT.
//
// Bytes 0 to 3: persistent keepalive (none, 1 s, 25 s), probe (0, 20, 30,
// 40 s), endpoint, and the seed of the entropy values. Then two bytes per
// step: a time gap (6 bits of count, 2 bits of scale: 1 ms, 100 ms, 1 s,
// 10 s) and a move (every environment input, and time moved to the pending
// deadline or one tick either side of it).

#include "sim.hpp"

#include "styx/core/time.hpp"
#include "styx/core/types.hpp"
#include "styx/lifecycle/automaton.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

extern "C" int LLVMFuzzerTestOneInput(std::uint8_t const* data, std::size_t size)
{
    using namespace styx;
    using namespace styx::lifecycle;
    std::span<u8 const> const in{data, size};
    if (in.size() < 4) {
        return 0;
    }
    constexpr std::array<u16, 3> keepalives{0, 1, 25};
    constexpr std::array<u16, 4> probes{0, 20, 30, 40};
    constexpr u8 count_mask = 0x3f; // the gap byte: 6 bits of count ...
    constexpr u8 scale_shift = 6;   // ... and 2 bits of scale
    constexpr std::array<i64, 4> scales{ns_per_ms, 100 * ns_per_ms, ns_per_s, 10 * ns_per_s};
    Config cfg;
    cfg.persistent_keepalive_s = keepalives.at(in[0] % keepalives.size());
    cfg.probe_after_s = probes.at(in[1] % probes.size());
    testing::Sim sim(in[3], cfg, (in[2] & 1U) != 0);
    for (usize i = 4; i + 1 < in.size() && !sim.violation(); i += 2) {
        sim.advance(static_cast<i64>(in[i] & count_mask) * scales.at(in[i] >> scale_shift));
        (void)sim.explore(in[i + 1] % testing::Sim::explore_moves);
    }
    if (sim.violation()) {
        __builtin_trap();
    }
    return 0;
}
