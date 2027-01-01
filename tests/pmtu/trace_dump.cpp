// Writes simulated path MTU traces for the differential test (Feature 6 §9):
// tools/pmtu-model/replay.py replays them through the reference model.
//
// Usage: styx_pmtu_trace_dump FIRST_SEED COUNT OUTPUT_FILE

#include "sim.hpp"

#include "styx/core/types.hpp"

#include <cstdlib>
#include <fstream>
#include <iostream>
#include <span>
#include <string>

int main(int argc, char** argv)
{
    using namespace styx;
    std::span<char*> const args(argv, static_cast<usize>(argc));
    if (args.size() != 4) {
        std::cerr << "usage: styx_pmtu_trace_dump FIRST_SEED COUNT OUTPUT_FILE\n";
        return 2;
    }
    u64 const first = std::strtoull(args[1], nullptr, 10);
    u64 const count = std::strtoull(args[2], nullptr, 10);
    std::ofstream out(args[3]);
    std::string buf;
    for (u64 seed = first; seed < first + count; ++seed) {
        pmtu::testing::Sim sim(seed);
        sim.record_to(&buf);
        sim.run(400);
        if (!sim.violation().empty()) {
            std::cerr << "seed " << seed << ": " << sim.violation() << "\n";
            return 1;
        }
        out << buf;
        buf.clear();
    }
    return out ? 0 : 1;
}
