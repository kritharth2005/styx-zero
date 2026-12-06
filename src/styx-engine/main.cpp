// styx-engine: the privileged daemon (feature 2). Release builds of this
// program are what the release-audit tests check (§10).

#include "styx/engine/engine.hpp"
#include "styx/engine/random.hpp"

#include <cstdlib>
#include <exception>
#include <span>

int main(int argc, char** argv)
{
    // §8.3: anything that reaches std::terminate aborts, with no unwinding.
    std::set_terminate([] { std::abort(); });
    styx::engine::Random rng;
    return styx::engine::run(std::span(argv, static_cast<std::size_t>(argc)), rng);
}
