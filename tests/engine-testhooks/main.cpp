// styx-engine-testhooks: styx-engine plus its test hooks (feature 2 A5,
// §10). Test-only; never installed, never built in a Release configuration.

#include "hooks.hpp"

#include "styx/engine/engine.hpp"
#include "styx/engine/inject.hpp"
#include "styx/session/inject.hpp"

#include "../netns/netns_util.hpp"

#include <cstdlib>
#include <exception>
#include <fstream>
#include <iostream>
#include <span>
#include <stdexcept>
#include <string>

namespace {

std::string read_line(std::string const& path)
{
    std::ifstream in(path);
    std::string line;
    if (!std::getline(in, line)) {
        throw std::runtime_error("cannot read " + path);
    }
    return line;
}

} // namespace

int main(int argc, char** argv)
{
    std::set_terminate([] { std::abort(); });
    try {
        auto split = styx::testhooks::split_args(std::span(argv, static_cast<std::size_t>(argc)));
        if (!styx::testhooks::arm_faults(split.hooks)) {
            throw std::runtime_error("no memory for the nonce log");
        }
        styx::testhooks::arm_flow_order(split.hooks);
        styx::session::null_aead = split.hooks.null_aead;
        styx::engine::steal_always = split.hooks.steal_always;
        styx::engine::churn_every_s = split.hooks.churn_every_s;
        styx::engine::churn_count = split.hooks.churn_count;
        styx::engine::hello_every_s = split.hooks.hello_every_s;
        styx::engine::fixed_path = split.hooks.fixed_path;
        styx::engine::pmtu_raise_s = split.hooks.pmtu_raise_s;
        styx::engine::path_change_on_hup = split.hooks.path_change_on_hup;
        styx::testhooks::EphemeralRandom rng;
        if (split.hooks.ephemeral_file) {
            rng.fix_next_ephemeral(styx::netns::decode_key(read_line(*split.hooks.ephemeral_file)));
        }
        int const rc = styx::engine::run(split.engine_argv, rng);
        styx::testhooks::report_flow_order();
        if (!styx::testhooks::write_nonce_log(split.hooks)) {
            return rc == 0 ? 1 : rc;
        }
        return rc;
    } catch (std::exception const& e) {
        std::cerr << "styx-engine-testhooks: " << e.what() << '\n';
        return 2;
    }
}
