// libFuzzer target for the interim config parser (feature 2 §9.1, M4's
// fuzz gate). The parser runs as root on a local file, so it gets the same
// treatment as network parsers (feature 3 adds [StyxPeer]; seed
// styxpeer.conf): arbitrary bytes must never crash it, and
// whatever it accepts must respect the limits it promises.

#include "styx/engine/config.hpp"
#include "styx/engine/interim_config.hpp"
#include "styx/lifecycle/automaton.hpp"
#include "styx/os/tun.hpp"

#include <cstddef>
#include <cstdint>
#include <string_view>

namespace {

void check(bool ok)
{
    if (!ok) {
        __builtin_trap();
    }
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(std::uint8_t const* data, std::size_t size)
{
    using namespace styx;
    using namespace styx::engine;
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast): bytes as text
    std::string_view const text(reinterpret_cast<char const*>(data), size);
    auto const r = parse_config(text);
    if (!r) {
        check(!r.error().message.empty());
        return 0;
    }
    check(r->listen_port != 0);
    check(r->workers >= 1 && r->workers <= max_workers);
    check(r->max_peers >= 1 && r->max_peers <= max_max_peers);
    check(r->peers.size() <= r->max_peers);
    check(r->mtu >= min_mtu && r->mtu <= max_mtu);
    check(!r->interface_name.empty() && r->interface_name.size() <= os::max_interface_name);
    check(r->pool_small >= 1 && r->pool_large >= 1);
    for (auto const& p : r->peers) {
        for (auto const& a : p.allowed_ips) {
            check(a.bits <= 128);
        }
        // Feature 3 §10.1: [StyxPeer] values are within their enums.
        check(p.intent == lifecycle::Intent::disabled || p.intent == lifecycle::Intent::on_demand ||
              p.intent == lifecycle::Intent::always_on);
    }
    return 0;
}
