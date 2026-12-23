#include "styx/engine/shared.hpp"

#include "styx/core/assert.hpp"
#include "styx/core/time.hpp"
#include "styx/core/types.hpp"
#include "styx/engine/inject.hpp"
#include "styx/proto/messages.hpp"
#include "styx/session/allowed_ips.hpp"
#include "styx/session/sessions.hpp"

#include <algorithm>
#include <atomic>
#include <memory>
#include <optional>
#include <span>

namespace styx::engine {

// NOLINTNEXTLINE(bugprone-easily-swappable-parameters): named at its one call
PeerTable::PeerTable(usize peers, u32 workers)
    : workers_(workers)
    , immutable_(peers)
    , endpoints_(std::make_unique<Endpoint[]>(peers))    // NOLINT(*-avoid-c-arrays)
    , activity_(std::make_unique<PeerActivity[]>(peers)) // NOLINT(*-avoid-c-arrays)
    , control_(std::make_unique<PeerControl[]>(peers))   // NOLINT(*-avoid-c-arrays)
{
    STYX_ASSERT(workers >= 1);
}

void PeerTable::clear_activity(MonoTime now) noexcept
{
    u32 const never = never_tick(now);
    for (usize i = 0; i < size(); ++i) {
        PeerActivity& a = activity_[i];
        for (std::atomic<u32>* f :
             {&a.last_rx, &a.last_data_rx, &a.last_tx, &a.last_data_tx, &a.tx_first_since_rx}) {
            f->store(never, std::memory_order_relaxed);
        }
    }
}

bool InstallGateState::allows(void const* ctx, PeerId peer, bool initiator) noexcept
{
    auto const& g = *static_cast<InstallGateState const*>(ctx);
    // The handshake is consumed and its keypair about to be installed
    // (§6.4): the last point at which a Disable can still stop it.
    at_handshake_step(HandshakeStep::install_check, static_cast<u32>(peer),
                      initiator ? g.initiated_epoch.at(static_cast<usize>(peer)) : 0);
    PeerControl const& c = g.peers->control(peer);
    if (c.enabled.load(std::memory_order_acquire) == 0) {
        return false;
    }
    return !initiator || g.initiated_epoch.at(static_cast<usize>(peer)) ==
                             c.epoch.load(std::memory_order_acquire);
}

usize index_table_live_for(usize max_peers, u32 workers) noexcept
{
    // A peer holds at most indices_per_peer indices at once, so an owner
    // worker's peers hold at most per_owner. They may use only the slots
    // whose low byte b has b % W == owner: at least floor(256 / W) of every
    // 256 consecutive slots once the table has 256 or more slots. The table
    // has 4 x live slots (rounded up), so live >= per_owner x 256 /
    // floor(256 / W) keeps that share at most a quarter full, as the
    // unfiltered table is (IndexTable's draw bound).
    usize const per_owner =
        session::SessionTable::indices_per_peer * ((max_peers + workers - 1) / workers);
    usize const share = 256 / workers;
    usize const filtered = ((per_owner * 256) + share - 1) / share;
    usize const at_least_256_slots = 64;
    return std::max(
        {session::SessionTable::indices_needed(max_peers), filtered, at_least_256_slots});
}

void RouteTable::add(session::IpPrefix const& prefix, PeerId peer)
{
    routes_.push_back(Route{.prefix = prefix, .peer = peer});
}

void RouteTable::finish()
{
    std::ranges::stable_sort(
        routes_, [](Route const& a, Route const& b) { return a.prefix.bits > b.prefix.bits; });
}

std::optional<PeerId> RouteTable::lookup(proto::IpFamily family,
                                         std::span<u8 const> destination) const noexcept
{
    for (Route const& r : routes_) {
        if (r.prefix.contains(family, destination)) {
            return r.peer;
        }
    }
    return std::nullopt;
}

} // namespace styx::engine
