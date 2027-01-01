#include "styx/engine/peers.hpp"

#include "styx/core/time.hpp"
#include "styx/engine/config.hpp"
#include "styx/engine/runtime.hpp"
#include "styx/engine/shared.hpp"

#include <netinet/in.h>

#include <atomic>

namespace styx::engine {

bool configure_slot(Runtime& rt, PeerId slot, PeerConfig const& pc, MonoTime now) noexcept
{
    PeerTable& peers = *rt.peers;
    PeerTable::Immutable& im = peers.configure(slot);
    im.public_key = pc.public_key;
    im.owner = PeerTable::owner_of(slot, rt.workers);
    im.persistent_keepalive_s = pc.persistent_keepalive_s;
    im.intent = pc.intent;
    im.probe_after_s = pc.probe_after_s;
    im.path_mtu = pc.path_mtu;
    peers.endpoint(slot).store(pc.endpoint.value_or(sockaddr_in6{}));
    peers.clear_activity(slot, now);
    peers.control(slot).removed.store(0, std::memory_order_relaxed);
    rt.handshake->stage_peer(slot, pc.public_key, pc.psk.bytes());
    return rt.sessions->set_allowed_ips(slot, pc.allowed_ips);
}

} // namespace styx::engine
