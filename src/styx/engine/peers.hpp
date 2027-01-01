#pragma once

// Feature 5 §6.3: one peer's configuration into its slot, the same at startup
// and at run time (A2). Control thread, or the start path before threads.

#include "styx/core/time.hpp"
#include "styx/engine/config.hpp"
#include "styx/engine/runtime.hpp"
#include "styx/session/peer_id.hpp"

namespace styx::engine {

// Writes everything but the handshake half into `slot`, which no other thread
// can reach, and stages the key for HandshakeEngine::add_staged. False if the
// allowed IPs ran out of memory: the caller then removes the peer.
[[nodiscard]] bool configure_slot(Runtime& rt, PeerId slot, PeerConfig const& pc,
                                  MonoTime now) noexcept;

} // namespace styx::engine
