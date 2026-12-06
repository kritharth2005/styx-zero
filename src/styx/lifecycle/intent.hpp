#pragma once

// The intent API's types (feature 3 §10). The calls themselves are the
// engine's lifecycle driver's (styx/engine/lifecycle_driver.hpp): they run
// on the control thread, never wait for the network or another thread,
// and return at once.

#include "styx/core/time.hpp"
#include "styx/core/types.hpp"
#include "styx/lifecycle/automaton.hpp"
#include "styx/lifecycle/events.hpp"

namespace styx::lifecycle {

// What status() reports for one peer.
struct PeerStatus {
    Intent intent = Intent::disabled;
    Phase phase = Phase::disabled;
    bool unresponsive = false;
    u32 epoch = 0;
    MonoTime key_created = never; // the current keypair's creation, never without one
    bool key_usable = false;
    MonoTime last_rx = never; // any authenticated data-path packet
    MonoTime last_tx = never; // the latest data, keepalive or initiation sent
    u8 attempts = 0;
};

// Why a peer is kicked: PathChanged for one peer (§8.1).
enum class KickReason : u8 { path_changed };

// One transition event (§10): Up, Down, Unresponsive, Recovered, Disabled.
struct TransitionEvent {
    u64 seq = 0; // 1, 2, 3, ... per driver; a gap means overwritten entries
    MonoTime at{};
    u32 peer = 0;
    Event event = Event::up;
    Reason reason = Reason::none;
};

} // namespace styx::lifecycle
