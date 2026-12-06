#pragma once

// What the automaton reports: transition events for the status stream
// (feature 3 §10) and counters for what it dropped or gave up on.

#include "styx/core/types.hpp"

namespace styx::lifecycle {

enum class Event : u8 {
    up,           // entered Established from Idle or Connecting
    down,         // lost the last usable key while something wanted one
    unresponsive, // A7: 2 unanswered attempts during a rekey
    recovered,    // an authenticated packet after `unresponsive`
    disabled,     // intent set to Disabled
};

enum class Reason : u8 {
    none,
    key_expired, // the current keypair passed REJECT_AFTER_TIME or its message limit
};

enum class CounterId : u8 {
    stale_result,       // a handshake result from an earlier epoch, discarded
    no_endpoint,        // a handshake was wanted but the peer has no endpoint
    attempts_exhausted, // on-demand: the retry budget ran out while connecting
    slab_full,          // the handshake thread had no keypair slot
};

} // namespace styx::lifecycle
