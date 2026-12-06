#pragma once

// The handshake thread (feature 2 §1): owns Feature 1's HandshakeEngine
// (the static private key, the cookie secret, initiator state and the
// responder's token buckets). It takes handshake messages from the workers'
// MPSC ring and "initiate" requests from control, answers through the
// receiving worker's socket, and reports every result to control. It never
// sees data packets (invariant 5) and never allocates after it is ready.

#include "styx/engine/runtime.hpp"

namespace styx::engine {

// Thread entry: names the thread "styx-hs", registers with RCU, reports on
// the startup latch, then serves until rt.stopping.
void run_handshake_thread(Runtime& rt) noexcept;

} // namespace styx::engine
