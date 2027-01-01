#pragma once

// The handshake thread (feature 2 §1): owns Feature 1's HandshakeEngine
// (the static private key, the cookie secret, initiator state and the
// responder's token buckets). It takes handshake messages from the workers'
// MPSC ring and requests from control (feature 3 §6.4), answers through the
// receiving worker's socket, and reports every result to control. It never
// sees data packets (invariant 5) and never allocates after it is ready.

#include "styx/core/time.hpp"
#include "styx/engine/runtime.hpp"
#include "styx/engine/shared.hpp"
#include "styx/os/epoll.hpp"

#include <vector>

namespace styx::engine {

// The thread's work, one step at a time. run_handshake_thread drives it
// from its epoll loop; the driver tests (tests/engine/) drive it directly,
// on one thread, interleaved with the lifecycle driver. Handshake thread
// only.
class HandshakeServer {
public:
    HandshakeServer(Runtime& r, os::Epoll epoll);
    ~HandshakeServer() = default;
    HandshakeServer(HandshakeServer const&) = delete;
    HandshakeServer& operator=(HandshakeServer const&) = delete;
    HandshakeServer(HandshakeServer&&) = delete;
    HandshakeServer& operator=(HandshakeServer&&) = delete;

    [[nodiscard]] bool add_sources() noexcept;
    // Serves until rt.stopping.
    void loop() noexcept;

    // Control's requests (feature 3 §6.4). True if any was served.
    bool serve_requests() noexcept;
    // Handshake messages from the workers. True if the ring may hold more.
    bool serve_jobs() noexcept;

private:
    [[nodiscard]] bool stopping() const noexcept;
    void initiate(PeerId peer, PeerControl const& c) noexcept;
    void add_peer(PeerId peer) noexcept;
    void serve(HandshakeJob const& job, bool under_load) noexcept;
    void report(HandshakeResult const& res) noexcept;

    Runtime& rt_;
    os::Epoll epoll_;
    std::vector<HandshakeJob> jobs_; // sized before the latch
    MonoTime under_load_until_{};
};

// Thread entry: names the thread "styx-hs", registers with RCU, reports on
// the startup latch, then serves until rt.stopping.
void run_handshake_thread(Runtime& rt) noexcept;

} // namespace styx::engine
