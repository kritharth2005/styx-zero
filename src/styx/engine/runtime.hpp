#pragma once

// Everything the engine's threads share, built by the start path (feature
// 2 §8.1 step 6) before any thread starts and destroyed after they all
// stop. Threads hold a reference; nothing here is allocated after startup.

#include "styx/core/types.hpp"
#include "styx/engine/config.hpp"
#include "styx/engine/rx_pipeline.hpp"
#include "styx/engine/shared.hpp"
#include "styx/engine/tx_pipeline.hpp"
#include "styx/os/fd.hpp"
#include "styx/os/udp.hpp"
#include "styx/rt/doorbell.hpp"
#include "styx/rt/mpsc_ring.hpp"
#include "styx/rt/spsc_ring.hpp"
#include "styx/session/handshake.hpp"
#include "styx/session/index_table.hpp"
#include "styx/session/random.hpp"
#include "styx/session/sessions.hpp"

#include <atomic>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace styx::engine {

// One worker's sockets, rings and counters. The worker's buffer pool and
// scratch arrays are its own (worker.cpp): built on its thread.
struct WorkerSlot {
    WorkerSlot(u32 worker_id, os::Fd udp_fd, os::Fd tun_fd, rt::Doorbell bell,
               rt::SpscRing<WorkerEvent> event_ring) noexcept
        : id(worker_id)
        , udp(std::move(udp_fd))
        , tun(std::move(tun_fd))
        , doorbell(std::move(bell))
        , events(std::move(event_ring))
    {
    }

    u32 id;
    // errno of a failed TUN read, set once by the worker; control then
    // stops the engine (decision 0048).
    std::atomic<int> tun_lost{0};
    os::Fd udp; // member `id` of the reuseport group (§3.1); the handshake
                // and control threads also send through it (sendto is
                // safe from any thread)
    os::Fd tun; // queue `id` of the TUN device (§3.4)
    rt::Doorbell doorbell;
    rt::SpscRing<WorkerEvent> events; // worker -> control
    WorkerCounters counters;          // written by the worker
    Heartbeat heartbeat;              // written by the worker
    SocketDrops socket_drops;         // written by control (decision 0028)
    RxPipe rx;                        // Feature 5: the owner's receive jobs, shared with helpers
    TxPipe tx;                        // and its send jobs
};

// Feature 4 §2.3: what the kernel accepted at startup. Set before the
// workers start; read-only after.
struct IoCapabilities {
    bool vnet_hdr = false;            // TUN queues carry the virtio-net header
    u32 tun_offloads = 0;             // TUNSETOFFLOAD flags in effect (os::tun_offload)
    bool udp_gso = false;             // UDP_SEGMENT accepted on the worker sockets
    bool udp_gro = false;             // UDP_GRO on for every worker socket
    os::SocketBuffers socket_buffers; // §8.1: in effect, as read back
};

struct Runtime { // NOLINT(clang-analyzer-optin.performance.Padding): one per process
    // Fixed by the config.
    std::string interface_name;
    u32 workers = 1;
    u32 mtu = default_mtu;
    u32 fwmark = 0; // Feature 6: route lookups for the link MTU use it
    u32 pool_small = 1024;
    u32 pool_large = 256;
    IoCapabilities io;

    // Feature 1's state. sessions and handshake refer to indices and rng.
    session::RandomSource* rng = nullptr; // not owned; outlives the engine
    std::unique_ptr<session::IndexTable> indices;
    std::unique_ptr<session::SessionTable> sessions;
    std::unique_ptr<session::HandshakeEngine> handshake; // used by the handshake thread only
    session::IndexPolicy index_policy{};

    std::unique_ptr<PeerTable> peers;
    usize configured_peers = 0; // the first configured_peers of `peers`
#if STYX_FAULT_POINTS
    std::optional<PeerConfig> churn_peer; // the last peer's config, for churn_every_s
#endif
    // Feature 3 §6.4: the handshake engine's install gate. Its
    // initiated_epoch array is the handshake thread's.
    InstallGateState gate;

    // Rings (§2) and doorbells; all set by build_runtime before any thread
    // starts.
    std::unique_ptr<rt::MpscRing<HandshakeJob>> handshake_jobs;       // workers -> handshake
    std::unique_ptr<rt::SpscRing<HandshakeResult>> handshake_results; // handshake -> control
    std::unique_ptr<rt::SpscRing<HandshakeRequest>> requests;         // control -> handshake
    std::unique_ptr<rt::Doorbell> handshake_bell;
    std::unique_ptr<rt::Doorbell> control_bell;
    std::vector<std::unique_ptr<WorkerSlot>> worker_slots;
    Heartbeat handshake_heartbeat; // written by the handshake thread

    // Set by control on SIGTERM/SIGINT; every thread checks it after each
    // wakeup (control rings every doorbell after setting it).
    std::atomic<bool> stopping{false};

    // 0064: helpers pulling jobs until the deques are empty.
    alignas(64) std::atomic<u32> pulling{0};

    // Startup latch (§8.1 step 9): each thread adds 1 when it is ready (or
    // sets `start_failed`), then rings the control doorbell.
    std::atomic<u32> ready_threads{0};
    std::atomic<bool> start_failed{false};

    // Feature 4 §8.3: the TUN's drops since startup; control thread only.
    u64 tun_rx_dropped = 0;
    u64 tun_tx_dropped = 0;

    [[nodiscard]] WorkerSlot& worker(u32 i) const noexcept { return *worker_slots.at(i); }
    // Rings every worker's doorbell (keypair installed, staged drop, stop).
    void ring_workers() const noexcept
    {
        for (auto const& w : worker_slots) {
            w->doorbell.ring();
        }
    }
};

} // namespace styx::engine
