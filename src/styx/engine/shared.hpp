#pragma once

// State the engine's threads share (feature 2 §1, §2, §7): the messages on
// the rings between threads, the peer table, each thread's counters and
// heartbeat, and the allowed-IPs lookup of the send path.
//
// Every mutable field names its writer. Fields written by more than one
// thread, or read by others while one writes, sit on cache lines of their
// own (docs/ENGINEERING.md, Concurrency).

#include "styx/core/assert.hpp"
#include "styx/core/time.hpp"
#include "styx/core/types.hpp"
#include "styx/crypto/x25519.hpp"
#include "styx/proto/constants.hpp"
#include "styx/proto/messages.hpp"
#include "styx/rt/push_result.hpp"
#include "styx/rt/seqlock.hpp"
#include "styx/rt/timer_wheel.hpp"
#include "styx/session/allowed_ips.hpp"
#include "styx/session/peer_id.hpp"
#include "styx/session/sessions.hpp"

#include <netinet/in.h>

#include <array>
#include <atomic>
#include <memory>
#include <optional>
#include <span>
#include <type_traits>
#include <vector>

namespace styx::engine {

using session::PeerId;

// §6: packets served per wakeup, over all of a worker's sources.
inline constexpr usize worker_batch = 64;
// §5.3: staged packets per peer and worker while no keypair can send.
inline constexpr usize max_staged_per_peer = 64;
// §2 ring capacities.
inline constexpr usize handshake_ring_capacity = 4096;
inline constexpr usize result_ring_capacity = 4096;
inline constexpr usize worker_event_ring_capacity = 1024;
// §2: the handshake thread is under load while its ring held at least this
// many messages within the last second.
inline constexpr usize under_load_depth = 512;

// --- timer ticks --------------------------------------------------------------

// Per-packet facts are kept in timer ticks (2^22 ns, §2), as u32: they wrap
// after about 208 days, so compare them only by difference.
[[nodiscard]] inline u32 tick_of(MonoTime t) noexcept
{
    return static_cast<u32>(static_cast<u64>(t.ns) >> rt::timer_tick_shift);
}
// The start of tick `tick`, taken as the latest such tick at or before
// now's (ticks wrap).
[[nodiscard]] inline MonoTime time_of_tick(MonoTime now, u32 tick) noexcept
{
    i64 const back = static_cast<i64>(tick_of(now) - tick);
    return MonoTime{((now.ns >> rt::timer_tick_shift) - back) << rt::timer_tick_shift};
}
// Whether tick `a` is after tick `b` (both within 2^31 ticks of each other).
[[nodiscard]] inline bool tick_after(u32 a, u32 b) noexcept
{
    return static_cast<i32>(a - b) > 0;
}

// --- rings between threads (§2) ------------------------------------------------

// Worker -> handshake thread: one handshake message, copied (MPSC).
struct alignas(64) HandshakeJob {
    sockaddr_in6 source{}; // IPv4 sources in IPv4-mapped form
    i64 arrival_ns = 0;
    u16 length = 0;
    u8 worker = 0; // the socket it arrived on, which answers it
    std::array<u8, proto::initiation_size> bytes{};
};
static_assert(sizeof(HandshakeJob) <= 256);
static_assert(std::is_trivially_copyable_v<HandshakeJob>);

// Handshake thread -> control (SPSC, never dropped).
enum class HandshakeEvent : u8 {
    initiation_sent,   // our message 1 went out
    initiation_failed, // no endpoint, no index, or the send failed
    responded,         // we answered a peer's initiation; its keypair is in `next`
    established,       // our initiation completed; the keypair is current
    cookie_reply_sent, // under load: we answered with a cookie
    cookie_stored,     // the peer answered us with a cookie
    dropped,           // a handshake message failed a check (`detail`: DropReason)
};
struct HandshakeResult {
    HandshakeEvent kind = HandshakeEvent::dropped;
    bool needs_confirmation = false; // established: send a keepalive at once
    u8 detail = 0;
    u32 peer = 0; // a PeerId; unset for drops before the peer is known
};

// Control -> handshake thread (SPSC). Cannot fill: at most one initiate
// per peer is outstanding (initiation_requested), and a zero_keys request
// is sent at most once per REJECT_AFTER_TIME x 3 per peer; the ring holds
// 2 x max_peers. Overflow is asserted.
enum class RequestKind : u8 {
    initiate,  // send an initiation to the peer's endpoint
    zero_keys, // §9.3: retire every keypair of the peer (installs are this thread's)
};
struct HandshakeRequest {
    RequestKind kind = RequestKind::initiate;
    u32 peer = 0;
};

// Worker -> control: rare events (SPSC per worker; dropped and counted when
// full, since the next packet that needs one raises it again).
enum class WorkerEventKind : u8 {
    handshake_wanted, // `detail`: WantReason
    endpoint_changed, // the roaming rule moved the peer's endpoint
    promoted,         // a responder keypair was confirmed by the peer's first data
    pool_exhausted,   // a source was paused for want of buffers
};
enum class WantReason : u8 { staged, rekey_on_send, rekey_on_receive };
struct WorkerEvent {
    WorkerEventKind kind = WorkerEventKind::handshake_wanted;
    u8 detail = 0;
    u32 peer = 0;
};

// --- the peer table (§7) ---------------------------------------------------

// Per-packet facts (§2), written by any worker with a relaxed store only
// when the value changed (control also writes last_tx when it sends a
// keepalive); read by the control thread when a timer fires. Racing
// stores of nearby ticks may leave either: the rules read them as
// "about when", to within a tick.
struct alignas(rt::cache_line) PeerActivity {
    std::atomic<u32> last_rx{0};      // tick of the last authenticated packet
    std::atomic<u32> last_data_rx{0}; // ... that carried data
    std::atomic<u32> last_tx{0};      // tick of the last packet sent (data or keepalive)
    std::atomic<u32> last_data_tx{0}; // ... that carried data
    // Set by a worker that needs a handshake (exchange: the one that sets
    // it raises the event); cleared by control when it has acted.
    std::atomic<u8> handshake_wanted{0};
    // Set by control when it asks the handshake thread to initiate; cleared
    // by the handshake thread when it takes the request (dedup, §2).
    // Written by control (set) and the handshake thread (clear).
    std::atomic<u8> initiation_requested{0};
    // Bumped by control to make workers drop this peer's staged packets
    // (§9.3: REKEY_ATTEMPT_TIME passed with no handshake).
    std::atomic<u32> drop_staged_generation{0};
};

// The relaxed store-on-change of §2.
inline void store_tick(std::atomic<u32>& field, u32 tick) noexcept
{
    if (field.load(std::memory_order_relaxed) != tick) {
        field.store(tick, std::memory_order_relaxed);
    }
}

// No endpoint yet: sin6_family is 0.
using Endpoint = rt::SeqLock<sockaddr_in6>;

class PeerTable {
public:
    struct Immutable {
        crypto::X25519PublicKey public_key{};
        u32 owner = 0; // §3.3: peer_id % W, the worker that receives its data
        u16 persistent_keepalive_s = 0;
    };

    // Sized once, before any thread starts.
    // NOLINTNEXTLINE(bugprone-easily-swappable-parameters): named at its one call
    PeerTable(usize peers, u32 workers);

    [[nodiscard]] usize size() const noexcept { return immutable_.size(); }
    [[nodiscard]] u32 workers() const noexcept { return workers_; }

    [[nodiscard]] Immutable const& immutable(PeerId p) const noexcept
    {
        return immutable_[index(p)];
    }
    // Control only, before the peer is published (before threads start).
    [[nodiscard]] Immutable& configure(PeerId p) noexcept { return immutable_[index(p)]; }

    // Writer: the owner worker (roaming rule, §6.1 step 10); control only
    // before publication. Readers: any thread.
    [[nodiscard]] Endpoint& endpoint(PeerId p) noexcept { return endpoints_[index(p)]; }
    [[nodiscard]] Endpoint const& endpoint(PeerId p) const noexcept { return endpoints_[index(p)]; }
    [[nodiscard]] PeerActivity& activity(PeerId p) const noexcept { return activity_[index(p)]; }

    // §3.3: the owner worker of a peer, and whether a local index steers to
    // it. The BPF program sends index i to member (i & 0xff) % W.
    [[nodiscard]] static u32 owner_of(PeerId p, u32 workers) noexcept
    {
        return static_cast<u32>(p) % workers;
    }
    [[nodiscard]] static bool steers_to(u32 index, u32 worker, u32 workers) noexcept
    {
        constexpr u32 low_byte = 0xff;
        return (index & low_byte) % workers == worker;
    }

private:
    [[nodiscard]] usize index(PeerId p) const noexcept
    {
        auto const i = static_cast<usize>(p);
        STYX_ASSERT(i < immutable_.size());
        return i;
    }

    u32 workers_;
    std::vector<Immutable> immutable_;
    // Arrays of cache-line-aligned elements, never resized.
    std::unique_ptr<Endpoint[]> endpoints_;    // NOLINT(*-avoid-c-arrays)
    std::unique_ptr<PeerActivity[]> activity_; // NOLINT(*-avoid-c-arrays)
};

// The index-table size that leaves every owner worker's share of slots at
// most a quarter full (decision 0024): a peer's indices may only use the
// slots whose low byte steers to its owner, about 1/W of the table.
[[nodiscard]] usize index_table_live_for(usize max_peers, u32 workers) noexcept;

// --- counters and heartbeats ----------------------------------------------------

// A counter written by one thread (relaxed load + store, no read-modify-
// write) and read by any.
class Counter {
public:
    void add(u64 n = 1) noexcept
    {
        v_.store(v_.load(std::memory_order_relaxed) + n, std::memory_order_relaxed);
    }
    [[nodiscard]] u64 get() const noexcept { return v_.load(std::memory_order_relaxed); }

private:
    std::atomic<u64> v_{0};
};

// session::RxDrop values (malformed .. not_allowed).
inline constexpr usize rx_drop_kinds = static_cast<usize>(session::RxDrop::not_allowed) + 1;

// A worker's counters. Written by that worker only.
struct alignas(rt::cache_line) WorkerCounters {
    Counter rx_data;      // data packets delivered to the TUN device
    Counter rx_keepalive; // authenticated keepalives
    Counter tx_data;      // data packets sent
    Counter handshake_jobs;
    Counter handshake_ring_full;
    // §6.1 drops by reason (session::RxDrop order).
    std::array<Counter, rx_drop_kinds> rx_drop{};
    Counter misrouted; // a data packet for a peer this worker does not own
    Counter malformed; // not a Styx message, or truncated
    Counter no_route;  // a TUN packet no peer's allowed IPs cover
    Counter no_endpoint;
    Counter staged;
    Counter staged_dropped;
    Counter udp_send_error;
    Counter tun_write_drop;
    Counter pool_exhausted;
    Counter send_blocked; // a send batch found the UDP buffer full: wait for EPOLLOUT
    Counter events_dropped;
};

// One thread's liveness (§8.2, §8.3), written by that thread only.
struct alignas(rt::cache_line) Heartbeat {
    Counter beats;                   // +1 per loop iteration
    std::atomic<bool> exited{false}; // set as the thread function returns
    // Workers only: the epoll events the worker waits for on its UDP socket
    // and its TUN queue, updated when they change. A source the worker has
    // set aside (paused for buffers, or TUN while a send waits for room) is
    // not work it is failing to do.
    std::atomic<u32> udp_interest{0};
    std::atomic<u32> tun_interest{0};
};

// One worker socket's datagrams that the kernel dropped before any thread
// read them (a full receive buffer): the workers cannot see these, so the
// control thread reads the kernel's count once per stats period (decision
// 0028). Written by the control thread only; on its own cache line, apart
// from the worker's counters.
struct alignas(rt::cache_line) SocketDrops {
    Counter total; // since the socket was opened
};

// --- the send path's allowed-IPs lookup -------------------------------------

// Longest-prefix match of a destination over every peer's allowed IPs.
// Interim (§9): a linear scan of prefixes sorted longest first, which is
// cheap for the few peers of this feature; Feature 5's peer index replaces
// it. Immutable after startup, read by every worker.
class RouteTable {
public:
    void add(session::IpPrefix const& prefix, PeerId peer);
    void finish(); // sorts; call once, before threads start

    [[nodiscard]] std::optional<PeerId> lookup(proto::IpFamily family,
                                               std::span<u8 const> destination) const noexcept;

private:
    struct Route {
        session::IpPrefix prefix;
        PeerId peer{};
    };
    std::vector<Route> routes_;
};

} // namespace styx::engine
