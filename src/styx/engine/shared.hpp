#pragma once

// State the engine's threads share (feature 2 §1, §2, §7): the messages on
// the rings between threads, the peer table, and each thread's counters and
// heartbeat.
//
// Every mutable field names its writer. Fields written by more than one
// thread, or read by others while one writes, sit on cache lines of their
// own (docs/ENGINEERING.md, Concurrency).

#include "styx/core/assert.hpp"
#include "styx/core/time.hpp"
#include "styx/core/types.hpp"
#include "styx/crypto/x25519.hpp"
#include "styx/lifecycle/automaton.hpp"
#include "styx/lifecycle/constants.hpp"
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

// Feature 3 §3.2: whether a data send at `now_tick` sets tx_first_since_rx
// again. never_tick reads as after every tick, so "not after the last
// receive" alone would never replace it (decision 0048).
[[nodiscard]] inline bool restarts_tx_first(u32 tx_first, u32 last_rx, u32 now_tick) noexcept
{
    return !tick_after(tx_first, last_rx) || tick_after(tx_first, now_tick);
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
    initiation_failed, // `detail`: InitiationFailure
    responded,         // we answered a peer's initiation; its keypair is in `next`
    established,       // our initiation completed; the keypair is current
    cookie_reply_sent, // under load: we answered with a cookie
    cookie_stored,     // the peer answered us with a cookie
    seen,              // an authenticated handshake message that completed nothing
    dropped,           // a handshake message failed a check (`detail`: DropReason)
    peer_added,        // Feature 5 §6.3: add_peer done; `detail` 1 if the key was refused
};
enum class InitiationFailure : u8 {
    no_endpoint, // feature 3 HandshakeFailed(no_endpoint)
    slab_full,   // no index or keypair slot: HandshakeFailed(slab_full)
    cancelled,   // its epoch is gone: HandshakeFailed(disabled)
    send_failed, // sendto failed; treated as a lost packet (the retry resends)
};
struct HandshakeResult {
    HandshakeEvent kind = HandshakeEvent::dropped;
    bool needs_confirmation = false; // established: send a keepalive at once
    u8 detail = 0;
    u32 peer = 0;  // a PeerId; unset for drops before the peer is known
    u32 epoch = 0; // feature 3 §6.4: the epoch it was produced under
    // established, responded: the source of the message completed, where
    // the confirmation keepalive goes (§4.5 SendKeepalive{to = src})
    sockaddr_in6 source{};
};

// Control -> handshake thread (SPSC, feature 3 §6.4). Deduplicated per
// (peer, kind) by PeerControl::queued, so at most 4 x max_peers are ever
// queued; the ring holds that many and overflow is asserted.
enum class RequestKind : u8 {
    initiate,     // send an initiation to the peer's endpoint
    zero_slots,   // ZeroKeys{slots}: retire every keypair slot
    zero_pending, // ZeroKeys{pending}: destroy the pending initiation
    disable,      // both
    add_peer,     // Feature 5 §6.3: add the peer staged at its slot
    remove_peer,  // remove it: wipe its handshake secrets, retire its keypairs
};
inline constexpr usize request_kinds = 6;
struct HandshakeRequest {
    RequestKind kind = RequestKind::initiate;
    u32 peer = 0;
    u32 epoch = 0; // the epoch current when it was queued
};
[[nodiscard]] constexpr u8 request_bit(RequestKind k) noexcept
{
    return static_cast<u8>(1U << static_cast<u32>(k));
}

// Worker -> control: rare events (SPSC per worker; dropped and counted when
// full, since the next packet that needs one raises it again).
enum class WorkerEventKind : u8 {
    handshake_wanted, // `detail`: WantReason
    endpoint_changed, // the roaming rule moved the peer's endpoint
    promoted,         // a responder keypair was confirmed by the peer's first data
    pool_exhausted,   // a source was paused for want of buffers
    activity,         // feature 3 §6.2: this worker took a wake bit (`detail`)
    ctl,              // Feature 6 §5: a valid message; `detail` its CtlKind
};
enum class WantReason : u8 { staged, rekey_on_send, rekey_on_receive };
struct WorkerEvent {
    WorkerEventKind kind = WorkerEventKind::handshake_wanted;
    u8 detail = 0;
    u16 size = 0; // ctl
    u32 peer = 0;
    u64 token = 0; // ctl
};

// --- the peer table (§7) ---------------------------------------------------

// Per-packet facts (§2; feature 3 §3.2), written by workers with a store
// only when the tick changed; read by the control thread when it evaluates
// the peer. Racing stores of nearby ticks may leave either: the rules read
// them as "about when", to within a tick. Each starts at
// never_tick(now) (feature 3 §3.2: older than 2^30 ticks reads as never).
struct alignas(rt::cache_line) PeerActivity {
    std::atomic<u32> last_rx{0};      // rx_any: tick of the last authenticated packet (owner)
    std::atomic<u32> last_data_rx{0}; // rx_data: ... that carried data (owner)
    std::atomic<u32> last_tx{0};      // tick of the last packet sent (data or keepalive)
    std::atomic<u32> last_data_tx{0}; // tx_data: ... that carried data (any worker)
    // tx_first_since_rx: on sending data, if not after last_rx, set to the
    // send's tick (any worker).
    std::atomic<u32> tx_first_since_rx{0};
    // Set by a worker that needs a handshake (exchange: the one that sets
    // it raises the event); cleared by control as it handles the event.
    std::atomic<u8> handshake_wanted{0};
    // Feature 3 §6.2 wake bits (lifecycle::wake_rx, wake_tx): control sets
    // a bit with fetch_or, the worker that sees the edge clears it with
    // fetch_and and raises an activity event. seq_cst on both sides.
    std::atomic<u8> wake{0};
};

// Feature 3 §3.1, §6.4, §6.5: what control publishes about a peer for the
// handshake thread and the workers. Written by control, except `queued`,
// which the handshake thread also clears; a cache line of its own, apart
// from the workers' activity stores.
struct alignas(rt::cache_line) PeerControl {
    std::atomic<u32> epoch{0};          // read by the handshake thread (§6.4)
    std::atomic<u32> initiate_epoch{0}; // the epoch of the latest initiate wanted
    std::atomic<u32> staged_gen{0};     // bumped to purge staged packets (§6.5)
    std::atomic<u8> enabled{0};         // 0: workers drop, the handshake thread refuses
    std::atomic<u8> removed{0};         // Feature 5 §6.3: purged staged packets count as removed
    // request_bit(kind) set while a request of that kind is queued: set by
    // control, cleared by the handshake thread as it takes the request.
    std::atomic<u8> queued{0};
    // Feature 6 §3.3: E | probing << 16, written by control, read by stage 1;
    // 0 until set: the TUN MTU.
    std::atomic<u32> path{0};
};

inline constexpr u32 path_probing = 1U << 16;
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters): named at its calls
[[nodiscard]] inline u32 path_e(u32 path, u32 tun_mtu) noexcept
{
    u32 const e = path & (path_probing - 1);
    return e == 0 || e > tun_mtu ? tun_mtu : e;
}

// A tick that reads as "never" (older than 2^30 ticks) for the next 2^30
// ticks (about 52 days) after `now`.
[[nodiscard]] inline u32 never_tick(MonoTime now) noexcept
{
    constexpr u32 never_shift = 31; // 2^31 back: older than 2^30 for 2^30 ticks
    return tick_of(now) - (u32{1} << never_shift);
}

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
        // Feature 3 §10.1 ([StyxPeer]): the configured mode and the
        // always-on probe interval.
        lifecycle::Intent intent = lifecycle::Intent::on_demand;
        u16 probe_after_s = lifecycle::default_probe_after_s;
        bool path_mtu = true; // Feature 6 §7: PathMtu = auto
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
    // Control only, before the peer is published (before threads start, or
    // a run-time slot no thread can reach, Feature 5 §6.3).
    [[nodiscard]] Immutable& configure(PeerId p) noexcept { return immutable_[index(p)]; }

    // Writer: the owner worker (roaming rule, §6.1 step 10); control only
    // before publication. Readers: any thread.
    [[nodiscard]] Endpoint& endpoint(PeerId p) noexcept { return endpoints_[index(p)]; }
    [[nodiscard]] Endpoint const& endpoint(PeerId p) const noexcept { return endpoints_[index(p)]; }
    [[nodiscard]] PeerActivity& activity(PeerId p) const noexcept { return activity_[index(p)]; }
    [[nodiscard]] PeerControl& control(PeerId p) const noexcept { return control_[index(p)]; }
    // Sets every activity tick to never_tick(now). Before threads start.
    void clear_activity(MonoTime now) noexcept;
    // The same for one peer slot no thread can reach (Feature 5 §6.3).
    void clear_activity(PeerId p, MonoTime now) noexcept;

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
    std::unique_ptr<PeerControl[]> control_;   // NOLINT(*-avoid-c-arrays)
};

// Feature 3 §6.4: what the handshake engine's install gate reads. A
// response may install its keypair only if the initiation it answers was
// sent under the peer's current epoch and the peer is enabled; an
// initiation is answered only if the peer is enabled.
struct InstallGateState {
    PeerTable const* peers = nullptr;
    // Per peer, the epoch of the last initiation sent. Handshake thread only.
    std::vector<u32> initiated_epoch;

    [[nodiscard]] static bool allows(void const* ctx, PeerId peer, bool initiator) noexcept;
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
    Counter staged_dropped_removed; // Feature 5 §6.3: staged for a peer since removed
    Counter disabled_drop;          // feature 3 §6.6: a packet for a disabled peer
    Counter udp_send_error;
    Counter tun_write_drop;
    Counter pool_exhausted;
    Counter send_blocked; // a send batch found the UDP buffer full: wait for EPOLLOUT
    Counter events_dropped;
    // Feature 4 §8.4.
    Counter tx_superpackets;      // TUN reads that carried more than one segment
    Counter tx_segments;          // segments those super-packets were split into
    Counter tx_gso_messages;      // UDP messages sent with UDP_SEGMENT
    Counter tx_gso_fallbacks;     // UDP_SEGMENT refused: GSO off on this socket (§2.2)
    Counter tx_gso_mtu_splits;    // a GSO message over the path MTU, sent as singles (0048)
    Counter vnet_bad;             // a TUN read whose virtio-net header breaks §2.1
    Counter inner_bad;            // a super-packet whose inner headers do not validate
    Counter rx_gro_messages;      // UDP receives that carried more than one datagram
    Counter rx_gro_segments;      // datagrams in those receives
    Counter tun_writes;           // TUN writes with the virtio-net header
    Counter tun_coalesced;        // of those, writes that carried merged packets
    Counter pool_large_exhausted; // a pause or drop for want of Large buffers
    // Feature 5 §9.
    Counter jobs_inline;             // receive jobs this worker ran for its own peers
    Counter jobs_offloaded;          // its receive jobs that a helper ran
    Counter jobs_stolen;             // jobs this worker ran for another owner
    Counter steal_attempts_empty;    // a steal pass that found every deque empty
    Counter inflight_full;           // stage 1 waited for a free slot (backpressure)
    Counter inflight_peer_full;      // a packet dropped: its peer held its share of slots (0058)
    Counter tx_inflight_peer_full;   // the same on send (0060)
    Counter doorbells_rung;          // helpers woken for a backlog
    Counter tx_jobs_inline;          // send jobs this worker sealed itself (M3)
    Counter tx_jobs_offloaded;       // its send jobs that a helper sealed
    Counter nonce_block_limit_stage; // §5.2: a counter block refused at REJECT_AFTER_MESSAGES
    Counter push_passes;             // 0064: passes under load, jobs left to helpers
    Counter stuck_takebacks;         // 0064: jobs taken back, no steal since the last pass
    // Feature 6 §8.
    Counter tx_recut_tcp;           // TCP super-packets re-cut to segments that fit E
    Counter ptb_sent;               // ICMP "packet too big" written to the TUN
    Counter ptb_limited;            // ... not written: over the rate limit
    Counter tx_over_mtu_dropped;    // inner packets over E dropped (§4)
    Counter tx_over_mtu_fragmented; // inner packets over E sent whole
    Counter ctl_rx_bad;             // §5 messages the validator rejected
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

} // namespace styx::engine
