#pragma once

// The path MTU driver (Feature 6 §5, §6): runs each peer's automaton
// (styx::pmtu::step) on the control thread, sends its hellos and probes,
// answers the peer's with acks, and publishes E. One timer per peer.
//
// Control thread only. Nothing here allocates after construction.

#include "styx/core/time.hpp"
#include "styx/core/types.hpp"
#include "styx/pmtu/automaton.hpp"
#include "styx/proto/messages.hpp"
#include "styx/rt/timer_wheel.hpp"
#include "styx/session/peer_id.hpp"

#include <array>
#include <memory>

namespace styx::engine {

using session::PeerId;

// What the driver does through the rest of the engine.
class PathIo {
public:
    PathIo() = default;
    PathIo(PathIo const&) = delete;
    PathIo& operator=(PathIo const&) = delete;
    PathIo(PathIo&&) = delete;
    PathIo& operator=(PathIo&&) = delete;
    // Seals `m` as a data plaintext and sends it; `df` for a probe.
    virtual bool send_ctl(PeerId peer, proto::CtlMessage const& m, bool df) noexcept = 0;
    virtual void publish_path(PeerId peer, u16 e, bool probing) noexcept = 0;
    [[nodiscard]] virtual pmtu::Observed observe_path(PeerId peer, MonoTime now) noexcept = 0;
    [[nodiscard]] virtual u64 random_token() noexcept = 0;

protected:
    ~PathIo() = default;
};

// §8: per peer.
struct PathCounters {
    u64 probes = 0;
    u64 losses = 0;
    u64 blackholes = 0;
    u64 acks_sent = 0;
    u64 acks_limited = 0; // ctl_ack_limited
};

class PathDriver {
public:
    // §5: acks at most 10 a second per peer, burst 10.
    static constexpr i64 ack_interval_ns = ns_per_s / 10;
    static constexpr i64 ack_burst = 10;

    PathDriver(usize peers, rt::TimerWheel& wheel, PathIo& io);
    ~PathDriver();
    PathDriver(PathDriver const&) = delete;
    PathDriver& operator=(PathDriver const&) = delete;
    PathDriver(PathDriver&&) = delete;
    PathDriver& operator=(PathDriver&&) = delete;

    void configure(PeerId peer, bool auto_mode, u16 high, MonoTime now) noexcept;
    void connected(PeerId peer, MonoTime now) noexcept;
    void restart(PeerId peer, u16 high, MonoTime now) noexcept;
    void disable(PeerId peer, MonoTime now) noexcept;
    // Testhooks: §6's raise interval for every peer.
    void set_raise_every(i64 ns) noexcept;
    // A valid §5 message from the peer.
    void on_ctl(PeerId peer, proto::CtlMessage const& m, MonoTime now) noexcept;

    [[nodiscard]] pmtu::State const& state(PeerId peer) const noexcept;
    [[nodiscard]] PathCounters const& counters(PeerId peer) const noexcept;
    [[nodiscard]] usize size() const noexcept { return n_; }

private:
    struct Peer {
        PathDriver* owner = nullptr;
        PeerId id{};
        pmtu::State s{};
        PathCounters c{};
        i64 ack_tat = 0; // GCRA: theoretical arrival time of the next ack
        rt::Timer timer{&PathDriver::on_timer, this};
    };
    [[nodiscard]] Peer* find(PeerId peer) noexcept;
    void evaluate(Peer& p, pmtu::Input in, MonoTime now) noexcept;
    static void on_timer(void* ctx, MonoTime now) noexcept;

    rt::TimerWheel& wheel_;
    PathIo& io_;
    std::unique_ptr<Peer[]> peers_; // NOLINT(*-avoid-c-arrays): fixed at startup, never resized
    usize n_ = 0;
};

// §1: LOW = min(1280, HIGH).
[[nodiscard]] constexpr u16 low_of(u16 high) noexcept
{
    constexpr u16 ipv6_min = 1280;
    return high < ipv6_min ? high : ipv6_min;
}

} // namespace styx::engine
