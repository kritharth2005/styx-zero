#pragma once

// The lifecycle driver (feature 3 §6): runs each peer's automaton
// (styx::lifecycle::step) on the control thread. For every input it reads
// the peer's activity ticks and slots, calls step(), executes the actions
// in order and arms the peer's one timer at the deadline step() returned.
// It replaces Feature 2's interim lifecycle and its 1 s check timer.
//
// Control thread only. Nothing here allocates after construction.

#include "styx/core/time.hpp"
#include "styx/core/types.hpp"
#include "styx/engine/shared.hpp"
#include "styx/engine/wake.hpp"
#include "styx/lifecycle/automaton.hpp"
#include "styx/lifecycle/events.hpp"
#include "styx/lifecycle/intent.hpp"
#include "styx/lifecycle/schedule.hpp"
#include "styx/rt/timer_wheel.hpp"

#include <netinet/in.h>

#include <array>
#include <memory>
#include <span>
#include <string_view>

namespace styx::engine {

// What the driver does through the rest of the engine. The control thread
// implements it; tests stand in for it.
class DriverIo {
public:
    DriverIo() = default;
    virtual ~DriverIo() = default;
    DriverIo(DriverIo const&) = delete;
    DriverIo& operator=(DriverIo const&) = delete;
    DriverIo(DriverIo&&) = delete;
    DriverIo& operator=(DriverIo&&) = delete;

    // Queue a request for the handshake thread and ring its doorbell. The
    // driver has deduplicated it (PeerControl::queued).
    virtual void request(HandshakeRequest const& r) noexcept = 0;
    // Send a keepalive to `to` under the peer's current keypair; false if
    // none can carry it or the send failed. `why` is for the log only.
    virtual bool send_keepalive(PeerId peer, sockaddr_in6 const& to,
                                std::string_view why) noexcept = 0;
    virtual void ring_workers() noexcept = 0;
    // The peer's current keypair, read from the slots under RCU (§4.1).
    [[nodiscard]] virtual lifecycle::Keys keys(PeerId peer, MonoTime now) noexcept = 0;
    // Fill from the system random source (§5; invariant 11).
    virtual void fill_random(std::span<u8> out) noexcept = 0;
    // §10: a transition event was emitted (Feature 6 starts probing on Up).
    virtual void on_transition(PeerId /*peer*/, lifecycle::Event /*e*/, MonoTime /*now*/) noexcept
    {
    }
};

// §10: the last 1,024 transition events, the oldest overwritten first.
class TransitionLog {
public:
    static constexpr usize capacity = 1024;

    void push(lifecycle::TransitionEvent e) noexcept;
    [[nodiscard]] usize size() const noexcept
    {
        return n_ < capacity ? static_cast<usize>(n_) : capacity;
    }
    // The i-th oldest event still held.
    [[nodiscard]] lifecycle::TransitionEvent const& at(usize i) const noexcept;
    [[nodiscard]] u64 next_seq() const noexcept { return n_ + 1; }

private:
    std::array<lifecycle::TransitionEvent, capacity> ring_{};
    u64 n_ = 0; // events pushed so far
};

inline constexpr usize lifecycle_counter_kinds =
    static_cast<usize>(lifecycle::CounterId::slab_full) + 1;

class LifecycleDriver {
public:
    // §6.3: peers re-evaluated per sweep.
    static constexpr usize sweep_batch = 256;

    LifecycleDriver(PeerTable& peers, rt::TimerWheel& wheel, DriverIo& io);
    ~LifecycleDriver(); // cancels every timer
    LifecycleDriver(LifecycleDriver const&) = delete;
    LifecycleDriver& operator=(LifecycleDriver const&) = delete;
    LifecycleDriver(LifecycleDriver&&) = delete;
    LifecycleDriver& operator=(LifecycleDriver&&) = delete;

    // §8.3: every configured peer (the first `count`) gets its configured
    // intent. Before this, every peer is Disabled.
    void start(usize count, MonoTime now) noexcept;
    // Feature 5 §6.3: a peer added at run time takes its slot's configuration
    // and intent. Its state (and so its epoch) carries on from any earlier
    // peer in the slot, so a stale result for that one stays stale.
    void configure(PeerId peer, MonoTime now) noexcept;

    void on_handshake_result(HandshakeResult const& r, MonoTime now) noexcept;
    void on_worker_event(WorkerEvent const& e, MonoTime now) noexcept;

    // §6.3, once a second: re-evaluate up to sweep_batch peers, round
    // robin, and compare with what is armed. Any difference is a bug: it
    // is acted on and counted, and asserted in builds with assertions on
    // (every build but release).
    void sweep(MonoTime now) noexcept;

    // §10.
    lifecycle::PeerStatus set_intent(PeerId peer, lifecycle::Intent intent, MonoTime now) noexcept;
    [[nodiscard]] lifecycle::PeerStatus status(PeerId peer, MonoTime now) noexcept;
    void kick(PeerId peer, lifecycle::KickReason why, MonoTime now) noexcept;
    // Feature 3 §8.1, §8.2: a resume or a path change for every enabled
    // peer, sweep_batch now and the same per wheel tick after.
    void fan_out(bool path_changed, MonoTime now) noexcept;

    [[nodiscard]] TransitionLog const& transitions() const noexcept { return log_; }
    [[nodiscard]] u64 counter(lifecycle::CounterId c) const noexcept
    {
        return counters_.at(static_cast<usize>(c));
    }
    [[nodiscard]] u64 sweep_corrections() const noexcept { return sweep_corrections_; }
    [[nodiscard]] u64 keepalives_sent() const noexcept { return keepalives_sent_; }
    [[nodiscard]] lifecycle::State const& state(PeerId peer) const noexcept
    {
        return peer_(peer).s;
    }
    // The deadline the peer's timer is armed at, or never.
    [[nodiscard]] MonoTime armed(PeerId peer) const noexcept { return peer_(peer).armed; }

private:
    struct Peer {
        LifecycleDriver* owner = nullptr;
        PeerId id{};
        lifecycle::State s{};
        MonoTime armed = lifecycle::never;
        WakeSeen seen{}; // the ticks the last evaluation read
        WakeSeen held{}; // the ticks a sweep last skipped for (0075)
        bool holding = false;
        rt::Timer timer{&LifecycleDriver::on_timer, this};
    };
    [[nodiscard]] Peer& peer_(PeerId p) noexcept;
    [[nodiscard]] Peer const& peer_(PeerId p) const noexcept;
    lifecycle::Observed observe(PeerId peer, MonoTime now, WakeSeen& seen) noexcept;
    // Runs one input through step() and acts on the result, then any edge
    // a SetWake found had already passed.
    void evaluate(Peer& p, lifecycle::Input const& first, MonoTime now,
                  sockaddr_in6 const* source = nullptr) noexcept;
    // Executes one step's actions; returns the wake bits whose edge had
    // already passed when they were set.
    u8 execute(Peer& p, lifecycle::State const& before, lifecycle::StepResult const& r,
               MonoTime now, WakeSeen const& seen, sockaddr_in6 const* source) noexcept;
    void arm(Peer& p, MonoTime deadline) noexcept;
    void queue(Peer& p, RequestKind kind) noexcept;
    void emit(Peer const& p, lifecycle::Event e, lifecycle::Reason r, MonoTime now) noexcept;
    static void on_timer(void* ctx, MonoTime now) noexcept;
    static void on_fan_out(void* ctx, MonoTime now) noexcept;
    void fan_out_batch(MonoTime now) noexcept;
    void refill() noexcept;

    PeerTable& peers_;
    rt::TimerWheel& wheel_;
    DriverIo& io_;
    std::unique_ptr<Peer[]> state_; // NOLINT(*-avoid-c-arrays): fixed at startup, never resized
    usize configured_ = 0;
    usize sweep_next_ = 0;
    lifecycle::Entropy entropy_{};
    lifecycle::JitterPool pool_;
    TransitionLog log_;
    std::array<u64, lifecycle_counter_kinds> counters_{};
    u64 sweep_corrections_ = 0;
    u64 keepalives_sent_ = 0;
    rt::Timer fan_timer_{&LifecycleDriver::on_fan_out, this};
    usize fan_next_ = 0; // the next peer of a fan-out in progress
    bool fan_path_ = false;
};

} // namespace styx::engine
