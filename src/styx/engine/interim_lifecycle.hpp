#pragma once

// The per-peer lifecycle policy (feature 2 §9.3), behind the
// LifecyclePolicy interface the control thread drives. The interim policy
// is WireGuard's timer rules without Styx changes; Feature 3 replaces it
// with an explicit automaton and Styx's own retry policy.
//
// Control thread only. Nothing here allocates after construction.

#include "styx/core/time.hpp"
#include "styx/core/types.hpp"
#include "styx/engine/shared.hpp"
#include "styx/rt/timer_wheel.hpp"

#include <memory>
#include <string_view>

namespace styx::engine {

// What a policy asks the control thread to do.
class LifecycleActions {
public:
    LifecycleActions() = default;
    virtual ~LifecycleActions() = default;
    LifecycleActions(LifecycleActions const&) = delete;
    LifecycleActions& operator=(LifecycleActions const&) = delete;
    LifecycleActions(LifecycleActions&&) = delete;
    LifecycleActions& operator=(LifecycleActions&&) = delete;

    // Ask the handshake thread to send an initiation (deduplicated).
    virtual void request_initiation(PeerId peer) noexcept = 0;
    // Ask the handshake thread to retire every keypair of the peer.
    virtual void request_zero_keys(PeerId peer) noexcept = 0;
    // Make every worker drop the peer's staged packets.
    virtual void drop_staged(PeerId peer) noexcept = 0;
    // Send a keepalive now; false if no keypair or endpoint can carry it.
    virtual bool send_keepalive(PeerId peer, std::string_view why) noexcept = 0;
};

class LifecyclePolicy {
public:
    LifecyclePolicy() = default;
    virtual ~LifecyclePolicy() = default;
    LifecyclePolicy(LifecyclePolicy const&) = delete;
    LifecyclePolicy& operator=(LifecyclePolicy const&) = delete;
    LifecyclePolicy(LifecyclePolicy&&) = delete;
    LifecyclePolicy& operator=(LifecyclePolicy&&) = delete;

    virtual void on_handshake_wanted(PeerId peer, WantReason why, MonoTime now) noexcept = 0;
    virtual void on_handshake_result(HandshakeResult const& r, MonoTime now) noexcept = 0;
    virtual void on_promoted(PeerId peer, MonoTime now) noexcept = 0;
};

// WireGuard's rules (§9.3).
//
// Activity rules (passive keepalive, persistent keepalive, new handshake
// after sending without receiving) read the workers' per-peer ticks from a
// per-peer check timer, armed while the peer has keys, to the earliest
// deadline the ticks give and at most 1 s ahead: a rule armed by "the
// first packet since ..." is seen within 1 s of that packet (decision
// 0024).
class InterimLifecycle final : public LifecyclePolicy {
public:
    // `jitter_seed` seeds the retry jitter (any value; from the system RNG).
    InterimLifecycle(PeerTable& peers, rt::TimerWheel& wheel, LifecycleActions& actions,
                     u64 jitter_seed);
    ~InterimLifecycle() override; // cancels every timer

    InterimLifecycle(InterimLifecycle const&) = delete;
    InterimLifecycle& operator=(InterimLifecycle const&) = delete;
    InterimLifecycle(InterimLifecycle&&) = delete;
    InterimLifecycle& operator=(InterimLifecycle&&) = delete;

    void on_handshake_wanted(PeerId peer, WantReason why, MonoTime now) noexcept override;
    void on_handshake_result(HandshakeResult const& r, MonoTime now) noexcept override;
    void on_promoted(PeerId peer, MonoTime now) noexcept override;

    // Starts a handshake with every peer that has a configured endpoint and
    // a persistent keepalive (WireGuard does the same at configuration).
    void start(MonoTime now) noexcept;

private:
    struct Peer;
    void begin_attempt(Peer& p, MonoTime now) noexcept;
    void arm_retry(Peer& p, MonoTime now) noexcept;
    void keys_installed(Peer& p, MonoTime now) noexcept;
    static void on_retry(void* ctx, MonoTime now) noexcept;
    static void on_zero(void* ctx, MonoTime now) noexcept;
    static void on_check(void* ctx, MonoTime now) noexcept;
    void check(Peer& p, MonoTime now) noexcept;

    PeerTable& peers_;
    rt::TimerWheel& wheel_;
    LifecycleActions& actions_;
    u64 jitter_state_;
    std::unique_ptr<Peer[]> state_; // NOLINT(*-avoid-c-arrays): fixed at startup, never resized
};

} // namespace styx::engine
