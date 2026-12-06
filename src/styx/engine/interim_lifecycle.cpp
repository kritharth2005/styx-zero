#include "styx/engine/interim_lifecycle.hpp"

#include "styx/core/assert.hpp"
#include "styx/core/time.hpp"
#include "styx/core/types.hpp"
#include "styx/engine/log.hpp"
#include "styx/engine/shared.hpp"
#include "styx/proto/constants.hpp"
#include "styx/rt/timer_wheel.hpp"

#include <algorithm>
#include <atomic>
#include <memory>

namespace styx::engine {

namespace {

constexpr i64 rekey_timeout_ns = proto::rekey_timeout_s * ns_per_s;
constexpr i64 jitter_max_ns = proto::rekey_timeout_jitter_max_ms * 1'000'000;
constexpr i64 rekey_attempt_ns = proto::rekey_attempt_time_s * ns_per_s;
constexpr i64 keepalive_ns = proto::keepalive_timeout_s * ns_per_s;
// §9.3: a new handshake after sending data for KEEPALIVE + REKEY_TIMEOUT
// (15 s) with nothing received.
constexpr i64 new_handshake_ns = keepalive_ns + rekey_timeout_ns;
// §9.3: zero every key after REJECT_AFTER_TIME x 3 (540 s) with no new
// handshake.
constexpr i64 zero_keys_ns = proto::reject_after_time_s * 3 * ns_per_s;
constexpr i64 check_period_ns = ns_per_s;

} // namespace

struct InterimLifecycle::Peer {
    InterimLifecycle* owner = nullptr;
    PeerId id{};
    rt::Timer retry{&InterimLifecycle::on_retry, this};
    rt::Timer zero{&InterimLifecycle::on_zero, this};
    rt::Timer check{&InterimLifecycle::on_check, this};
    bool in_progress = false; // an initiation attempt is running
    MonoTime attempt_start{};
    bool has_keys = false;
    // The activity rules' "since" times, as first seen by the check timer.
    bool rx_unanswered = false; // data received after our last send
    MonoTime rx_unanswered_since{};
    bool tx_unanswered = false; // data sent after our last receive
    MonoTime tx_unanswered_since{};
};

InterimLifecycle::InterimLifecycle(PeerTable& peers, rt::TimerWheel& wheel,
                                   LifecycleActions& actions, u64 jitter_seed)
    : peers_(peers)
    , wheel_(wheel)
    , actions_(actions)
    , jitter_state_(jitter_seed | 1U)
    , state_(std::make_unique<Peer[]>(peers.size())) // NOLINT(*-avoid-c-arrays)
{
    for (usize i = 0; i < peers.size(); ++i) {
        state_[i].owner = this;
        state_[i].id = PeerId{static_cast<u32>(i)};
    }
}

InterimLifecycle::~InterimLifecycle()
{
    for (usize i = 0; i < peers_.size(); ++i) {
        wheel_.cancel(state_[i].retry);
        wheel_.cancel(state_[i].zero);
        wheel_.cancel(state_[i].check);
    }
}

void InterimLifecycle::start(MonoTime now) noexcept
{
    for (usize i = 0; i < peers_.size(); ++i) {
        PeerId const id{static_cast<u32>(i)};
        bool const endpoint = peers_.endpoint(id).load().sin6_family != 0;
        if (endpoint && peers_.immutable(id).persistent_keepalive_s != 0) {
            begin_attempt(state_[i], now);
        }
    }
}

void InterimLifecycle::on_handshake_wanted(PeerId peer, WantReason why, MonoTime now) noexcept
{
    Peer& p = state_[static_cast<usize>(peer)];
    if (why != WantReason::staged) {
        log_event("rekey-wanted", {"peer=", Num(static_cast<u32>(peer)),
                                   why == WantReason::rekey_on_send ? " on=send" : " on=receive"});
    }
    if (!p.in_progress) {
        begin_attempt(p, now);
    }
}

void InterimLifecycle::begin_attempt(Peer& p, MonoTime now) noexcept
{
    p.in_progress = true;
    p.attempt_start = now;
    actions_.request_initiation(p.id);
}

void InterimLifecycle::arm_retry(Peer& p, MonoTime now) noexcept
{
    // xorshift64 (Marsaglia's 13, 7, 17): the jitter needs no secrecy,
    // only spread.
    constexpr u32 a = 13;
    constexpr u32 b = 7;
    constexpr u32 c = 17;
    jitter_state_ ^= jitter_state_ << a;
    jitter_state_ ^= jitter_state_ >> b;
    jitter_state_ ^= jitter_state_ << c;
    i64 const jitter = static_cast<i64>(jitter_state_ % static_cast<u64>(jitter_max_ns + 1));
    wheel_.start(p.retry, MonoTime{now.ns + rekey_timeout_ns + jitter});
}

void InterimLifecycle::on_retry(void* ctx, MonoTime now) noexcept
{
    auto& p = *static_cast<Peer*>(ctx);
    InterimLifecycle& self = *p.owner;
    if (!p.in_progress) {
        return;
    }
    u32 const id = static_cast<u32>(p.id);
    if (now.ns - p.attempt_start.ns >= rekey_attempt_ns) {
        // §9.3: REKEY_ATTEMPT_TIME without a handshake: give up and drop
        // what waits for one. The next staged packet starts a new attempt.
        p.in_progress = false;
        self.peers_.activity(p.id).handshake_wanted.store(0, std::memory_order_relaxed);
        self.actions_.drop_staged(p.id);
        log_event("handshake-gave-up", {"peer=", Num(id)});
        return;
    }
    log_event("initiation-retry", {"peer=", Num(id)});
    self.actions_.request_initiation(p.id);
}

void InterimLifecycle::keys_installed(Peer& p, MonoTime now) noexcept
{
    p.has_keys = true;
    wheel_.start(p.zero, MonoTime{now.ns + zero_keys_ns});
    if (!p.check.armed()) {
        wheel_.start(p.check, MonoTime{now.ns + check_period_ns});
    }
}

void InterimLifecycle::on_handshake_result(HandshakeResult const& r, MonoTime now) noexcept
{
    if (r.kind == HandshakeEvent::dropped || r.kind == HandshakeEvent::cookie_reply_sent) {
        return; // before the peer is known, or not a lifecycle fact
    }
    STYX_ASSERT(r.peer < peers_.size());
    Peer& p = state_[r.peer];
    switch (r.kind) {
    case HandshakeEvent::initiation_sent:
    case HandshakeEvent::initiation_failed:
        if (p.in_progress) {
            arm_retry(p, now);
        }
        break;
    case HandshakeEvent::established:
        p.in_progress = false;
        wheel_.cancel(p.retry);
        peers_.activity(p.id).handshake_wanted.store(0, std::memory_order_relaxed);
        keys_installed(p, now);
        // §4.2 of feature 1: the responder confirms the keypair on our
        // first packet; with no data waiting, a keepalive does it.
        if (r.needs_confirmation) {
            (void)actions_.send_keepalive(p.id, "confirmation");
        }
        break;
    case HandshakeEvent::responded:
        keys_installed(p, now);
        break;
    case HandshakeEvent::cookie_stored: // WireGuard retries on its (armed) retry timer
    case HandshakeEvent::dropped:
    case HandshakeEvent::cookie_reply_sent:
        break;
    }
}

void InterimLifecycle::on_promoted(PeerId peer, MonoTime now) noexcept
{
    keys_installed(state_[static_cast<usize>(peer)], now);
}

void InterimLifecycle::on_zero(void* ctx, MonoTime /*now*/) noexcept
{
    auto& p = *static_cast<Peer*>(ctx);
    InterimLifecycle& self = *p.owner;
    p.has_keys = false;
    self.wheel_.cancel(p.check);
    self.actions_.request_zero_keys(p.id);
    log_event("keys-zeroed", {"peer=", Num(static_cast<u32>(p.id))});
}

void InterimLifecycle::on_check(void* ctx, MonoTime now) noexcept
{
    auto& p = *static_cast<Peer*>(ctx);
    p.owner->check(p, now);
}

void InterimLifecycle::check(Peer& p, MonoTime now) noexcept
{
    if (!p.has_keys) {
        return;
    }
    PeerActivity const& act = peers_.activity(p.id);
    u32 const last_rx = act.last_rx.load(std::memory_order_relaxed);
    u32 const last_data_rx = act.last_data_rx.load(std::memory_order_relaxed);
    u32 const last_tx = act.last_tx.load(std::memory_order_relaxed);
    u32 const last_data_tx = act.last_data_tx.load(std::memory_order_relaxed);
    i64 next = now.ns + check_period_ns;

    // Passive keepalive: data arrived and nothing went back for 10 s.
    if (tick_after(last_data_rx, last_tx)) {
        if (!p.rx_unanswered) {
            p.rx_unanswered = true;
            p.rx_unanswered_since = time_of_tick(now, last_data_rx);
        }
        i64 const due = p.rx_unanswered_since.ns + keepalive_ns;
        if (now.ns >= due) {
            p.rx_unanswered = false;
            (void)actions_.send_keepalive(p.id, "passive");
        } else {
            next = std::min(next, due);
        }
    } else {
        p.rx_unanswered = false;
    }

    // Persistent keepalive: nothing sent for the configured interval.
    u16 const persistent_s = peers_.immutable(p.id).persistent_keepalive_s;
    if (persistent_s != 0) {
        i64 const due = time_of_tick(now, act.last_tx.load(std::memory_order_relaxed)).ns +
                        (static_cast<i64>(persistent_s) * ns_per_s);
        if (now.ns >= due) {
            (void)actions_.send_keepalive(p.id, "persistent");
            next = std::min(next, now.ns + (static_cast<i64>(persistent_s) * ns_per_s));
        } else {
            next = std::min(next, due);
        }
    }

    // New handshake: data sent and nothing received for 15 s.
    if (tick_after(last_data_tx, last_rx)) {
        if (!p.tx_unanswered) {
            p.tx_unanswered = true;
            p.tx_unanswered_since = time_of_tick(now, last_data_tx);
        }
        if (now.ns - p.tx_unanswered_since.ns >= new_handshake_ns) {
            p.tx_unanswered = false;
            if (!p.in_progress) {
                log_event("handshake-wanted",
                          {"peer=", Num(static_cast<u32>(p.id)), " why=no-receive"});
                begin_attempt(p, now);
            }
        }
    } else {
        p.tx_unanswered = false;
    }
    wheel_.start(p.check, MonoTime{std::max(next, now.ns + 1)});
}

} // namespace styx::engine
