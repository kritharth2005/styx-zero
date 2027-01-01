#include "styx/engine/lifecycle_driver.hpp"

#include "styx/core/assert.hpp"
#include "styx/core/time.hpp"
#include "styx/core/types.hpp"
#include "styx/engine/log.hpp"
#include "styx/engine/shared.hpp"
#include "styx/engine/wake.hpp"
#include "styx/lifecycle/automaton.hpp"
#include "styx/lifecycle/constants.hpp"
#include "styx/lifecycle/events.hpp"
#include "styx/lifecycle/intent.hpp"
#include "styx/lifecycle/schedule.hpp"
#include "styx/rt/timer_wheel.hpp"

#include <netinet/in.h>

#include <algorithm>
#include <atomic>
#include <memory>
#include <span>
#include <string_view>

namespace styx::engine {

namespace lc = styx::lifecycle;

namespace {

using lc::ActionKind;
using lc::Input;
using lc::InputKind;
using lc::known;
using lc::never;

// §3.2: a tick more than 2^30 ticks old, or ahead of now, reads as never.
constexpr i32 max_tick_age = i32{1} << 30;
constexpr i64 tick_ns = i64{1} << rt::timer_tick_shift;

// A tick's age relative to now, or nothing for "never".
[[nodiscard]] bool tick_age(MonoTime now, u32 tick, i32& age) noexcept
{
    age = static_cast<i32>(tick_of(now) - tick);
    return age >= 0 && age <= max_tick_age;
}

// Ticks to times (decision 0036). A receive is placed at the last
// nanosecond of its tick, a send at the first: so a receive in the same
// tick as a send, data or keepalive, counts as unanswered, as decision
// 0034 B2 has it, and a send in the same tick as a receive does not start
// the stale rule. A tick maps to the same time at every evaluation: the
// workers report a new tick, never a later time within one, so a time
// that moved with now (say, a receive clamped to now) would let the §6.3
// sweep see a change no worker reported. A receive in the current tick
// may therefore read up to one tick after now.
[[nodiscard]] MonoTime rx_time(MonoTime now, u32 tick) noexcept
{
    i32 age = 0;
    if (!tick_age(now, tick, age)) {
        return never;
    }
    return time_of_tick(now, tick) + (tick_ns - 1);
}
[[nodiscard]] MonoTime tx_time(MonoTime now, u32 tick) noexcept
{
    i32 age = 0;
    return tick_age(now, tick, age) ? time_of_tick(now, tick) : never;
}

[[nodiscard]] bool edge_moved(u8 wanted, WakeSeen const& was, WakeSeen const& now) noexcept
{
    bool const rx =
        (wanted & lc::wake_rx) != 0 && (now.rx_any != was.rx_any || now.rx_data != was.rx_data);
    // tx_first alone moved: a send half stored, its tx_data still to come.
    bool const tx =
        (wanted & lc::wake_tx) != 0 && (now.tx_data != was.tx_data || now.tx_first != was.tx_first);
    return rx || tx;
}

[[nodiscard]] std::string_view event_name(lc::Event e) noexcept
{
    switch (e) {
    case lc::Event::up:
        return "up";
    case lc::Event::down:
        return "down";
    case lc::Event::unresponsive:
        return "unresponsive";
    case lc::Event::recovered:
        return "recovered";
    case lc::Event::disabled:
        return "disabled";
    }
    return "?";
}

[[nodiscard]] std::string_view reason_name(lc::Reason r) noexcept
{
    switch (r) {
    case lc::Reason::none:
        return "none";
    case lc::Reason::key_expired:
        return "key_expired";
    }
    return "?";
}

[[nodiscard]] lc::WantCause cause_of(WantReason why) noexcept
{
    switch (why) {
    case WantReason::staged:
        return lc::WantCause::staged;
    case WantReason::rekey_on_send:
        return lc::WantCause::rekey_send;
    case WantReason::rekey_on_receive:
        return lc::WantCause::rekey_recv;
    }
    return lc::WantCause::staged;
}

} // namespace

// --- TransitionLog -----------------------------------------------------------

void TransitionLog::push(lc::TransitionEvent e) noexcept
{
    e.seq = next_seq();
    ring_.at(static_cast<usize>(n_ % capacity)) = e;
    ++n_;
}

lc::TransitionEvent const& TransitionLog::at(usize i) const noexcept
{
    STYX_ASSERT(i < size());
    u64 const first = n_ - size();
    return ring_.at(static_cast<usize>((first + i) % capacity));
}

// --- LifecycleDriver ---------------------------------------------------------

LifecycleDriver::LifecycleDriver(PeerTable& peers, rt::TimerWheel& wheel, DriverIo& io)
    : peers_(peers)
    , wheel_(wheel)
    , io_(io)
    , state_(std::make_unique<Peer[]>(peers.size())) // NOLINT(*-avoid-c-arrays)
{
    for (usize i = 0; i < peers.size(); ++i) {
        state_[i].owner = this;
        state_[i].id = PeerId{static_cast<u32>(i)};
    }
    entropy_.used = lc::Entropy::capacity;
    refill();
}

LifecycleDriver::~LifecycleDriver()
{
    wheel_.cancel(fan_timer_);
    for (usize i = 0; i < peers_.size(); ++i) {
        wheel_.cancel(state_[i].timer);
    }
}

LifecycleDriver::Peer& LifecycleDriver::peer_(PeerId p) noexcept
{
    auto const i = static_cast<usize>(p);
    STYX_ASSERT(i < peers_.size());
    return state_[i];
}

LifecycleDriver::Peer const& LifecycleDriver::peer_(PeerId p) const noexcept
{
    auto const i = static_cast<usize>(p);
    STYX_ASSERT(i < peers_.size());
    return state_[i];
}

void LifecycleDriver::refill() noexcept
{
    auto fill = [this](std::span<u8> out) noexcept {
        io_.fill_random(out);
    };
    pool_.refill(entropy_, fill);
}

void LifecycleDriver::start(usize count, MonoTime now) noexcept
{
    STYX_ASSERT(count <= peers_.size());
    configured_ = count;
    for (usize i = 0; i < count; ++i) {
        // §8.3; spreading the first initiations (§8.2) is M3's.
        configure(PeerId{static_cast<u32>(i)}, now);
    }
}

void LifecycleDriver::configure(PeerId peer, MonoTime now) noexcept
{
    configured_ = std::max(configured_, static_cast<usize>(peer) + 1);
    PeerTable::Immutable const& im = peers_.immutable(peer);
    Peer& p = peer_(peer);
    // A re-used slot starts fresh: no backoff or timers from its last peer (§6.3).
    wheel_.cancel(p.timer);
    p.s = lc::State{};
    p.armed = lc::never;
    p.s.config = lc::Config{.persistent_keepalive_s = im.persistent_keepalive_s,
                            .probe_after_s = im.probe_after_s};
    (void)set_intent(peer, im.intent, now);
}

lc::Observed LifecycleDriver::observe(PeerId peer, MonoTime now, WakeSeen& seen) noexcept
{
    PeerActivity const& a = peers_.activity(peer);
    // seq_cst: the SetWake re-check compares with these (§6.2).
    seen = read_wake_ticks(a);
    return lc::Observed{
        .endpoint = peers_.endpoint(peer).load().sin6_family != 0,
        .key = io_.keys(peer, now),
        .rx_any = rx_time(now, seen.rx_any),
        .rx_data = rx_time(now, seen.rx_data),
        .tx_data = tx_time(now, seen.tx_data),
        .tx_first_since_rx = tx_time(now, seen.tx_first),
    };
}

void LifecycleDriver::evaluate(Peer& p, Input const& first, MonoTime now,
                               sockaddr_in6 const* source) noexcept
{
    Input in = first;
    sockaddr_in6 const* src = source;
    for (;;) {
        WakeSeen seen;
        lc::Observed const o = observe(p.id, now, seen);
        lc::State const before = p.s;
        lc::StepResult const r = lc::step(p.s, in, now, o, entropy_);
        refill();
        if (before.phase == lc::Phase::rekeying && p.s.phase != lc::Phase::rekeying) {
            // The attempt is over: the next want raises an event again.
            peers_.activity(p.id).handshake_wanted.store(0, std::memory_order_relaxed);
        }
        if (p.s.epoch != before.epoch) {
            // Published before any action, so a request queued below
            // carries it and the handshake thread sees it (§6.4).
            peers_.control(p.id).epoch.store(p.s.epoch, std::memory_order_release);
        }
        u8 const passed = execute(p, before, r, now, seen, src);
        p.seen = seen;
        p.holding = false;
        arm(p, r.deadline);
#ifndef NDEBUG
        // §4.1, in builds with assertions on: a keyed phase has a usable
        // key. (The converse can lag: a keypair installed or promoted by
        // another thread is seen here before its result arrives.)
        if (p.s.phase == lc::Phase::established || p.s.phase == lc::Phase::rekeying) {
            STYX_ASSERT(o.key.usable);
        }
#endif
        if (passed == 0) {
            return;
        }
        // §6.2: an edge passed before its wake bit was set; evaluate it now.
        in = Input{.kind = InputKind::activity, .wake = passed};
        src = nullptr;
    }
}

u8 LifecycleDriver::execute(Peer& p, lc::State const& before, lc::StepResult const& r, MonoTime now,
                            WakeSeen const& seen, sockaddr_in6 const* source) noexcept
{
    PeerControl& c = peers_.control(p.id);
    PeerActivity& act = peers_.activity(p.id);
    u8 passed = 0;
    for (lc::Action const& a : r.actions) {
        switch (a.kind) {
        case ActionKind::request_initiation:
            c.initiate_epoch.store(p.s.epoch, std::memory_order_release);
            queue(p, RequestKind::initiate);
            break;
        case ActionKind::send_keepalive: {
            bool const confirm = a.arg == 1 && source != nullptr;
            sockaddr_in6 const to = confirm ? *source : peers_.endpoint(p.id).load();
            // For the log: which rule sent it (§4.4).
            std::string_view why = "persistent";
            if (confirm) {
                why = "confirmation";
            } else if (known(before.ka_from) && now >= before.ka_from + lc::keepalive_timeout_ns) {
                why = "passive";
            }
            if (to.sin6_family != 0 && io_.send_keepalive(p.id, to, why)) {
                ++keepalives_sent_;
            }
            break;
        }
        case ActionKind::zero_keys:
            if ((a.arg & lc::zero_arg_slots) != 0) {
                queue(p, RequestKind::zero_slots);
            }
            if ((a.arg & lc::zero_arg_pending) != 0) {
                queue(p, RequestKind::zero_pending);
            }
            break;
        case ActionKind::disable_peer:
            c.enabled.store(0, std::memory_order_release);
            queue(p, RequestKind::disable);
            break;
        case ActionKind::enable_peer:
            c.enabled.store(1, std::memory_order_release);
            break;
        case ActionKind::purge_staged:
            c.staged_gen.store(c.staged_gen.load(std::memory_order_relaxed) + 1,
                               std::memory_order_release);
            io_.ring_workers();
            break;
        case ActionKind::ring_doorbells:
            io_.ring_workers();
            break;
        case ActionKind::clear_source_address:
            break; // decision 0032, C4: Styx keeps no per-peer source address
        case ActionKind::set_wake:
            // §6.2: an edge that already passed is taken back and
            // evaluated now.
            passed |= arm_wake(act, a.arg, seen);
            break;
        case ActionKind::emit:
            emit(p, static_cast<lc::Event>(a.arg), static_cast<lc::Reason>(a.arg2), now);
            break;
        case ActionKind::count:
            ++counters_.at(a.arg);
            break;
        }
    }
    return passed;
}

void LifecycleDriver::queue(Peer& p, RequestKind kind) noexcept
{
    PeerControl& c = peers_.control(p.id);
    u8 const bit = request_bit(kind);
    if ((c.queued.fetch_or(bit, std::memory_order_acq_rel) & bit) != 0) {
        return; // one of this kind is queued and not yet taken (§6.4)
    }
    io_.request(HandshakeRequest{.kind = kind, .peer = static_cast<u32>(p.id), .epoch = p.s.epoch});
}

void LifecycleDriver::arm(Peer& p, MonoTime deadline) noexcept
{
    if (!known(deadline)) {
        wheel_.cancel(p.timer);
        p.armed = never;
        return;
    }
    if (p.timer.armed() && p.armed == deadline) {
        return;
    }
    // The wheel fires a timer once now's tick reaches the deadline's tick:
    // armed at the deadline's tick rounded up, it never fires before it.
    MonoTime const at{((deadline.ns + tick_ns - 1) >> rt::timer_tick_shift)
                      << rt::timer_tick_shift};
    wheel_.start(p.timer, at);
    p.armed = deadline;
}

void LifecycleDriver::on_timer(void* ctx, MonoTime now) noexcept
{
    auto& p = *static_cast<Peer*>(ctx);
    p.armed = never;
    p.owner->evaluate(p, Input{.kind = InputKind::deadline}, now);
}

void LifecycleDriver::emit(Peer const& p, lc::Event e, lc::Reason r, MonoTime now) noexcept
{
    log_.push(lc::TransitionEvent{
        .seq = 0, .at = now, .peer = static_cast<u32>(p.id), .event = e, .reason = r});
    log_event("lifecycle", {"peer=", Num(static_cast<u32>(p.id)), " event=", event_name(e),
                            " reason=", reason_name(r)});
    io_.on_transition(p.id, e, now);
}

void LifecycleDriver::on_handshake_result(HandshakeResult const& r, MonoTime now) noexcept
{
    Input in;
    sockaddr_in6 const* src = nullptr;
    switch (r.kind) {
    case HandshakeEvent::initiation_failed:
        switch (static_cast<InitiationFailure>(r.detail)) {
        case InitiationFailure::no_endpoint:
            in = Input{.kind = InputKind::handshake_failed,
                       .reason = lc::FailReason::no_endpoint,
                       .epoch = r.epoch};
            break;
        case InitiationFailure::slab_full:
            in = Input{.kind = InputKind::handshake_failed,
                       .reason = lc::FailReason::slab_full,
                       .epoch = r.epoch};
            break;
        case InitiationFailure::cancelled:
            in = Input{.kind = InputKind::handshake_failed,
                       .reason = lc::FailReason::disabled,
                       .epoch = r.epoch};
            break;
        case InitiationFailure::send_failed:
            return; // a lost packet: the retry resends it
        }
        break;
    case HandshakeEvent::responded:
        in = Input{.kind = InputKind::responder_complete, .epoch = r.epoch};
        src = &r.source;
        break;
    case HandshakeEvent::established:
        in = Input{.kind = InputKind::initiator_complete, .epoch = r.epoch};
        src = &r.source;
        break;
    case HandshakeEvent::seen:
        in = Input{.kind = InputKind::handshake_seen};
        break;
    case HandshakeEvent::initiation_sent:
    case HandshakeEvent::cookie_reply_sent:
    case HandshakeEvent::cookie_stored:
    case HandshakeEvent::dropped:
    case HandshakeEvent::peer_added:
        return; // not lifecycle inputs (an initiation counts when requested)
    }
    if (r.peer >= configured_) {
        return;
    }
    evaluate(peer_(PeerId{r.peer}), in, now, src);
}

void LifecycleDriver::on_worker_event(WorkerEvent const& e, MonoTime now) noexcept
{
    if (e.peer >= configured_) {
        return;
    }
    PeerId const id{e.peer};
    Peer& p = peer_(id);
    switch (e.kind) {
    case WorkerEventKind::handshake_wanted: {
        // Cleared first: a packet after this point raises the next one.
        std::atomic<u8>& wanted = peers_.activity(id).handshake_wanted;
        wanted.store(0, std::memory_order_relaxed);
        evaluate(p,
                 Input{.kind = InputKind::handshake_wanted,
                       .cause = cause_of(static_cast<WantReason>(e.detail))},
                 now);
        // Feature 2's rule: one request event per attempt. Rekeying ignores
        // the workers' requests, so the flag stays set until the peer
        // leaves Rekeying (evaluate clears it then). Cleared at every
        // event, a rekey whose initiations are lost raised thousands a
        // second for the whole retry period (decision 0036 B13).
        if (p.s.phase == lc::Phase::rekeying) {
            wanted.store(1, std::memory_order_relaxed);
        }
        break;
    }
    case WorkerEventKind::promoted:
        evaluate(p, Input{.kind = InputKind::next_promoted}, now);
        break;
    case WorkerEventKind::activity:
        evaluate(p, Input{.kind = InputKind::activity, .wake = e.detail}, now);
        break;
    case WorkerEventKind::endpoint_changed: // roaming, M4
    case WorkerEventKind::pool_exhausted:
    case WorkerEventKind::ctl: // Feature 6: the path driver's
        break;
    }
}

void LifecycleDriver::sweep(MonoTime now) noexcept
{
    usize const n = std::min(sweep_batch, configured_);
    for (usize i = 0; i < n; ++i) {
        Peer& p = state_[sweep_next_];
        sweep_next_ = (sweep_next_ + 1) % configured_;
        if (p.s.phase == lc::Phase::disabled) {
            continue;
        }
        PeerActivity const& a = peers_.activity(p.id);
        // An edge or a request already on its way to control is not
        // missing: a worker took a bit we wanted, or wants a handshake. (In
        // Rekeying the request flag stays set and means nothing in flight.)
        if ((p.s.wake_wanted & ~a.wake.load(std::memory_order_seq_cst)) != 0 ||
            (a.handshake_wanted.load(std::memory_order_relaxed) != 0 &&
             p.s.phase != lc::Phase::rekeying)) {
            continue;
        }
        lc::State copy = p.s;
        lc::Entropy draws = entropy_;
        WakeSeen seen;
        lc::Observed const o = observe(p.id, now, seen);
        // 0075: a wanted tick that moved is an edge whose worker has not
        // taken the bit yet; its event will report it. Unchanged at the
        // next visit, the event was dropped (ring full): correct it then.
        if (edge_moved(p.s.wake_wanted, p.seen, seen) && (!p.holding || p.held != seen)) {
            p.held = seen;
            p.holding = true;
            continue;
        }
        lc::StepResult const r = lc::step(copy, Input{.kind = InputKind::deadline}, now, o, draws);
        // Due, but its timer has not run yet in this advance().
        bool const firing = known(p.armed) && p.armed <= now;
        bool const missed = (r.actions.size() != 0 && !firing) ||
                            (known(r.deadline) && (!known(p.armed) || r.deadline < p.armed));
        if (!missed) {
            continue;
        }
        ++sweep_corrections_;
        log_event("warning", {"what=lifecycle_sweep_correction peer=", Num(static_cast<u32>(p.id)),
                              " n=", Num(sweep_corrections_)});
#ifndef NDEBUG
        // §6.3: zero in every build with assertions on.
        STYX_ASSERT(sweep_corrections_ == 0);
#endif
        evaluate(p, Input{.kind = InputKind::deadline}, now);
    }
}

lc::PeerStatus LifecycleDriver::set_intent(PeerId peer, lc::Intent intent, MonoTime now) noexcept
{
    evaluate(peer_(peer), Input{.kind = InputKind::set_intent, .intent = intent}, now);
    return status(peer, now);
}

lc::PeerStatus LifecycleDriver::status(PeerId peer, MonoTime now) noexcept
{
    Peer const& p = peer_(peer);
    WakeSeen seen;
    lc::Observed const o = observe(peer, now, seen);
    return lc::PeerStatus{
        .intent = p.s.intent,
        .phase = p.s.phase,
        .unresponsive = p.s.unresponsive,
        .epoch = p.s.epoch,
        .key_created = o.key.created,
        .key_usable = o.key.usable,
        .last_rx = o.rx_any,
        .last_tx = lc::later(o.tx_data, lc::later(p.s.last_ka_sent, p.s.last_init)),
        .attempts = p.s.attempts,
    };
}

void LifecycleDriver::kick(PeerId peer, lc::KickReason why, MonoTime now) noexcept
{
    switch (why) {
    case lc::KickReason::path_changed:
        evaluate(peer_(peer), Input{.kind = InputKind::path_changed}, now);
        break;
    }
}

void LifecycleDriver::fan_out(bool path_changed, MonoTime now) noexcept
{
    // A new fan-out restarts one in progress; a path change covers a jump too.
    fan_path_ = path_changed || (fan_timer_.armed() && fan_path_);
    wheel_.cancel(fan_timer_);
    fan_next_ = 0;
    fan_out_batch(now);
}

void LifecycleDriver::fan_out_batch(MonoTime now) noexcept
{
    Input const in{.kind = fan_path_ ? InputKind::path_changed : InputKind::time_jump};
    usize const end = std::min(fan_next_ + sweep_batch, configured_);
    for (; fan_next_ < end; ++fan_next_) {
        Peer& p = state_[fan_next_];
        if (p.s.phase != lc::Phase::disabled) {
            evaluate(p, in, now);
        }
    }
    if (fan_next_ < configured_) {
        wheel_.start(fan_timer_, now + tick_ns);
    }
}

void LifecycleDriver::on_fan_out(void* ctx, MonoTime now) noexcept
{
    static_cast<LifecycleDriver*>(ctx)->fan_out_batch(now);
}

} // namespace styx::engine
