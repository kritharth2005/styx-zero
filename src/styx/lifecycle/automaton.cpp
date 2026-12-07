#include "styx/lifecycle/automaton.hpp"

#include "styx/core/assert.hpp"
#include "styx/core/time.hpp"
#include "styx/core/types.hpp"
#include "styx/lifecycle/conditions.hpp"
#include "styx/lifecycle/constants.hpp"
#include "styx/lifecycle/events.hpp"
#include "styx/lifecycle/schedule.hpp"

#include <algorithm>

namespace styx::lifecycle {

bool usable(Observed const& o, MonoTime now) noexcept
{
    return o.key.usable && known(o.key.created) && now - o.key.created < reject_after_time_ns;
}

namespace {

// Due conditions are acted on one at a time, highest priority first, and
// re-evaluated after each; this bounds the loop. Every action moves its
// own deadline past `now` or changes the phase, so a correct step needs at
// most a handful.
constexpr usize max_rounds = 8;

[[nodiscard]] bool enabled(Phase p) noexcept
{
    return p != Phase::disabled;
}
[[nodiscard]] bool keyed(Phase p) noexcept
{
    return p == Phase::established || p == Phase::rekeying;
}
[[nodiscard]] bool keepalive_peer(State const& s, Observed const& o) noexcept
{
    return s.intent == Intent::on_demand && o.endpoint && s.config.persistent_keepalive_s != 0;
}
[[nodiscard]] i64 seconds(u16 s) noexcept
{
    return static_cast<i64>(s) * ns_per_s;
}
// The last time we sent anything authenticated to the peer: data, a
// keepalive, or a handshake message (WireGuard point (b), decision 0031).
[[nodiscard]] MonoTime last_sent(State const& s, Observed const& o) noexcept
{
    return later(later(o.tx_data, s.last_ka_sent), s.last_init);
}
// The last time anything authenticated came from the peer.
[[nodiscard]] MonoTime last_heard(State const& s, Observed const& o) noexcept
{
    return later(o.rx_any, s.last_hs_seen);
}

class Step {
public:
    Step(State& s, Observed const& o, MonoTime now, Entropy& e, StepResult& out) noexcept
        : s_(&s)
        , o_(&o)
        , now_(now)
        , e_(&e)
        , out_(&out)
    {
    }

    void input(Input const& in) noexcept
    {
        switch (in.kind) {
        case InputKind::set_intent:
            set_intent(in.intent);
            return;
        case InputKind::handshake_wanted:
            handshake_wanted(in.cause);
            return;
        case InputKind::initiator_complete:
        case InputKind::responder_complete:
        case InputKind::handshake_failed:
            if (in.epoch != s_->epoch || !enabled(s_->phase)) {
                count(CounterId::stale_result);
                return;
            }
            if (in.kind == InputKind::initiator_complete) {
                initiator_complete();
            } else if (in.kind == InputKind::responder_complete) {
                responder_complete();
            } else {
                handshake_failed(in.reason);
            }
            return;
        case InputKind::handshake_seen:
            if (enabled(s_->phase)) {
                s_->last_hs_seen = now_;
            }
            return;
        case InputKind::next_promoted:
            if (enabled(s_->phase)) {
                complete();
            }
            return;
        case InputKind::activity:
            s_->wake_wanted = static_cast<u8>(s_->wake_wanted & ~in.wake);
            return;
        case InputKind::deadline:
            return;
        case InputKind::time_jump:
        case InputKind::path_changed:
            if (enabled(s_->phase)) {
                fan_out(in.kind == InputKind::path_changed);
            }
            return;
        }
    }

    // §4.4: act on due conditions until none is, then arm the earliest.
    void evaluate() noexcept
    {
        if (!enabled(s_->phase)) {
            return;
        }
        for (usize round = 0;; ++round) {
            STYX_ASSERT(round < max_rounds);
            recovered_check();
            Conditions const c = conditions(*s_, *o_, now_, *e_);
            bool fired = false;
            for (usize i = 0; i < cond_count; ++i) {
                MonoTime const at = c.at.at(i);
                if (known(at) && now_ >= at) {
                    fire(static_cast<Cond>(i));
                    fired = true;
                    break;
                }
            }
            if (fired) {
                continue;
            }
            MonoTime next = never;
            for (MonoTime const at : c.at) {
                if (known(at) && (!known(next) || at < next)) {
                    next = at;
                }
            }
            out_->deadline = next;
            u8 const want = static_cast<u8>(c.wake & ~s_->wake_wanted);
            if (want != 0) {
                s_->wake_wanted = static_cast<u8>(s_->wake_wanted | want);
                push(ActionKind::set_wake, want);
            }
            return;
        }
    }

private:
    // --- actions ----------------------------------------------------------

    void push(ActionKind k, u8 arg = 0, u8 arg2 = 0) noexcept
    {
        out_->actions.push(Action{.kind = k, .arg = arg, .arg2 = arg2});
    }
    void count(CounterId c) noexcept { push(ActionKind::count, static_cast<u8>(c)); }
    void emit(Event e, Reason r = Reason::none) noexcept
    {
        push(ActionKind::emit, static_cast<u8>(e), static_cast<u8>(r));
    }
    void purge() noexcept
    {
        s_->staged_demand = false;
        push(ActionKind::purge_staged);
    }
    void keepalive(bool to_source) noexcept
    {
        s_->last_ka_sent = now_;
        push(ActionKind::send_keepalive, to_source ? 1 : 0);
    }
    void want_wake(u8 bits) noexcept
    {
        s_->wake_wanted = static_cast<u8>(s_->wake_wanted | bits);
        push(ActionKind::set_wake, bits);
    }

    [[nodiscard]] bool rate_open() const noexcept
    {
        return !known(s_->last_init) || now_ - s_->last_init >= rekey_timeout_ns;
    }
    void arm_retry_after_limit() noexcept
    {
        MonoTime const at = s_->last_init + rekey_timeout_ns + retry_jitter_ns(e_->take());
        if (!s_->retrying || s_->next_retry < s_->last_init + rekey_timeout_ns) {
            s_->next_retry = at;
        }
        s_->retrying = true;
    }
    void send_initiation(bool retry) noexcept
    {
        push(ActionKind::request_initiation, retry ? 1 : 0);
        s_->last_init = now_;
        s_->pending_residue = true;
        s_->next_retry = now_ + rekey_timeout_ns + retry_jitter_ns(e_->take());
        s_->retrying = true;
    }

    // §4.5 Init. False if the peer has no endpoint: the caller stays (or
    // goes) where nothing is in flight. A non-retry initiation resets the
    // budget even when the 5 s limit holds it back, as WireGuard's does.
    [[nodiscard]] bool init() noexcept
    {
        if (!o_->endpoint) {
            count(CounterId::no_endpoint);
            purge();
            return false;
        }
        s_->attempts = 0;
        s_->backoff_k = 0;
        if (rate_open()) {
            send_initiation(false);
        } else {
            arm_retry_after_limit();
        }
        return true;
    }

    // §4.5 Retry. True if an initiation went out; a retry held back by the
    // 5 s limit (a response sent since) is re-armed and is not an attempt.
    bool retry() noexcept
    {
        if (!rate_open()) {
            arm_retry_after_limit();
            return false;
        }
        ++s_->attempts;
        push(ActionKind::clear_source_address);
        send_initiation(true);
        return true;
    }

    // §4.5 Complete.
    void complete() noexcept
    {
        Phase const from = s_->phase;
        s_->attempts = 0;
        s_->backoff_k = 0;
        s_->lastminute_sent = false;
        s_->last_derived = now_;
        s_->slots_residue = true;
        s_->retrying = false;
        s_->staged_demand = false;
        push(ActionKind::ring_doorbells);
        if (s_->unresponsive) {
            s_->unresponsive = false;
            emit(Event::recovered);
        }
        if (from == Phase::idle || from == Phase::connecting) {
            emit(Event::up);
        }
        s_->phase = Phase::established;
    }

    // §4.5 Responded: a response we sent derives a session and counts
    // toward the 5 s initiation limit (decision 0031).
    void responded() noexcept
    {
        s_->last_derived = now_;
        s_->last_init = now_;
        s_->slots_residue = true;
        if ((s_->wake_wanted & wake_rx) == 0) {
            want_wake(wake_rx);
        }
    }

    // --- inputs -------------------------------------------------------------

    void set_intent(Intent x) noexcept
    {
        if (x == s_->intent) {
            return;
        }
        ++s_->epoch;
        Intent const was = s_->intent;
        s_->intent = x;
        if (x == Intent::disabled) {
            push(ActionKind::disable_peer);
            purge();
            emit(Event::disabled);
            s_->phase = Phase::disabled;
            s_->retrying = false;
            // The handshake thread retires every slot and the pending state.
            s_->slots_residue = false;
            s_->pending_residue = false;
            s_->unresponsive = false;
            s_->wake_wanted = 0;
            s_->attempts = 0;
            s_->backoff_k = 0;
            return;
        }
        if (was == Intent::disabled) {
            push(ActionKind::enable_peer);
            if (x == Intent::always_on && o_->endpoint) {
                s_->phase = init() ? Phase::connecting : Phase::idle;
            } else {
                want_wake(wake_rx | wake_tx);
                s_->phase = Phase::idle;
            }
            return;
        }
        // OnDemand <-> AlwaysOn: re-evaluate; AlwaysOn with no usable key
        // and an endpoint starts at once.
        if (x == Intent::always_on && !usable(*o_, now_) && o_->endpoint &&
            (s_->phase == Phase::idle || s_->phase == Phase::connecting)) {
            if (init()) {
                s_->phase = Phase::connecting;
            }
        }
    }

    void handshake_wanted(WantCause cause) noexcept
    {
        if (!enabled(s_->phase)) {
            return;
        }
        if (cause == WantCause::staged) {
            s_->staged_demand = true;
        }
        switch (s_->phase) {
        case Phase::idle:
            if (cause == WantCause::staged && init()) {
                s_->phase = Phase::connecting;
            }
            return;
        case Phase::connecting:
            if (cause == WantCause::staged) {
                (void)init();
            }
            return;
        case Phase::established:
            // Decision 0034 E2: a rekey request under REKEY_TIMEOUT after
            // the last initiation was raised against the keypair that
            // handshake just replaced: dropped, as WireGuard drops it, not
            // held back. Retries, expiry and zeroing do not come here.
            if (!rate_open()) {
                return;
            }
            if (cause == WantCause::rekey_send) {
                if (init()) {
                    s_->phase = Phase::rekeying;
                }
            } else if (cause == WantCause::rekey_recv && !s_->lastminute_sent) {
                s_->lastminute_sent = true;
                if (init()) {
                    s_->phase = Phase::rekeying;
                }
            }
            return;
        case Phase::rekeying:
        case Phase::disabled:
            return;
        }
    }

    void initiator_complete() noexcept
    {
        s_->last_hs_seen = now_; // the response is an authenticated handshake message
        complete();
        keepalive(true); // A6: always, to the response's source
    }

    void responder_complete() noexcept
    {
        s_->last_hs_seen = now_; // so is the initiation
        responded();
        if (s_->phase == Phase::idle) {
            s_->phase = Phase::connecting;
        }
    }

    void handshake_failed(FailReason r) noexcept
    {
        switch (r) {
        case FailReason::no_endpoint:
            purge();
            count(CounterId::no_endpoint);
            s_->retrying = false;
            s_->phase = usable(*o_, now_) ? Phase::established : Phase::idle;
            return;
        case FailReason::slab_full:
            count(CounterId::slab_full); // the retry schedule continues
            return;
        case FailReason::disabled:
            count(CounterId::stale_result);
            return;
        }
    }

    // §8.1, for one peer (the driver spreads a fan-out over many).
    void fan_out(bool path_changed) noexcept
    {
        if (path_changed) {
            push(ActionKind::clear_source_address);
        }
        if (!usable(*o_, now_)) {
            if (s_->intent == Intent::always_on && o_->endpoint) {
                if (init() && s_->phase == Phase::idle) {
                    s_->phase = Phase::connecting;
                }
            }
            return;
        }
        keepalive(false);
        MonoTime const heard = last_heard(*s_, *o_);
        bool const silent = !known(heard) || now_ - heard >= stale_after_ns;
        if (s_->intent == Intent::always_on && silent && init() &&
            s_->phase == Phase::established) {
            s_->phase = Phase::rekeying;
        }
    }

    // --- conditions -----------------------------------------------------------

    void recovered_check() noexcept
    {
        if (s_->unresponsive && last_heard(*s_, *o_) > s_->unresponsive_since) {
            s_->unresponsive = false;
            emit(Event::recovered);
        }
    }

    // After a keepalive control sends: the send-side rekey test, by age
    // (Feature 1's rule as aligned in decision 0031).
    void rekey_after_keepalive() noexcept
    {
        if (s_->phase == Phase::established && o_->key.we_initiated &&
            now_ - o_->key.created > rekey_after_time_ns && init()) {
            s_->phase = Phase::rekeying;
        }
    }

    void fire(Cond c) noexcept
    {
        switch (c) {
        case Cond::zero_slots:
            // Never armed in a keyed phase (see conditions()).
            push(ActionKind::zero_keys, zero_arg_slots);
            s_->slots_residue = false;
            settle_after_zeroing();
            return;
        case Cond::zero_pending:
            push(ActionKind::zero_keys, zero_arg_pending);
            s_->pending_residue = false;
            settle_after_zeroing();
            return;
        case Cond::expiry: {
            s_->unresponsive = false;
            if (s_->phase == Phase::rekeying) {
                emit(Event::down, Reason::key_expired);
                s_->phase = Phase::connecting; // the retry schedule continues
                return;
            }
            bool const demand =
                s_->intent == Intent::always_on || s_->staged_demand || keepalive_peer(*s_, *o_);
            if (!demand) {
                s_->phase = Phase::idle;
                return;
            }
            emit(Event::down, Reason::key_expired);
            s_->phase = init() ? Phase::connecting : Phase::idle;
            return;
        }
        case Cond::retry:
            retry_due();
            return;
        case Cond::stale:
            push(ActionKind::clear_source_address);
            if (init()) {
                s_->phase = Phase::rekeying;
            }
            return;
        case Cond::probe:
            if (init()) {
                s_->phase = Phase::rekeying;
            }
            return;
        case Cond::passive_keepalive:
        case Cond::persistent_keepalive:
            keepalive(false);
            rekey_after_keepalive();
            return;
        case Cond::keepalive_demand:
            if (init()) {
                s_->phase = Phase::connecting;
            }
            return;
        }
    }

    // Connecting without retries waits only for a keypair it derived as
    // responder to be confirmed; once zeroed there is nothing left to wait
    // for (P3). A peer that is retrying goes on.
    void settle_after_zeroing() noexcept
    {
        if (s_->phase != Phase::connecting || s_->retrying) {
            return;
        }
        purge();
        s_->attempts = 0;
        s_->backoff_k = 0;
        s_->phase = Phase::idle;
        if (s_->intent == Intent::always_on && o_->endpoint && init()) {
            s_->phase = Phase::connecting;
        }
    }

    void retry_due() noexcept
    {
        if (s_->backoff_k != 0) {
            // Always-on, past the budget: one initiation per backoff step.
            if (retry()) {
                s_->backoff_k =
                    static_cast<u8>(std::min<usize>(s_->backoff_k + 1U, backoff_steps_ns.size()));
                s_->next_retry = now_ + backoff_ns(s_->backoff_k, e_->take());
            }
            return;
        }
        if (s_->attempts <= max_retries) {
            if (retry() && s_->phase == Phase::rekeying && s_->attempts == unresponsive_after &&
                !s_->unresponsive) {
                s_->unresponsive = true;
                s_->unresponsive_since = now_;
                emit(Event::unresponsive);
            }
            return;
        }
        // The budget is spent (attempts > 18).
        if (s_->intent == Intent::always_on) {
            s_->backoff_k = 1;
            s_->next_retry = now_ + backoff_ns(1, e_->take());
            return;
        }
        s_->retrying = false;
        if (s_->phase == Phase::connecting) {
            purge();
            count(CounterId::attempts_exhausted);
            s_->phase = Phase::idle;
        } else {
            s_->phase = Phase::established; // keys stay usable until they expire
        }
    }

    State* s_;
    Observed const* o_;
    MonoTime now_;
    Entropy* e_;
    StepResult* out_;
};

} // namespace

namespace {

void set(Conditions& c, Cond k, MonoTime t) noexcept
{
    c.at.at(static_cast<usize>(k)) = t;
}

// Established only: the stale rule and the probe.
void established_conditions(Conditions& c, State& s, Observed const& o, Entropy& entropy) noexcept
{
    // Stale: data sent after the last receive, for 15 s plus jitter.
    MonoTime const heard = last_heard(s, o);
    if (known(o.tx_first_since_rx) && o.tx_first_since_rx > heard) {
        if (s.stale_for != o.tx_first_since_rx) {
            s.stale_for = o.tx_first_since_rx;
            s.stale_jitter_ms = static_cast<u16>(retry_jitter_ns(entropy.take()) / ns_per_ms);
        }
        if (o.endpoint) {
            set(c, Cond::stale,
                o.tx_first_since_rx + stale_after_ns +
                    (static_cast<i64>(s.stale_jitter_ms) * ns_per_ms));
        }
    } else {
        c.wake |= wake_tx;
    }
    // Probe (always-on): nothing authenticated received for PROBE_AFTER.
    // Like the stale rule it needs an endpoint to initiate to: a responder
    // that learned none would otherwise find it due forever.
    if (s.intent == Intent::always_on && s.config.probe_after_s != 0 && o.endpoint) {
        MonoTime const base = later(heard, s.last_derived);
        set(c, Cond::probe, plus(base, seconds(s.config.probe_after_s)));
    }
}

// Established and Rekeying with a usable key: the keepalives.
void keyed_conditions(Conditions& c, State& s, Observed const& o, MonoTime now) noexcept
{
    MonoTime const sent = last_sent(s, o);
    // Passive keepalive: 10 s after the first data received since the last
    // send (P7). rx_data is the latest receive, so the first one is
    // remembered: armed from rx_data, it would slide under steady inbound
    // data and never fire. WAKE_RX makes the first observation exact;
    // WAKE_TX while armed lets a send that answers the data disarm it
    // (decision 0034). A receive in the same tick as a send cannot be
    // ordered against it, so it counts as unanswered: the cost is at most
    // one extra keepalive, where the other choice could send nothing.
    if (known(o.rx_data) && o.rx_data >= sent) {
        if (!known(s.ka_from) || s.ka_from < sent || s.ka_from > o.rx_data) {
            s.ka_from = o.rx_data;
        }
        set(c, Cond::passive_keepalive, s.ka_from + keepalive_timeout_ns);
        c.wake |= wake_tx;
    } else {
        c.wake |= wake_rx;
    }
    if (s.config.persistent_keepalive_s != 0) {
        set(c, Cond::persistent_keepalive,
            known(sent) ? sent + seconds(s.config.persistent_keepalive_s) : now);
    }
}

} // namespace

Conditions conditions(State& s, Observed const& o, MonoTime now, Entropy& entropy) noexcept
{
    Conditions c;
    c.at.fill(never);
    if (!enabled(s.phase)) {
        return c;
    }
    bool const key = usable(o, now);
    if (keyed(s.phase)) {
        set(c, Cond::expiry, key ? o.key.created + reject_after_time_ns : now);
    }
    // Zeroing on two clocks (decision 0034). Slots: 540 s after the last
    // derivation. Not armed in a keyed phase: a usable key was derived less
    // than 180 s ago, so it cannot be due. Pending initiation state: 540 s
    // after the last initiation.
    if (s.slots_residue && !keyed(s.phase)) {
        set(c, Cond::zero_slots, plus(s.last_derived, zero_after_ns));
    }
    if (s.pending_residue) {
        set(c, Cond::zero_pending, plus(s.last_init, zero_after_ns));
    }
    if (s.retrying && (s.phase == Phase::connecting || s.phase == Phase::rekeying)) {
        set(c, Cond::retry, s.next_retry);
    }
    if (s.phase == Phase::established && key) {
        established_conditions(c, s, o, entropy);
    }
    if (keyed(s.phase) && key) {
        keyed_conditions(c, s, o, now);
    }
    // Decision 0031, owner decision 4: an on-demand peer with an endpoint
    // and a persistent keepalive wants a key as WireGuard's would.
    if (s.phase == Phase::idle && keepalive_peer(s, o) && !key) {
        MonoTime const base = last_sent(s, o);
        set(c, Cond::keepalive_demand,
            known(base) ? base + seconds(s.config.persistent_keepalive_s) : now);
    }
    if (s.unresponsive) {
        c.wake |= wake_rx;
    }
    return c;
}

bool phase_agrees(State const& s, Observed const& o, MonoTime now) noexcept
{
    if (s.phase == Phase::disabled) {
        return true;
    }
    return keyed(s.phase) == usable(o, now);
}

StepResult step(State& s, Input const& in, MonoTime now, Observed const& o,
                Entropy& entropy) noexcept
{
    StepResult out;
    Step st(s, o, now, entropy, out);
    st.input(in);
    st.evaluate();
    return out;
}

} // namespace styx::lifecycle
