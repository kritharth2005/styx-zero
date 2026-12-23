#pragma once

// A simulated peer and its environment for the property tests (feature 3
// §11.1): the randomized traces, the bounded explorer and the step() fuzz
// target all drive one of these and check P1 to P10 after every step.
//
// The environment plays the workers, the handshake thread and the remote
// peer, and keeps `Observed` consistent with what the automaton's actions
// would have done:
//  - a completed handshake installs a key only if its epoch is still the
//    peer's (the handshake thread re-checks it, §6.4);
//  - ZeroKeys and DisablePeer remove every key and pending handshake;
//  - workers ask for a handshake when a packet finds no usable key, and
//    raise wake-bit Activity events on the edges the automaton asked for.

#include "styx/core/time.hpp"
#include "styx/core/types.hpp"
#include "styx/lifecycle/automaton.hpp"
#include "styx/lifecycle/conditions.hpp"
#include "styx/lifecycle/constants.hpp"
#include "styx/lifecycle/events.hpp"
#include "styx/lifecycle/schedule.hpp"
#include "trace_format.hpp"

#include <algorithm>
#include <array>
#include <string>
#include <utility>
#include <vector>

namespace styx::lifecycle::testing {

// One worker activity tick (2^22 ns, Feature 2 §2): the slack P6 to P8 allow.
inline constexpr i64 tick_ns = i64{1} << 22U;
// P9: the longest an always-on peer with an endpoint and no usable key may
// go without an initiation: the last backoff step plus its 25 % jitter,
// plus a retry held back by a response (5 s plus jitter).
inline constexpr i64 p9_bound_ns = backoff_steps_ns.back() + (backoff_steps_ns.back() / 4) +
                                   rekey_timeout_ns + retry_jitter_max_ns + tick_ns;

// splitmix64: deterministic, seedable, good enough to pick test inputs.
class Rng {
public:
    explicit Rng(u64 seed) noexcept
        : x_(seed)
    {
    }
    u64 next() noexcept
    {
        u64 z = (x_ += 0x9e3779b97f4a7c15ULL);
        z = (z ^ (z >> 30U)) * 0xbf58476d1ce4e5b9ULL;
        z = (z ^ (z >> 27U)) * 0x94d049bb133111ebULL;
        return z ^ (z >> 31U);
    }
    u64 below(u64 n) noexcept { return next() % n; }
    bool chance(u64 one_in) noexcept { return below(one_in) == 0; }

private:
    u64 x_;
};

// What a property violation says; empty when all hold.
struct Violation {
    std::string what;
    explicit operator bool() const noexcept { return !what.empty(); }
};

class Sim {
public:
    explicit Sim(u64 seed, Config cfg = {}, bool endpoint = true)
        : rng_(seed)
    {
        s_.config = cfg;
        o_.endpoint = endpoint;
    }

    // --- what tests drive ----------------------------------------------------

    [[nodiscard]] State const& state() const noexcept { return s_; }
    [[nodiscard]] Observed const& observed() const noexcept { return o_; }
    [[nodiscard]] MonoTime now() const noexcept { return now_; }
    [[nodiscard]] MonoTime deadline() const noexcept { return deadline_; }
    [[nodiscard]] Violation const& violation() const noexcept { return bad_; }
    [[nodiscard]] u64 steps() const noexcept { return steps_; }

    // Moves time forward by up to `dt`, delivering every deadline on the way
    // at its exact time, as the driver's timer would.
    void advance(i64 dt)
    {
        MonoTime const target = now_ + dt;
        while (!bad_ && known(deadline_) && deadline_ <= target) {
            now_ = std::max(now_, deadline_);
            deliver(Input{.kind = InputKind::deadline});
        }
        now_ = std::max(now_, target);
        check_time_bounds();
    }

    // One environment event, chosen by `kind` (0 to event_kinds - 1).
    static constexpr u32 event_kinds = 14;
    void event(u32 kind)
    {
        switch (kind % event_kinds) {
        case 0:
            app_send();
            break;
        case 1:
            peer_data(true);
            break;
        case 2:
            peer_data(false);
            break;
        case 3:
            peer_initiates();
            break;
        case 4:
            response_arrives();
            break;
        case 5:
            promote();
            break;
        case 6:
            set_intent(static_cast<Intent>(rng_.below(3)));
            break;
        case 7:
            deliver(Input{.kind = InputKind::time_jump});
            break;
        case 8:
            deliver(Input{.kind = InputKind::path_changed});
            break;
        case 9:
            handshake_failed();
            break;
        case 10:
            stale_result();
            break;
        case 11:
            early_and_repeated_deadline();
            break;
        case 12:
            deliver(Input{.kind = InputKind::handshake_seen}); // e.g. a cookie round trip
            break;
        default:
            app_send();
            break;
        }
    }

    void set_intent(Intent x) { deliver(Input{.kind = InputKind::set_intent, .intent = x}); }

    // One step's arguments, captured for the step() benchmark.
    struct StepRecord {
        State state;
        Input in;
        MonoTime now;
        Observed observed;
        Entropy entropy;
    };
    void capture_to(std::vector<StepRecord>* out) { capture_ = out; }

    // Records every step to `out` in the trace format (trace_format.hpp),
    // for the differential test. Call before the first step.
    void record_to(std::string* out)
    {
        record_ = out;
        *record_ += "peer " + std::to_string(s_.config.persistent_keepalive_s) + " " +
                    std::to_string(s_.config.probe_after_s) + "\n";
    }

    // --- the environment -----------------------------------------------------

    // The local side sends a data packet: encrypted if a key is usable, else
    // staged (with an endpoint) and a handshake asked for.
    void app_send()
    {
        if (s_.phase == Phase::disabled) {
            return;
        }
        if (!usable(o_, now_)) {
            if (o_.endpoint) {
                deliver(Input{.kind = InputKind::handshake_wanted, .cause = WantCause::staged});
            }
            return;
        }
        if (!known(o_.tx_first_since_rx) || o_.tx_first_since_rx <= o_.rx_any) {
            o_.tx_first_since_rx = now_;
        }
        o_.tx_data = now_;
        sent(now_);
        if (o_.key.we_initiated && now_ - o_.key.created > rekey_after_time_ns) {
            deliver(Input{.kind = InputKind::handshake_wanted, .cause = WantCause::rekey_send});
        }
        worker_edge(wake_tx);
    }

    // The peer sends data (or a keepalive) under our current key.
    void peer_data(bool data)
    {
        if (s_.phase == Phase::disabled || !usable(o_, now_)) {
            return;
        }
        o_.rx_any = now_;
        if (data) {
            o_.rx_data = now_;
            if (!known(owed_since_)) {
                owed_since_ = now_;
            }
        }
        if (o_.key.we_initiated && now_ - o_.key.created > i64{165} * ns_per_s) {
            deliver(Input{.kind = InputKind::handshake_wanted, .cause = WantCause::rekey_recv});
        }
        worker_edge(wake_rx);
    }

    // The peer initiates; we answer (a response is an authenticated send).
    void peer_initiates()
    {
        if (s_.phase == Phase::disabled) {
            return; // the handshake thread refuses a disabled peer's initiations
        }
        next_pending_ = true;
        last_init_or_response_ = now_;
        sent(now_);
        deliver(Input{.kind = InputKind::handshake_seen});
        deliver(Input{.kind = InputKind::responder_complete, .epoch = s_.epoch});
    }

    // Our outstanding initiation is answered.
    void response_arrives()
    {
        if (!request_outstanding_) {
            return;
        }
        request_outstanding_ = false;
        if (request_epoch_ == s_.epoch && s_.phase != Phase::disabled) {
            o_.key = Keys{.usable = true, .created = now_, .we_initiated = true};
        }
        deliver(Input{.kind = InputKind::initiator_complete, .epoch = request_epoch_});
    }

    // The peer's first data under the keypair we answered with: the owner
    // worker promotes it.
    void promote()
    {
        if (!next_pending_ || s_.phase == Phase::disabled) {
            return;
        }
        next_pending_ = false;
        o_.key = Keys{.usable = true, .created = now_, .we_initiated = false};
        o_.rx_any = now_;
        deliver(Input{.kind = InputKind::next_promoted});
    }

    void handshake_failed()
    {
        if (!request_outstanding_) {
            return;
        }
        request_outstanding_ = false;
        deliver(Input{.kind = InputKind::handshake_failed,
                      .reason = FailReason::slab_full,
                      .epoch = request_epoch_});
    }

    void stale_result()
    {
        if (fixed_entropy_) {
            deliver(Input{.kind = InputKind::initiator_complete, .epoch = s_.epoch - 1});
            return;
        }
        auto const k =
            static_cast<InputKind>(static_cast<u8>(InputKind::initiator_complete) + rng_.below(3));
        deliver(Input{.kind = k, .epoch = s_.epoch - 1 - static_cast<u32>(rng_.below(3))});
    }

    // --- the bounded explorer (§11.1) ------------------------------------------

    // Every entropy value is `v` from now on, and no choice is random.
    void make_deterministic(u16 v)
    {
        fixed_entropy_ = true;
        fixed_value_ = v;
    }

    // Moves 0 to 14 are inputs from the environment, 15 to 19 move time: one
    // tick before the pending deadline, onto it, one tick after it, then
    // 1 s and 20 s (the "few arbitrary points"). Returns false if the move
    // does not apply (no deadline pending).
    static constexpr u32 explore_moves = 20;
    bool explore(u32 m)
    {
        switch (m) {
        case 0:
            app_send();
            return true;
        case 1:
            peer_data(true);
            return true;
        case 2:
            peer_data(false);
            return true;
        case 3:
            peer_initiates();
            return true;
        case 4:
            response_arrives();
            return true;
        case 5:
            promote();
            return true;
        case 6:
            set_intent(Intent::disabled);
            return true;
        case 7:
            set_intent(Intent::on_demand);
            return true;
        case 8:
            set_intent(Intent::always_on);
            return true;
        case 9:
            deliver(Input{.kind = InputKind::time_jump});
            return true;
        case 10:
            deliver(Input{.kind = InputKind::path_changed});
            return true;
        case 11:
            handshake_failed();
            return true;
        case 12:
            stale_result();
            return true;
        case 13:
            early_and_repeated_deadline();
            return true;
        case 14:
            deliver(Input{.kind = InputKind::handshake_seen});
            return true;
        case 15:
            if (!known(deadline_) || deadline_ - now_ <= tick_ns) {
                return false;
            }
            advance(deadline_ - now_ - tick_ns);
            return true;
        case 16:
            if (!known(deadline_)) {
                return false;
            }
            advance(deadline_ - now_);
            return true;
        case 17:
            if (!known(deadline_)) {
                return false;
            }
            advance(deadline_ - now_ + tick_ns);
            return true;
        case 18:
            advance(ns_per_s);
            return true;
        default:
            advance(20 * ns_per_s);
            return true;
        }
    }

    // The explorer's visited-set key: an abstraction of what decides what
    // happens next. For each §4.4 condition, how long until it is due,
    // bucketed at the thresholds the rules use (computed on a copy, so the
    // stale-jitter draw and ka_from update do not touch the real state);
    // the key's age against the 120, 165 and 180 s rules; the slack left on
    // the P2, P7 and P9 monitors; flags and counters. Every state reached is
    // concrete and fully checked; the key only decides which states are
    // expanded further, so a violation found is always real. Epochs only
    // matter as "the outstanding request's or not".
    [[nodiscard]] u64 fingerprint() const noexcept
    {
        constexpr i64 S = ns_per_s;
        constexpr std::array<i64, 15> edges{1,
                                            tick_ns,
                                            S,
                                            5 * S,
                                            (5 * S) + retry_jitter_max_ns,
                                            10 * S,
                                            15 * S,
                                            (15 * S) + retry_jitter_max_ns,
                                            25 * S,
                                            30 * S,
                                            (75 * S) / 2,
                                            120 * S,
                                            165 * S,
                                            180 * S,
                                            540 * S};
        u64 h = 0xcbf2'9ce4'8422'2325ULL;
        auto mix = [&h](u64 v) {
            h ^= v + 0x9e37'79b9'7f4a'7c15ULL + (h << 6U) + (h >> 2U);
        };
        auto bucket = [&](i64 d) {
            usize b = 0;
            while (b < edges.size() && d >= edges.at(b)) {
                ++b;
            }
            mix(static_cast<u64>(b));
        };
        auto since = [&](MonoTime x) {
            if (known(x)) {
                bucket(now_ - x);
            } else {
                mix(0xffff);
            }
        };
        State copy = s_;
        Entropy e{};
        e.values.fill(fixed_value_);
        Conditions const c = conditions(copy, o_, now_, e);
        for (MonoTime const at : c.at) {
            if (known(at)) {
                bucket(at - now_);
            } else {
                mix(0xffff);
            }
        }
        mix(c.wake);
        mix(static_cast<u64>(s_.intent));
        mix(static_cast<u64>(s_.phase));
        MonoTime const heard = later(o_.rx_any, s_.last_hs_seen);
        mix((s_.unresponsive ? 1U : 0U) | (s_.lastminute_sent ? 2U : 0U) |
            (s_.slots_residue ? 4U : 0U) | (s_.pending_residue ? 8U : 0U) |
            (s_.retrying ? 16U : 0U) | (s_.staged_demand ? 32U : 0U) |
            (request_outstanding_ ? 64U : 0U) | (next_pending_ ? 128U : 0U) |
            (request_epoch_ == s_.epoch ? 256U : 0U) | (o_.endpoint ? 512U : 0U) |
            (usable(o_, now_) ? 1024U : 0U) | (o_.key.we_initiated ? 2048U : 0U) |
            (heard > s_.unresponsive_since ? 4096U : 0U) |
            (o_.tx_first_since_rx > o_.rx_any ? 8192U : 0U));
        mix(s_.attempts);
        mix(s_.backoff_k);
        mix(s_.wake_wanted);
        since(o_.key.created);
        since(last_init_or_response_);
        since(owed_since_);
        since(p9_since_);
        return h;
    }

    // P10: a deadline delivered early produces no actions and never pulls
    // the deadline earlier (that would be a missed wake). It may absorb
    // observations the workers made since the last step, so the deadline
    // may move later. Delivered again at the same instant it changes nothing.
    void early_and_repeated_deadline()
    {
        if (!known(deadline_) || deadline_ <= now_ || bad_) {
            return;
        }
        MonoTime const armed = deadline_;
        deliver(Input{.kind = InputKind::deadline});
        if (bad_) {
            return;
        }
        if (last_.actions.size() != 0) {
            fail("P10: an early deadline produced actions");
            return;
        }
        if (deadline_ < armed) {
            fail("P10: an early deadline found a condition due before the armed deadline");
            return;
        }
        MonoTime const first = deadline_;
        State const before = s_;
        deliver(Input{.kind = InputKind::deadline});
        if (bad_) {
            return;
        }
        if (last_.actions.size() != 0 || deadline_ != first || !same(before, s_)) {
            fail("P10: a repeated deadline changed something");
        }
    }

private:
    // A worker saw a tick change: if control asked for this edge, it takes
    // the bit and reports it (§6.2).
    void worker_edge(u8 bit)
    {
        if ((s_.wake_wanted & bit) != 0) {
            deliver(Input{.kind = InputKind::activity, .wake = bit});
        }
    }

    void sent(MonoTime t)
    {
        last_out_ = t;
        owed_since_ = never;
    }

    [[nodiscard]] static bool same(State const& a, State const& b) noexcept
    {
        return a.phase == b.phase && a.intent == b.intent && a.epoch == b.epoch &&
               a.attempts == b.attempts && a.backoff_k == b.backoff_k && a.retrying == b.retrying &&
               a.slots_residue == b.slots_residue && a.pending_residue == b.pending_residue &&
               a.unresponsive == b.unresponsive && a.last_init == b.last_init &&
               a.next_retry == b.next_retry && a.last_derived == b.last_derived &&
               a.last_ka_sent == b.last_ka_sent && a.wake_wanted == b.wake_wanted &&
               a.ka_from == b.ka_from;
    }

    void fail(std::string what)
    {
        if (!bad_) {
            std::string acts;
            for (Action const a : last_.actions) {
                acts +=
                    " " + std::to_string(static_cast<int>(a.kind)) + "/" + std::to_string(a.arg);
            }
            bad_.what = std::move(what) + " (step " + std::to_string(steps_) +
                        ", t=" + std::to_string(now_.ns) + ", input " +
                        std::to_string(static_cast<int>(last_in_.kind)) + ", phase " +
                        std::to_string(static_cast<int>(prev_phase_)) + "->" +
                        std::to_string(static_cast<int>(s_.phase)) + ", intent " +
                        std::to_string(static_cast<int>(s_.intent)) + ", key " +
                        std::to_string(static_cast<int>(usable(o_, now_))) + ", actions" + acts +
                        ")";
        }
    }

    void deliver(Input const& in)
    {
        if (bad_) {
            return;
        }
        ++steps_;
        State const prev = s_;
        last_in_ = in;
        prev_phase_ = prev.phase;
        for (u16& v : entropy_.values) {
            v = fixed_entropy_ ? fixed_value_ : static_cast<u16>(rng_.next());
        }
        entropy_.used = 0;
        Observed const seen = o_;
        Entropy const drawn = entropy_;
        if (capture_ != nullptr) {
            capture_->push_back(StepRecord{
                .state = s_, .in = in, .now = now_, .observed = o_, .entropy = entropy_});
        }
        last_ = step(s_, in, now_, o_, entropy_);
        deadline_ = last_.deadline;
        if (record_ != nullptr) {
            append_step(*record_, in, now_, seen, drawn, last_);
        }
        apply(prev, in);
        check_step(prev, in);
        check_time_bounds();
    }

    // Executes the actions as the driver and the other threads would.
    void apply(State const& prev, Input const& in)
    {
        (void)prev;
        (void)in;
        for (Action const a : last_.actions) {
            switch (a.kind) {
            case ActionKind::request_initiation:
                request_outstanding_ = true;
                request_epoch_ = s_.epoch;
                last_init_or_response_ = now_;
                sent(now_);
                break;
            case ActionKind::send_keepalive:
                if (usable(o_, now_)) {
                    sent(now_);
                }
                break;
            case ActionKind::zero_keys:
                if ((a.arg & zero_arg_slots) != 0) {
                    o_.key = Keys{};
                    next_pending_ = false;
                }
                if ((a.arg & zero_arg_pending) != 0) {
                    request_outstanding_ = false;
                }
                break;
            case ActionKind::disable_peer:
                o_.key = Keys{};
                next_pending_ = false;
                request_outstanding_ = false;
                break;
            case ActionKind::enable_peer:
            case ActionKind::purge_staged:
            case ActionKind::ring_doorbells:
            case ActionKind::clear_source_address:
            case ActionKind::set_wake:
            case ActionKind::emit:
            case ActionKind::count:
                break;
            }
        }
    }

    [[nodiscard]] usize count(ActionKind k) const
    {
        return static_cast<usize>(
            std::ranges::count_if(last_.actions, [&](Action a) { return a.kind == k; }));
    }
    [[nodiscard]] usize emitted(Event e) const
    {
        return static_cast<usize>(std::ranges::count_if(last_.actions, [&](Action a) {
            return a.kind == ActionKind::emit && a.arg == static_cast<u8>(e);
        }));
    }

    // P1 to P5, P10 and phase agreement, after each step.
    void check_step(State const& prev, Input const& in)
    {
        check_p1_p2(prev, in);
        check_p3_p5(prev);
    }

    void check_p1_p2(State const& prev, Input const& in)
    {
        // Phase agrees with the slots (§4.1).
        if (!phase_agrees(s_, o_, now_)) {
            fail("phase disagrees with the slots");
        }
        // P1: keys are retired only by zeroing (when due) or Disabled. Each
        // clock is checked on its own (decision 0034).
        for (Action const a : last_.actions) {
            if (a.kind != ActionKind::zero_keys) {
                continue;
            }
            if ((a.arg & zero_arg_slots) != 0 &&
                (!known(prev.last_derived) || now_ - prev.last_derived < zero_after_ns)) {
                fail("P1: slots zeroed before 540 s after the last derivation");
            }
            if ((a.arg & zero_arg_pending) != 0 &&
                (!known(prev.last_init) || now_ - prev.last_init < zero_after_ns)) {
                fail("P1: pending state zeroed before 540 s after the last initiation");
            }
        }
        if (count(ActionKind::disable_peer) != 0 &&
            (in.kind != InputKind::set_intent || in.intent != Intent::disabled)) {
            fail("P1: disable_peer without SetIntent(Disabled)");
        }
        // P2: initiations at least 5 s after the previous initiation or response.
        if (count(ActionKind::request_initiation) > 1) {
            fail("P2: two initiations in one step");
        }
        if (count(ActionKind::request_initiation) != 0 && known(prev_init_or_response_) &&
            now_ - prev_init_or_response_ < rekey_timeout_ns) {
            fail("P2: initiation within 5 s of the previous initiation or response");
        }
        prev_init_or_response_ = last_init_or_response_;
    }

    void check_p3_p5(State const& prev)
    {
        bool const keyed_before = prev.phase == Phase::established || prev.phase == Phase::rekeying;
        // P3: Connecting and Rekeying always have a deadline.
        if ((s_.phase == Phase::connecting || s_.phase == Phase::rekeying) && !known(deadline_)) {
            fail("P3: no deadline in Connecting or Rekeying");
        }
        // P4: Down exactly when a usable key is lost and there is demand for
        // one: Established/Rekeying -> Connecting, or -> Idle when the
        // expiry-with-demand row finds no endpoint (decision 0034); Up exactly
        // on entering Established from Idle or Connecting.
        bool const demand = s_.intent == Intent::always_on || prev.staged_demand ||
                            (s_.intent == Intent::on_demand && o_.endpoint &&
                             s_.config.persistent_keepalive_s != 0);
        bool const went_down =
            keyed_before && (s_.phase == Phase::connecting || (s_.phase == Phase::idle && demand));
        if ((emitted(Event::down) != 0) != went_down) {
            fail("P4: Down without the transition, or the transition without Down");
        }
        bool const went_up = (prev.phase == Phase::idle || prev.phase == Phase::connecting) &&
                             s_.phase == Phase::established;
        if ((emitted(Event::up) != 0) != went_up) {
            fail("P4: Up without the transition, or the transition without Up");
        }
        // P5: nothing goes out for a disabled peer.
        if (prev.intent == Intent::disabled && s_.intent == Intent::disabled &&
            (count(ActionKind::request_initiation) != 0 ||
             count(ActionKind::send_keepalive) != 0)) {
            fail("P5: an initiation or keepalive while disabled");
        }
        // P10: no deadline in the past.
        if (known(deadline_) && deadline_ <= now_) {
            fail("P10: a deadline armed at or before now");
        }
        if (s_.phase == Phase::disabled) {
            owed_since_ = never;
        }
    }

    // P6 to P9: bounds on how long something may wait.
    void check_time_bounds()
    {
        if (bad_) {
            return;
        }
        bool const key = usable(o_, now_);
        // P6: slots zeroed no later than 540 s plus one tick after the last
        // derivation, pending state 540 s plus one tick after the last
        // initiation.
        if (s_.slots_residue && known(s_.last_derived) &&
            now_ - s_.last_derived > zero_after_ns + tick_ns) {
            fail("P6: slots not zeroed 540 s after the last derivation");
        }
        if (s_.pending_residue && known(s_.last_init) &&
            now_ - s_.last_init > zero_after_ns + tick_ns) {
            fail("P6: pending state not zeroed 540 s after the last initiation");
        }
        // P7: after a data receive, something authenticated goes out within 10 s.
        if (!key) {
            owed_since_ = never;
        }
        if (known(owed_since_) && now_ - owed_since_ > keepalive_timeout_ns + tick_ns) {
            fail("P7: nothing sent within 10 s of receiving data: owed " +
                 std::to_string(owed_since_.ns) + " last_out " + std::to_string(last_out_.ns) +
                 " rx_data " + std::to_string(o_.rx_data.ns) + " ka_from " +
                 std::to_string(s_.ka_from.ns) + " tx_data " + std::to_string(o_.tx_data.ns) +
                 " ka_sent " + std::to_string(s_.last_ka_sent.ns) + " last_init " +
                 std::to_string(s_.last_init.ns) + " deadline " + std::to_string(deadline_.ns) +
                 " wake " + std::to_string(s_.wake_wanted) + " created " +
                 std::to_string(o_.key.created.ns));
        }
        // P8: persistent keepalive gap.
        if (key && s_.phase != Phase::disabled && s_.config.persistent_keepalive_s != 0) {
            MonoTime const base = later(last_out_, o_.key.created);
            i64 const k = static_cast<i64>(s_.config.persistent_keepalive_s) * ns_per_s;
            if (now_ - base > k + tick_ns) {
                fail("P8: an outbound gap longer than the persistent keepalive");
            }
        }
        // P9: always-on with an endpoint and no usable key keeps a handshake
        // going. A response we sent counts: it holds our own initiation back
        // for 5 s (decision 0031), so a peer that keeps initiating keeps ours
        // back indefinitely, as in WireGuard (decision 0034).
        bool const wants =
            s_.intent == Intent::always_on && o_.endpoint && !key && s_.phase != Phase::disabled;
        if (!wants) {
            p9_since_ = never;
        } else {
            if (!known(p9_since_)) {
                p9_since_ = now_;
            }
            MonoTime const base = later(p9_since_, last_init_or_response_);
            if (now_ - base > p9_bound_ns) {
                fail("P9: always-on peer without an initiation for too long");
            }
        }
    }

    Rng rng_;
    State s_{};
    Observed o_{};
    MonoTime now_{1'000 * ns_per_s};
    Entropy entropy_{};
    StepResult last_{};
    MonoTime deadline_ = never;
    Violation bad_{};
    std::string* record_ = nullptr;
    std::vector<StepRecord>* capture_ = nullptr;
    Input last_in_{};
    Phase prev_phase_ = Phase::disabled;
    u64 steps_ = 0;
    // The environment.
    bool request_outstanding_ = false;
    u32 request_epoch_ = 0;
    bool next_pending_ = false;
    MonoTime last_out_ = never;              // anything authenticated sent
    MonoTime owed_since_ = never;            // data received, nothing sent since (P7)
    MonoTime last_init_or_response_ = never; // P2, updated after the check
    MonoTime prev_init_or_response_ = never;
    MonoTime p9_since_ = never;
    bool fixed_entropy_ = false;
    u16 fixed_value_ = 0;
};

} // namespace styx::lifecycle::testing
