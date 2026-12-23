#pragma once

// A single peer driven by hand: the test plays the driver, keeping the
// Observed view in step with what the actions would have done.

#include "styx/core/time.hpp"
#include "styx/core/types.hpp"
#include "styx/lifecycle/automaton.hpp"
#include "styx/lifecycle/schedule.hpp"

#include <algorithm>

namespace styx::lifecycle::testing {

inline constexpr MonoTime t0{1'000 * ns_per_s};

[[nodiscard]] constexpr MonoTime at_s(i64 s)
{
    return t0 + (s * ns_per_s);
}

struct Peer {
    State s{};
    Observed o{};
    MonoTime now = t0;
    Entropy entropy{}; // all zero: no jitter unless a test sets some
    StepResult last{};

    StepResult const& feed(Input const& in)
    {
        entropy.used = 0;
        last = step(s, in, now, o, entropy);
        return last;
    }
    StepResult const& feed(InputKind k) { return feed(Input{.kind = k}); }
    StepResult const& set_intent(Intent x)
    {
        return feed(Input{.kind = InputKind::set_intent, .intent = x});
    }
    StepResult const& want(WantCause c)
    {
        return feed(Input{.kind = InputKind::handshake_wanted, .cause = c});
    }
    StepResult const& result(InputKind k) { return feed(Input{.kind = k, .epoch = s.epoch}); }
    // Advances the clock and delivers a deadline.
    StepResult const& at(MonoTime t)
    {
        now = t;
        return feed(InputKind::deadline);
    }
    // Delivers the deadline the last step armed.
    StepResult const& to_deadline()
    {
        now = last.deadline;
        return feed(InputKind::deadline);
    }
    // The keypair a completed handshake installed.
    void install_key(bool we_initiated)
    {
        o.key = Keys{.usable = true, .created = now, .we_initiated = we_initiated};
    }

    [[nodiscard]] usize count(ActionKind k) const
    {
        return static_cast<usize>(
            std::ranges::count_if(last.actions, [&](Action a) { return a.kind == k; }));
    }
    [[nodiscard]] bool has(ActionKind k) const { return count(k) != 0; }
    // The first action of kind `k`; a default Action if there is none
    // (check has() first).
    [[nodiscard]] Action first(ActionKind k) const
    {
        for (Action const a : last.actions) {
            if (a.kind == k) {
                return a;
            }
        }
        return Action{};
    }
    [[nodiscard]] bool emitted(Event e) const
    {
        return std::ranges::any_of(last.actions, [&](Action a) {
            return a.kind == ActionKind::emit && a.arg == static_cast<u8>(e);
        });
    }
    [[nodiscard]] bool counted(CounterId c) const
    {
        return std::ranges::any_of(last.actions, [&](Action a) {
            return a.kind == ActionKind::count && a.arg == static_cast<u8>(c);
        });
    }
    // Whether a ZeroKeys with exactly `what` was emitted.
    [[nodiscard]] bool zeroed(u8 what) const
    {
        return std::ranges::any_of(last.actions, [&](Action a) {
            return a.kind == ActionKind::zero_keys && a.arg == what;
        });
    }
    [[nodiscard]] bool initiated(bool retry) const
    {
        return has(ActionKind::request_initiation) &&
               first(ActionKind::request_initiation).arg == (retry ? 1 : 0);
    }

    // An enabled peer with an endpoint, past its first evaluation.
    static Peer enabled(Intent x, bool endpoint = true, u16 keepalive_s = 0)
    {
        Peer p;
        p.o.endpoint = endpoint;
        p.s.config.persistent_keepalive_s = keepalive_s;
        p.set_intent(x);
        return p;
    }
    // A peer that completed a handshake as initiator at `now`.
    static Peer established(Intent x = Intent::on_demand)
    {
        Peer p = enabled(x);
        if (p.s.phase == Phase::idle) {
            p.want(WantCause::staged);
        }
        p.install_key(true);
        p.result(InputKind::initiator_complete);
        return p;
    }
};

} // namespace styx::lifecycle::testing
