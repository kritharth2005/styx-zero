#pragma once

// The text form of a lifecycle step, shared by the trace dumper and read
// by tools/lifecycle-model/replay.py (the differential test, §11.1).
// Names, not numbers, so that a difference reads as what happened.

#include "styx/core/time.hpp"
#include "styx/core/types.hpp"
#include "styx/lifecycle/automaton.hpp"
#include "styx/lifecycle/events.hpp"
#include "styx/lifecycle/schedule.hpp"

#include <array>
#include <string>
#include <string_view>

namespace styx::lifecycle::testing {

inline std::string_view name(InputKind k)
{
    constexpr std::array<std::string_view, 11> names{
        "set_intent",       "handshake_wanted", "initiator_complete", "responder_complete",
        "handshake_failed", "handshake_seen",   "next_promoted",      "activity",
        "deadline",         "time_jump",        "path_changed"};
    return names.at(static_cast<usize>(k));
}
inline std::string_view name(Intent x)
{
    constexpr std::array<std::string_view, 3> names{"disabled", "on_demand", "always_on"};
    return names.at(static_cast<usize>(x));
}
inline std::string_view name(WantCause c)
{
    constexpr std::array<std::string_view, 3> names{"staged", "rekey_send", "rekey_recv"};
    return names.at(static_cast<usize>(c));
}
inline std::string_view name(FailReason r)
{
    constexpr std::array<std::string_view, 3> names{"no_endpoint", "slab_full", "disabled"};
    return names.at(static_cast<usize>(r));
}

inline std::string time_text(MonoTime t)
{
    return known(t) ? std::to_string(t.ns) : std::string("never");
}

inline std::string action_text(Action a)
{
    switch (a.kind) {
    case ActionKind::request_initiation:
        return a.arg != 0 ? "request_initiation:retry" : "request_initiation:first";
    case ActionKind::send_keepalive:
        return a.arg != 0 ? "send_keepalive:src" : "send_keepalive:endpoint";
    case ActionKind::zero_keys:
        if (a.arg == zero_arg_slots) {
            return "zero_keys:slots";
        }
        if (a.arg == zero_arg_pending) {
            return "zero_keys:pending";
        }
        return "zero_keys:" + std::to_string(a.arg);
    case ActionKind::disable_peer:
        return "disable_peer";
    case ActionKind::enable_peer:
        return "enable_peer";
    case ActionKind::purge_staged:
        return "purge_staged";
    case ActionKind::ring_doorbells:
        return "ring_doorbells";
    case ActionKind::clear_source_address:
        return "clear_source_address";
    case ActionKind::set_wake:
        return "set_wake:" + std::to_string(a.arg);
    case ActionKind::emit: {
        constexpr std::array<std::string_view, 5> events{"up", "down", "unresponsive", "recovered",
                                                         "disabled"};
        constexpr std::array<std::string_view, 2> reasons{"none", "key_expired"};
        return "emit:" + std::string(events.at(a.arg)) + ":" + std::string(reasons.at(a.arg2));
    }
    case ActionKind::count: {
        constexpr std::array<std::string_view, 4> counters{"stale_result", "no_endpoint",
                                                           "attempts_exhausted", "slab_full"};
        return "count:" + std::string(counters.at(a.arg));
    }
    }
    return "?";
}

// One step as two lines: "in ..." and "out ...".
inline void append_step(std::string& out, Input const& in, MonoTime now, Observed const& o,
                        Entropy const& e, StepResult const& r)
{
    out += "in ";
    out += name(in.kind);
    out += ' ';
    out += name(in.intent);
    out += ' ';
    out += name(in.cause);
    out += ' ';
    out += name(in.reason);
    out += ' ' + std::to_string(in.wake) + ' ' + std::to_string(in.epoch) + ' ' +
           std::to_string(now.ns) + ' ' + (o.endpoint ? "1" : "0") + ' ' +
           (o.key.usable ? "1" : "0") + ' ' + time_text(o.key.created) + ' ' +
           (o.key.we_initiated ? "1" : "0") + ' ' + time_text(o.rx_any) + ' ' +
           time_text(o.rx_data) + ' ' + time_text(o.tx_data) + ' ' + time_text(o.tx_first_since_rx);
    for (u16 const v : e.values) {
        out += ' ' + std::to_string(v);
    }
    out += "\nout " + time_text(r.deadline);
    for (Action const a : r.actions) {
        out += ' ' + action_text(a);
    }
    out += '\n';
}

} // namespace styx::lifecycle::testing
