#pragma once

// The per-peer lifecycle automaton (feature 3 §1, §3, §4).
//
// step() is a pure function of its arguments: it reads no clock, does no
// I/O, does not allocate and calls nothing outside styx::lifecycle. It
// updates the peer's `State` in place, returns the actions the driver must
// execute in order, and the earliest deadline at which it must be called
// again. No handler arms a timer itself: every condition of §4.4 is
// re-evaluated after every input, and the deadline is the earliest armed
// one (P3, P10).

#include "styx/core/assert.hpp"
#include "styx/core/time.hpp"
#include "styx/core/types.hpp"
#include "styx/lifecycle/events.hpp"
#include "styx/lifecycle/schedule.hpp"

#include <array>
#include <limits>

namespace styx::lifecycle {

// "Never": before any real time. Arithmetic on it is avoided (see plus()).
inline constexpr MonoTime never{std::numeric_limits<i64>::min()};

[[nodiscard]] constexpr bool known(MonoTime t) noexcept
{
    return t != never;
}
[[nodiscard]] constexpr MonoTime later(MonoTime a, MonoTime b) noexcept
{
    return a > b ? a : b;
}
[[nodiscard]] constexpr MonoTime plus(MonoTime t, i64 d) noexcept
{
    return known(t) ? t + d : never;
}

enum class Intent : u8 { disabled, on_demand, always_on };
enum class Phase : u8 { disabled, idle, connecting, established, rekeying };

// Wake bits (§6.2): edges only a worker sees.
inline constexpr u8 wake_rx = 1;
inline constexpr u8 wake_tx = 2;

enum class WantCause : u8 { staged, rekey_send, rekey_recv };
enum class FailReason : u8 { no_endpoint, slab_full, disabled };

// The peer's current keypair as the driver read it from the slots (§4.1).
struct Keys {
    bool usable = false;       // current exists, < 180 s old, below its message limit
    MonoTime created = never;  // current.created
    bool we_initiated = false; // current.we_initiated
};

// What the driver observed for this evaluation (§3.2, §6.1). Times are the
// workers' activity ticks converted to time; never if never set.
struct Observed {
    bool endpoint = false; // the peer has an endpoint
    Keys key{};
    MonoTime rx_any = never;            // any authenticated data-path packet
    MonoTime rx_data = never;           // ... with non-empty plaintext
    MonoTime tx_data = never;           // a data packet sent
    MonoTime tx_first_since_rx = never; // first data sent after the last receive
};

enum class InputKind : u8 {
    set_intent,
    handshake_wanted,
    initiator_complete,
    responder_complete,
    handshake_failed,
    handshake_seen,
    next_promoted,
    activity,
    deadline,
    time_jump,
    path_changed,
};

struct Input {
    InputKind kind = InputKind::deadline;
    Intent intent = Intent::disabled;            // set_intent
    WantCause cause = WantCause::staged;         // handshake_wanted
    FailReason reason = FailReason::no_endpoint; // handshake_failed
    u8 wake = 0;                                 // activity: the bit a worker took
    u32 epoch = 0;                               // handshake-thread results
};

// Per-peer settings that are not intent (§10.1).
struct Config {
    u16 persistent_keepalive_s = 0;
    u16 probe_after_s = default_probe_after_s; // always-on only; 0 disables
};

// §3.1. Control thread only.
struct State {
    Config config{};
    Intent intent = Intent::disabled;
    Phase phase = Phase::disabled;
    bool unresponsive = false;
    bool lastminute_sent = false; // the 165 s receive-side rekey, once per session
    bool slots_residue = false;   // a slot may hold a keypair: zeroed at last_derived + 540 s
    bool pending_residue = false; // pending initiation state may exist: last_init + 540 s
    bool retrying = false;        // next_retry is armed (Connecting, Rekeying)
    bool staged_demand = false;   // staged packets wanted a key since the last session
    u8 attempts = 0;              // retransmissions since the last non-retry initiation
    u8 backoff_k = 0;             // always-on backoff step past the budget; 0: none
    u8 wake_wanted = 0;           // wake bits asked for and not yet taken
    u16 stale_jitter_ms = 0;      // drawn once each time the stale rule is armed
    u32 epoch = 0;
    MonoTime last_init = never;    // last initiation requested, or response sent
    MonoTime next_retry = never;   // jitter included
    MonoTime last_derived = never; // last session derived, either role
    MonoTime last_ka_sent = never; // last keepalive control sent
    MonoTime last_hs_seen = never; // last authenticated handshake message from the peer
    MonoTime unresponsive_since = never;
    MonoTime stale_for = never; // the tx_first_since_rx the jitter was drawn for
    MonoTime ka_from = never;   // first rx_data seen after the last send (passive keepalive)
};
static_assert(sizeof(State) <= 128, "§3.1: two cache lines");

enum class ActionKind : u8 {
    request_initiation, // arg: 1 = retry
    send_keepalive,     // arg: 1 = to the source of the result being handled
    zero_keys,          // arg: zero_arg_slots and/or zero_arg_pending
    disable_peer,       // publish disabled; the handshake thread retires everything
    enable_peer,        // publish enabled
    purge_staged,
    ring_doorbells,
    clear_source_address,
    set_wake, // arg: wake bits
    emit,     // arg: Event, arg2: Reason
    count,    // arg: CounterId
};

// ZeroKeys arguments (decision 0034): the two clocks.
inline constexpr u8 zero_arg_slots = 1;   // retire every keypair slot
inline constexpr u8 zero_arg_pending = 2; // destroy the pending initiation state

struct Action {
    ActionKind kind = ActionKind::count;
    u8 arg = 0;
    u8 arg2 = 0;
    friend constexpr bool operator==(Action, Action) = default;
};

class ActionList {
public:
    static constexpr usize capacity = 24;

    void push(Action a) noexcept
    {
        STYX_ASSERT(n_ < capacity);
        items_.at(n_++) = a;
    }
    [[nodiscard]] usize size() const noexcept { return n_; }
    [[nodiscard]] Action const& operator[](usize i) const noexcept { return items_.at(i); }
    [[nodiscard]] Action const* begin() const noexcept { return items_.data(); }
    [[nodiscard]] Action const* end() const noexcept { return items_.data() + n_; }

private:
    std::array<Action, capacity> items_{};
    usize n_ = 0;
};

struct StepResult {
    ActionList actions;
    MonoTime deadline = never; // never: no timer (Disabled, or nothing armed)
};

[[nodiscard]] StepResult step(State& s, Input const& in, MonoTime now, Observed const& o,
                              Entropy& entropy) noexcept;

// Whether `s.phase` agrees with the slots (§4.1): Established and Rekeying
// exactly when a usable key exists. The driver asserts it in debug builds.
[[nodiscard]] bool phase_agrees(State const& s, Observed const& o, MonoTime now) noexcept;

} // namespace styx::lifecycle
