#pragma once

// The per-peer path MTU automaton (Feature 6 §6, decision 0070).
//
// step() is pure, like Feature 3's: no clock, no I/O, no allocation. It
// updates `State`, returns the actions to run in order and the next
// deadline. Sizes are inner sizes: a probe of `size` tests E = size.

#include "styx/core/assert.hpp"
#include "styx/core/time.hpp"
#include "styx/core/types.hpp"

#include <array>
#include <limits>

namespace styx::pmtu {

inline constexpr MonoTime never{std::numeric_limits<i64>::min()};

// §6 timers and limits (Assumptions).
inline constexpr i64 min_probe_timeout_ns = ns_per_s;   // RFC 8899
inline constexpr i64 wait_poll_ns = ns_per_s;           // waiting for data to start, at most
inline constexpr i64 wait_poll_min_ns = 10 * ns_per_ms; // and at first (0075)
inline constexpr i64 verify_every_ns = 30 * ns_per_s;
inline constexpr i64 raise_every_ns = 600 * ns_per_s;
inline constexpr i64 small_retry_ns = 600 * ns_per_s;
inline constexpr u8 max_tries = 3;
inline constexpr u16 close_enough = 8;
inline constexpr u16 hello_size = 16;

enum class Phase : u8 { off, hello, search, settled, small, stock };

enum class InputKind : u8 {
    configure, // auto_mode, high, low
    connected, // the peer's session came up
    restart,   // endpoint, family, resume, network or HIGH change; high, low
    disable,   // the peer was disabled (Feature 3): cancel everything
    ack,       // token, size
    deadline,
};

struct Input {
    InputKind kind = InputKind::deadline;
    bool auto_mode = false; // configure
    u16 high = 0;           // configure, restart
    u16 low = 0;            // configure, restart
    u16 size = 0;           // ack
    u64 token = 0;          // ack: the token it carries
    u64 fresh = 0;          // random; the token of a request this step sends
};

// What the driver observed (control thread).
struct Observed {
    bool session = false;     // a confirmed, usable session
    MonoTime tx_data = never; // last data packet sent to the peer
};

struct State {
    Phase phase = Phase::off;
    bool auto_mode = false;
    u16 high = 0;
    u16 low = 0;
    u16 e = 0;            // published effective MTU
    bool probing = false; // published: §4's "path still being probed"
    u16 lo = 0;           // largest size confirmed in this g; 0: none
    u16 hi = 0;           // smallest size failed in this search; 0: none
    u16 size = 0;         // outstanding request's size; 0: none
    u8 tries = 0;         // requests sent for `size`
    bool waiting = false; // hello not yet sent: waiting for a session and data
    u32 g = 0;
    u64 token = 0;
    MonoTime since = never;   // phase entered (hello: data must follow it)
    MonoTime sent_at = never; // last request sent
    MonoTime timeout_at = never;
    MonoTime check_at = never; // settled: verify; small: retry
    MonoTime raise_at = never;
    MonoTime checked = never;         // last verify or raise decision
    i64 rtt = 0;                      // the hello's round trip; 0: unknown
    i64 raise_every = raise_every_ns; // testhooks may shorten it
    bool raising = false;             // a raise search: keeps the settled size (0070 rule 5)
};

enum class ActionKind : u8 {
    send_hello, // token
    send_probe, // token, size
    set_mtu,    // size = E, flag = probing
    count,      // counter
    phase,      // the new phase (for the event log)
};

enum class Counter : u8 { probe, loss, blackhole };

struct Action {
    ActionKind kind = ActionKind::count;
    u16 size = 0;
    bool flag = false;
    u8 arg = 0; // Counter or Phase
    u64 token = 0;
    friend constexpr bool operator==(Action, Action) = default;
};

class ActionList {
public:
    static constexpr usize capacity = 8;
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
    MonoTime deadline = never;
};

[[nodiscard]] StepResult step(State& s, Input const& in, MonoTime now, Observed const& o) noexcept;

[[nodiscard]] char const* phase_name(Phase p) noexcept;

} // namespace styx::pmtu
