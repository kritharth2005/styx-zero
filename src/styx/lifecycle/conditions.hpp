#pragma once

// The conditions of feature 3 §4.4, computed in one place for both "is it
// due?" and "when is the next deadline?", so the two can never disagree.

#include "styx/core/time.hpp"
#include "styx/core/types.hpp"
#include "styx/lifecycle/automaton.hpp"

#include <array>

namespace styx::lifecycle {

// In the order they are acted on when several are due at once. Expiry
// comes first so that a late deadline (after a suspend) leaves the keyed
// phases before any zeroing runs.
enum class Cond : u8 {
    expiry,
    zero_slots,
    zero_pending,
    retry,
    stale,
    probe,
    passive_keepalive,
    persistent_keepalive,
    keepalive_demand,
};
inline constexpr usize cond_count = 9;

struct Conditions {
    // When each condition is due; never: not armed now.
    std::array<MonoTime, cond_count> at{};
    // Edges the conditions wait for that only a worker sees (§6.2).
    u8 wake = 0;

    [[nodiscard]] MonoTime operator[](Cond c) const noexcept
    {
        return at.at(static_cast<usize>(c));
    }
};

// Evaluates §4.4 for `s`. May draw the stale-rule jitter (once per edge),
// which is why it takes the state mutably.
[[nodiscard]] Conditions conditions(State& s, Observed const& o, MonoTime now,
                                    Entropy& entropy) noexcept;

// Whether the key is usable at `now` (§4.1).
[[nodiscard]] bool usable(Observed const& o, MonoTime now) noexcept;

} // namespace styx::lifecycle
