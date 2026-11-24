#pragma once

// Time values passed into the library. The library never reads a clock
// itself (feature 1 §7): every call that depends on time takes `now`, so
// tests are deterministic and a later feature can drive everything from one
// timer thread.

#include "styx/core/types.hpp"

#include <compare>

namespace styx {

inline constexpr i64 ns_per_ms = 1'000'000;
inline constexpr i64 ns_per_s = 1'000'000'000;

// Monotonic time, nanoseconds since an arbitrary origin.
struct MonoTime {
    i64 ns = 0;

    friend constexpr auto operator<=>(MonoTime, MonoTime) = default;
};

[[nodiscard]] constexpr MonoTime operator+(MonoTime t, i64 delta_ns) noexcept
{
    return MonoTime{t.ns + delta_ns};
}

[[nodiscard]] constexpr i64 operator-(MonoTime a, MonoTime b) noexcept
{
    return a.ns - b.ns;
}

// Wall-clock time, used only for TAI64N timestamps (§2.3).
struct WallTime {
    i64 unix_seconds = 0;
    u32 nanoseconds = 0; // < 1e9
};

} // namespace styx
