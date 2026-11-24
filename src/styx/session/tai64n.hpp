#pragma once

// TAI64N timestamps (feature 1 §2.3, decision 0006): 12 bytes, big-endian,
// 2^62 + 10 + Unix seconds, then nanoseconds rounded down to a multiple of
// 2^24.

#include "styx/core/time.hpp"
#include "styx/core/types.hpp"

#include <array>
#include <optional>

namespace styx::session {

inline constexpr usize tai64n_size = 12;
using Tai64n = std::array<u8, tai64n_size>;

[[nodiscard]] Tai64n tai64n(WallTime wall) noexcept;

// a is strictly newer than b. Byte-wise comparison of the big-endian
// encoding is numeric comparison. Timestamps are not secret.
[[nodiscard]] bool tai64n_newer(Tai64n const& a, Tai64n const& b) noexcept;

// The Styx rule (§2.3): the initiator sends max(rounded wall clock, last
// sent + one 2^24 ns step), so its timestamps strictly increase even if the
// wall clock steps back. One per peer; owned by the handshake thread.
class TimestampSource {
public:
    [[nodiscard]] Tai64n next(WallTime wall) noexcept;

    // For persistence by a later feature (§2.3).
    [[nodiscard]] std::optional<Tai64n> last_sent() const noexcept;
    void restore_last_sent(Tai64n const& t) noexcept;

    // How many times the wall clock was behind last_sent (§2.3: reported).
    [[nodiscard]] u64 wall_clock_behind_count() const noexcept { return behind_; }

private:
    struct Value {
        i64 seconds;     // Unix seconds
        u32 nanoseconds; // multiple of 2^24, < 1e9
        friend constexpr auto operator<=>(Value const&, Value const&) = default;
    };
    std::optional<Value> last_;
    u64 behind_ = 0;
};

} // namespace styx::session
