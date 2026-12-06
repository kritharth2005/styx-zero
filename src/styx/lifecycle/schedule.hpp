#pragma once

// Retry jitter, backoff and the entropy the automaton consumes (feature 3
// §2, §5). The automaton never reads a random source: the driver hands it
// pre-drawn 16-bit values (`Entropy`), taken from a pool refilled from the
// system random source (invariant 11). Tests supply fixed values, which is
// what lets the reference model reproduce every deadline exactly.

#include "styx/core/assert.hpp"
#include "styx/core/types.hpp"
#include "styx/lifecycle/constants.hpp"

#include <algorithm>
#include <array>
#include <span>

namespace styx::lifecycle {

// Uniform in [0, 333 ms): the retransmission and stale-rule jitter.
[[nodiscard]] constexpr i64 retry_jitter_ns(u16 r) noexcept
{
    return (static_cast<i64>(r) * retry_jitter_max_ns) >> 16U;
}

// Always-on backoff step k (1-based, capped at the last step), plus
// U(0, 25 %) of the step.
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters): (step, random) at every call
[[nodiscard]] constexpr i64 backoff_ns(u8 k, u16 r) noexcept
{
    STYX_ASSERT(k >= 1);
    usize const i = std::min<usize>(k, backoff_steps_ns.size()) - 1;
    i64 const base = backoff_steps_ns.at(i);
    return base + (((base / 4) * static_cast<i64>(r)) >> 16U);
}

// Pre-drawn random values for one step. A step draws at most `capacity`;
// running out is a bug in the step, not an input.
struct Entropy {
    static constexpr usize capacity = 16;
    std::array<u16, capacity> values{};
    u8 used = 0;

    [[nodiscard]] u16 take() noexcept
    {
        STYX_ASSERT(used < capacity);
        return values.at(used++);
    }
};

// A control-thread buffer of random bytes, refilled 256 bytes at a time
// (§5). `Fill` is called as fill(std::span<u8>) and must fill it from the
// system random source; the lifecycle module does not name one.
class JitterPool {
public:
    template <typename Fill>
    [[nodiscard]] u16 next(Fill& fill) noexcept
    {
        if (pos_ + 2 > bytes_.size()) {
            fill(std::span<u8>(bytes_));
            pos_ = 0;
        }
        auto const v = static_cast<u16>(bytes_.at(pos_) | (bytes_.at(pos_ + 1) << 8U));
        pos_ += 2;
        return v;
    }

    // Refills `e` with fresh values in place of the ones a step used.
    template <typename Fill>
    void refill(Entropy& e, Fill& fill) noexcept
    {
        for (usize i = 0; i < e.used; ++i) {
            e.values.at(i) = next(fill);
        }
        e.used = 0;
    }

private:
    std::array<u8, 256> bytes_{};
    usize pos_ = 256; // empty: the first next() fills it
};

} // namespace styx::lifecycle
