#pragma once

// Readiness without waiting, for observers such as the liveness check
// (feature 2 §8.3), which asks whether another thread's sources have work.

#include <span>

namespace styx::os {

// True if any of `fds` (at most 8) is readable now. poll(2) with a zero
// timeout; never blocks.
[[nodiscard]] bool any_readable(std::span<int const> fds) noexcept;

} // namespace styx::os
