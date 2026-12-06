#pragma once

// Readiness without waiting, for observers such as the liveness check
// (feature 2 §8.3), which asks whether another thread's sources have work.

#include "styx/core/types.hpp"

#include <span>

namespace styx::os {

struct Watch {
    int fd = -1;
    u32 events = 0; // EPOLLIN and/or EPOLLOUT (the same bits as POLLIN, POLLOUT); 0 skips the fd
};

// True if any watched fd has one of its events now. poll(2) with a zero
// timeout; never blocks. At most 8 fds.
[[nodiscard]] bool any_ready(std::span<Watch const> watches) noexcept;

} // namespace styx::os
