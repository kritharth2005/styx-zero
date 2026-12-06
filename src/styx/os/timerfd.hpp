#pragma once

// A timerfd on CLOCK_BOOTTIME (feature 2 §4.2): the control thread sleeps
// in epoll on it, armed to the timer wheel's next event only, so with no
// timer due nothing wakes it. Non-blocking, so a drain never waits.

#include "styx/core/time.hpp"
#include "styx/core/types.hpp"
#include "styx/os/error.hpp"
#include "styx/os/fd.hpp"

#include <expected>
#include <utility>

namespace styx::os {

class TimerFd {
public:
    [[nodiscard]] static std::expected<TimerFd, Error> create() noexcept;

    // Fires once at the absolute CLOCK_BOOTTIME time `at`; a time already
    // past makes it readable at once. Replaces any earlier arming. One
    // timerfd_settime(2); it cannot fail for a valid descriptor and value,
    // so a failure aborts.
    void arm_at(MonoTime at) const noexcept;

    // No expiry until the next arm_at.
    void disarm() const noexcept;

    // Reads and resets the expiry count: one read(2). Returns 0 if it had
    // not expired since the last drain.
    [[nodiscard]] u64 drain() const noexcept;

    [[nodiscard]] int fd() const noexcept { return fd_.get(); }

private:
    explicit TimerFd(Fd fd) noexcept
        : fd_(std::move(fd))
    {
    }
    Fd fd_;
};

} // namespace styx::os
