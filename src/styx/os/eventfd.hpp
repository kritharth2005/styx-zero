#pragma once

// An eventfd used as a doorbell (feature 2 §2): one thread rings it, the
// thread that sleeps in epoll on it wakes. Non-blocking, so a drain never
// waits.

#include "styx/os/error.hpp"
#include "styx/os/fd.hpp"

#include <expected>
#include <utility>

namespace styx::os {

class EventFd {
public:
    [[nodiscard]] static std::expected<EventFd, Error> create() noexcept;

    // Adds 1 to the counter: one write(2). Any thread. Signals coalesce
    // until the next drain. A failure is an internal error (the counter
    // cannot overflow at 1 per call), so it aborts.
    void signal() const noexcept;

    // Resets the counter: one read(2). Returns whether it had been
    // signalled since the last drain.
    [[nodiscard]] bool drain() const noexcept;

    [[nodiscard]] int fd() const noexcept { return fd_.get(); }

private:
    explicit EventFd(Fd fd) noexcept
        : fd_(std::move(fd))
    {
    }
    Fd fd_;
};

} // namespace styx::os
