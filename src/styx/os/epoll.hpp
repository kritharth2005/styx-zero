#pragma once

// epoll, for the engine's threads (feature 2 §6): each sleeps in one
// epoll_wait with no timeout and wakes for its sources and its doorbell.

#include "styx/core/types.hpp"
#include "styx/os/error.hpp"
#include "styx/os/fd.hpp"

#include <sys/epoll.h>

#include <expected>
#include <span>
#include <utility>

namespace styx::os {

class Epoll {
public:
    [[nodiscard]] static std::expected<Epoll, Error> create() noexcept;

    // Registers `fd` for `events` (EPOLLIN, EPOLLOUT, ...) with `tag`
    // returned in its events. Modify and remove follow the same rules.
    [[nodiscard]] std::expected<void, Error> add(int fd, u32 events, u64 tag) const noexcept;
    [[nodiscard]] std::expected<void, Error> modify(int fd, u32 events, u64 tag) const noexcept;
    [[nodiscard]] std::expected<void, Error> remove(int fd) const noexcept;

    // Waits for at least one event (timeout_ms -1: forever, 0: poll).
    // Returns how many entries of `out` were filled; 0 on timeout or EINTR.
    [[nodiscard]] std::expected<usize, Error> wait(std::span<epoll_event> out,
                                                   int timeout_ms) const noexcept;

    [[nodiscard]] int fd() const noexcept { return fd_.get(); }

private:
    explicit Epoll(Fd fd) noexcept
        : fd_(std::move(fd))
    {
    }
    Fd fd_;
};

} // namespace styx::os
