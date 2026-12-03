#pragma once

// A consumer's doorbell (feature 2 §2): an eventfd the consumer waits on in
// epoll. Producers ring it only after a push reported
// PushResult::pushed_wake, so a busy consumer costs no system calls.
//
// Sleeping without losing a wakeup, consumer side:
//   drain(); pop until empty; if (ring.empty_before_sleep()) wait on fd().
// empty_before_sleep() announces the consumer's position, then looks for
// the next element; a notify push publishes its element, then reads the
// announced position. Each side does a sequentially consistent store and
// then a sequentially consistent load of the other side's variable (a
// Dekker pair), so either the consumer sees the new element or the
// producer sees the announcement and rings.

#include "styx/os/error.hpp"
#include "styx/os/eventfd.hpp"

#include <expected>
#include <utility>

namespace styx::rt {

class Doorbell {
public:
    [[nodiscard]] static std::expected<Doorbell, os::Error> create() noexcept
    {
        auto ev = os::EventFd::create();
        if (!ev) {
            return std::unexpected(ev.error());
        }
        return Doorbell(std::move(*ev));
    }

    // Any thread. One write(2).
    void ring() const noexcept { ev_.signal(); }

    // The consumer, before it looks at its rings. One read(2). Returns
    // whether the bell had rung.
    [[nodiscard]] bool drain() const noexcept { return ev_.drain(); }

    [[nodiscard]] int fd() const noexcept { return ev_.fd(); }

private:
    explicit Doorbell(os::EventFd ev) noexcept
        : ev_(std::move(ev))
    {
    }
    os::EventFd ev_;
};

} // namespace styx::rt
